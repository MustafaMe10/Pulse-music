use eframe::egui;
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Clone, Debug)]
struct DeviceCandidate {
    interface: String,
    address: IpAddr,
    port: u16,
}

#[derive(Default)]
struct PulseRemoteApp {
    candidates: Vec<DeviceCandidate>,
    status: String,
    scanning: bool,
    selected: Option<usize>,
    manual_address: String,
    client: Option<Client>,
    challenge: Option<String>,
    fingerprint: Option<String>,
    otp_code: String,
    trusted: bool,
    authenticated: bool,
}

impl PulseRemoteApp {
    fn scan_devices(&mut self) {
        self.scanning = true;
        self.status = "Scanning USB/network gateways for VLC HTTPS…".to_owned();
        self.candidates.clear();
        self.selected = None;

        #[cfg(windows)]
        {
            match ipconfig::get_adapters() {
                Ok(adapters) => {
                    for adapter in adapters {
                        let interface = adapter.friendly_name().to_owned();
                        for gateway in adapter.gateways() {
                            if !matches!(*gateway, IpAddr::V4(_)) {
                                continue;
                            }
                            // VLC's Android Remote Access server uses 8080 and 8443
                            // as preferred ports and increments when either is occupied.
                            for port in 8443_u16..=8453 {
                                let socket = SocketAddr::new(*gateway, port);
                                if TcpStream::connect_timeout(&socket, Duration::from_millis(180)).is_ok() {
                                    self.candidates.push(DeviceCandidate {
                                        interface: interface.clone(),
                                        address: *gateway,
                                        port,
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(error) => {
                    self.status = format!("Could not inspect Windows network adapters: {error}");
                    self.scanning = false;
                    return;
                }
            }
        }

        #[cfg(not(windows))]
        {
            self.status = "Pulse Remote currently targets Windows 10 x64.".to_owned();
        }

        if self.candidates.is_empty() {
            self.status = "No VLC HTTPS endpoint found. Enable USB tethering and VLC Remote Access.".to_owned();
        } else {
            self.status = format!("Found {} possible HTTPS endpoint(s). Select one, then connect.", self.candidates.len());
        }
        self.scanning = false;
    }

    fn connect_for_certificate(&mut self) {
        let address = self.manual_address.trim().trim_end_matches('/');
        if !address.starts_with("https://") {
            self.status = "Use the VLC HTTPS address (https://…). Authentication is not sent over HTTP.".into();
            return;
        }
        let client = match Client::builder()
            // VLC for Android uses a locally generated self-signed certificate.
            // No OTP is sent until its SHA-256 fingerprint is displayed for approval.
            .danger_accept_invalid_certs(true)
            .tls_info(true)
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                self.status = format!("Could not create HTTPS client: {error}");
                return;
            }
        };

        match client.get(format!("{address}/secure-url")).send() {
            Ok(response) => {
                let Some(fingerprint) = certificate_fingerprint(&response) else {
                    self.status = "Could not read the server certificate fingerprint; refusing to continue.".into();
                    return;
                };
                if !response.status().is_success() {
                    self.status = format!("VLC HTTPS endpoint replied with {}.", response.status());
                    return;
                }
                self.client = Some(client);
                self.fingerprint = Some(fingerprint);
                self.challenge = None;
                self.trusted = false;
                self.authenticated = false;
                self.status = "Review the certificate fingerprint. Only trust it if this is your phone.".into();
            }
            Err(error) => self.status = format!("HTTPS connection failed: {error}"),
        }
    }

    fn request_login_code(&mut self) {
        let Some(client) = self.client.clone() else { return };
        let address = self.manual_address.trim().trim_end_matches('/').to_owned();
        match client.post(format!("{address}/code")).send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) {
                    self.status = "The phone's certificate changed. Connection stopped; verify the device again.".into();
                    self.client = None;
                    self.trusted = false;
                    return;
                }
                if response.status().is_success() {
                    match response.text() {
                        Ok(challenge) if !challenge.trim().is_empty() => {
                            self.challenge = Some(challenge.trim().to_owned());
                            self.status = "A six-digit login code was requested. Check VLC on your phone; the code expires after 60 seconds.".into();
                        }
                        _ => self.status = "VLC returned an empty login challenge.".into(),
                    }
                } else {
                    self.status = format!("VLC refused the code request: {}. Check that Remote Access is enabled and HTTPS is used.", response.status());
                }
            }
            Err(error) => self.status = format!("Could not request login code: {error}"),
        }
    }

    fn verify_login_code(&mut self) {
        let (Some(client), Some(challenge)) = (self.client.clone(), self.challenge.clone()) else { return };
        let address = self.manual_address.trim().trim_end_matches('/').to_owned();
        let mut hasher = Sha256::new();
        hasher.update(format!("{}{}", self.otp_code.trim(), challenge).as_bytes());
        let digest = hasher.finalize();
        let mut hashed_code = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut hashed_code, "{byte:02x}");
        }

        match client.post(format!("{address}/verify-code")).form(&[("code", hashed_code)]).send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) {
                    self.status = "The phone's certificate changed during verification. Login stopped.".into();
                    self.client = None;
                    self.trusted = false;
                    return;
                }
                let login_redirect = response.status().is_redirection()
                    && response.headers().get(reqwest::header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                        .map(|value| value == "/" || value.ends_with("/"))
                        .unwrap_or(false);
                if login_redirect {
                    self.authenticated = true;
                    self.challenge = None;
                    self.otp_code.clear();
                    self.status = "VLC login accepted. Session cookie is stored for this app session.".into();
                } else {
                    self.status = format!("VLC did not confirm the login (HTTP {}). The code may be wrong or expired; request a new one.", response.status());
                }
            }
            Err(error) => self.status = format!("Login verification failed: {error}"),
        }
    }

    fn response_matches_pin(&self, response: &reqwest::blocking::Response) -> bool {
        match (&self.fingerprint, certificate_fingerprint(response)) {
            (Some(expected), Some(actual)) => expected == &actual,
            _ => false,
        }
    }
}

fn certificate_fingerprint(response: &reqwest::blocking::Response) -> Option<String> {
    let info = response.extensions().get::<reqwest::tls::TlsInfo>()?;
    let certificate = info.peer_certificate()?;
    let digest = Sha256::digest(certificate);
    let mut output = String::with_capacity(95);
    for (index, byte) in digest.iter().enumerate() {
        if index > 0 { output.push(':'); }
        let _ = write!(&mut output, "{byte:02X}");
    }
    Some(output)
}

impl eframe::App for PulseRemoteApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.set_visuals(egui::Visuals::dark());

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Pulse Remote");
                ui.separator();
                ui.label("Native Rust · Windows 10");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("No WebView2");
                });
            });
        });

        egui::SidePanel::left("devices").resizable(false).default_width(245.0).show(ctx, |ui| {
            ui.heading("Devices");
            ui.add_space(8.0);
            if ui.button("↻  Scan for devices").clicked() && !self.scanning {
                self.scan_devices();
            }
            ui.add_space(12.0);
            if self.candidates.is_empty() {
                ui.weak("No HTTPS device found yet.");
            } else {
                for (index, device) in self.candidates.iter().enumerate() {
                    let label = format!("{}\n{}:{}", device.interface, device.address, device.port);
                    if ui.selectable_label(self.selected == Some(index), label).clicked() {
                        self.selected = Some(index);
                        self.manual_address = format!("https://{}:{}", device.address, device.port);
                    }
                }
            }
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                ui.separator();
                ui.label("Only local adapter gateways are scanned.");
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            ui.heading("Connect to your phone");
            ui.label("Enable Remote Access in VLC for Android, then scan the USB-tethered network.");
            ui.add_space(16.0);
            ui.group(|ui| {
                ui.label("VLC HTTPS address");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.manual_address)
                        .hint_text("https://192.168.x.x:8443").desired_width(340.0));
                    if ui.button("Check").clicked() { self.connect_for_certificate(); }
                });
                if let Some(fingerprint) = &self.fingerprint {
                    ui.add_space(8.0);
                    ui.label("Phone certificate SHA-256 fingerprint:");
                    ui.monospace(fingerprint);
                    if !self.trusted {
                        ui.colored_label(egui::Color32::YELLOW, "Compare/confirm this is your phone before requesting a login code.");
                        if ui.button("I trust this phone — request login code").clicked() {
                            self.trusted = true;
                            self.request_login_code();
                        }
                    }
                }
                if self.challenge.is_some() && !self.authenticated {
                    ui.separator();
                    ui.label("Enter the six-digit code shown by VLC on your phone:");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.otp_code).desired_width(140.0));
                        if ui.button("Verify code").clicked() { self.verify_login_code(); }
                        if ui.button("Request new code").clicked() { self.request_login_code(); }
                    });
                }
                if self.authenticated {
                    ui.colored_label(egui::Color32::LIGHT_GREEN, "Authenticated with VLC");
                }
            });

            ui.add_space(18.0);
            ui.heading("Music");
            ui.weak("Library browsing, filters and playback controls are the next implementation stage; they are not connected yet.");
            ui.add_space(18.0);
            ui.horizontal_wrapped(|ui| {
                for filter in ["All", "Artists", "Albums", "Genres", "Favorites"] {
                    ui.add_enabled(false, egui::Button::new(filter));
                }
            });
            ui.add_space(24.0);
            ui.separator();
            ui.label(&self.status);
            ui.weak("Local-only runtime design. The first Rust build still downloads dependencies.");
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([720.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native("Pulse Remote", options, Box::new(|_cc| Ok(Box::<PulseRemoteApp>::default())))
}
