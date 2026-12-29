use eframe::egui;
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
}

impl PulseRemoteApp {
    fn scan_devices(&mut self) {
        self.scanning = true;
        self.status = "Scanning network adapters for VLC…".to_owned();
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

                            // VLC for Android normally starts its HTTP/HTTPS listeners
                            // at 8080/8443, moving upward if a port is already occupied.
                            for base_port in [8080_u16, 8443_u16] {
                                for port in base_port..=base_port + 10 {
                                    let socket = SocketAddr::new(*gateway, port);
                                    let timeout = Duration::from_millis(120);
                                    if TcpStream::connect_timeout(&socket, timeout).is_ok() {
                                        self.candidates.push(DeviceCandidate {
                                            interface: interface.clone(),
                                            address: *gateway,
                                            port,
                                        });
                                        break;
                                    }
                                }
                                if self.candidates.iter().any(|d| d.address == *gateway) {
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
            self.status = "No VLC server detected. Make sure USB tethering and VLC Remote Access are enabled.".to_owned();
        } else {
            self.status = format!("Found {} possible VLC endpoint(s).", self.candidates.len());
        }
        self.scanning = false;
    }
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

        egui::SidePanel::left("devices")
            .resizable(false)
            .default_width(245.0)
            .show(ctx, |ui| {
                ui.heading("Devices");
                ui.add_space(8.0);

                if ui.button("↻  Scan for devices").clicked() && !self.scanning {
                    self.scan_devices();
                }

                ui.add_space(12.0);
                if self.candidates.is_empty() {
                    ui.weak("No device connected yet.");
                } else {
                    for (index, device) in self.candidates.iter().enumerate() {
                        let label = format!("{}\n{}:{}", device.interface, device.address, device.port);
                        if ui.selectable_label(self.selected == Some(index), label).clicked() {
                            self.selected = Some(index);
                            self.manual_address = format!("http://{}:{}", device.address, device.port);
                        }
                    }
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.separator();
                    ui.label("Discovery checks local network gateways only.");
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            ui.heading("Connect to your phone");
            ui.label("Enable Remote Access in VLC for Android, then scan the USB-tethered network.");
            ui.add_space(16.0);

            ui.group(|ui| {
                ui.label("Connection address");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.manual_address)
                            .hint_text("http://192.168.x.x:8080")
                            .desired_width(320.0),
                    );
                    ui.add_enabled(false, egui::Button::new("Connect"));
                });
                ui.weak("Connection and VLC authentication are not implemented in this first scaffold yet.");
            });

            ui.add_space(18.0);
            ui.heading("Music");
            ui.weak("Your phone's artists, albums, genres and tracks will appear here after the VLC connection layer is added.");

            ui.add_space(18.0);
            ui.horizontal_wrapped(|ui| {
                for filter in ["All", "Artists", "Albums", "Genres", "Favorites"] {
                    ui.add_enabled(false, egui::Button::new(filter));
                }
            });

            ui.add_space(24.0);
            ui.separator();
            ui.label(&self.status);
            ui.weak("Offline-first goal: all discovery and control traffic stays on the local USB network. No cloud account is planned.");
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

    eframe::run_native(
        "Pulse Remote",
        options,
        Box::new(|_creation_context| Ok(Box::<PulseRemoteApp>::default())),
    )
}
