#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use native_windows_gui as nwg;
use native_windows_derive::NwgUi;
use nwg::NativeUi;
use std::cell::RefCell;
use reqwest::blocking::{Client, Response};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use std::sync::mpsc::Receiver;

#[derive(Clone, Debug)]
struct DeviceCandidate { interface: String, address: IpAddr, port: u16 }

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LibraryItem {
    id: i64,
    #[serde(default)] title: String,
    #[serde(default)] artist: String,
    #[serde(default)] duration: i64,
}

#[derive(Debug)]
enum PollMessage { Update(Value), Disconnected }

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
    library: Vec<LibraryItem>,
    filter: String,
    item_kind: String,
    sort_descending: bool,
    now_title: String,
    now_artist: String,
    now_playing: bool,
    position_ms: i64,
    duration_ms: i64,
    current_id: Option<i64>,
    library_loading: bool,
    last_tick: Option<Instant>,
    poll_rx: Option<Receiver<PollMessage>>,
}

impl PulseRemoteApp {
    fn base_url(&self) -> String { self.manual_address.trim().trim_end_matches('/').to_owned() }

    fn scan_devices(&mut self) {
        self.scanning = true;
        self.status = "Scanning USB/network gateways for VLC HTTPS…".to_owned();
        self.candidates.clear();
        self.selected = None;
        #[cfg(windows)]
        {
            match ipconfig::get_adapters() {
                Ok(adapters) => for adapter in adapters {
                    let interface = adapter.friendly_name().to_owned();
                    for gateway in adapter.gateways() {
                        if !matches!(*gateway, IpAddr::V4(_)) { continue; }
                        for port in 8443_u16..=8453 {
                            let socket = SocketAddr::new(*gateway, port);
                            if TcpStream::connect_timeout(&socket, Duration::from_millis(180)).is_ok() {
                                self.candidates.push(DeviceCandidate { interface: interface.clone(), address: *gateway, port });
                                break;
                            }
                        }
                    }
                },
                Err(error) => { self.status = format!("Could not inspect Windows network adapters: {error}"); self.scanning = false; return; }
            }
        }
        #[cfg(not(windows))]
        { self.status = "Pulse Remote currently targets Windows 10 x64.".to_owned(); }
        if self.candidates.is_empty() {
            self.status = "No VLC HTTPS endpoint found. Enable USB tethering and VLC Remote Access.".into();
        } else {
            self.status = format!("Found {} possible HTTPS endpoint(s). Select one, then connect.", self.candidates.len());
        }
        self.scanning = false;
    }

    fn connect_for_certificate(&mut self) {
        let address = self.base_url();
        if !address.starts_with("https://") {
            self.status = "Use the VLC HTTPS address (https://…). Authentication is not sent over HTTP.".into();
            return;
        }
        let client = match Client::builder()
            .danger_accept_invalid_certs(true)
            .tls_info(true)
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build() {
            Ok(client) => client,
            Err(error) => { self.status = format!("Could not create HTTPS client: {error}"); return; }
        };
        match client.get(format!("{address}/secure-url")).send() {
            Ok(response) => {
                let Some(fingerprint) = certificate_fingerprint(&response) else {
                    self.status = "Could not read the server certificate fingerprint; refusing to continue.".into(); return;
                };
                if !response.status().is_success() { self.status = format!("VLC HTTPS endpoint replied with {}.", response.status()); return; }
                self.client = Some(client);
                self.fingerprint = Some(fingerprint);
                self.challenge = None;
                self.trusted = false;
                self.authenticated = false;
                self.library.clear();
                self.status = "Review the certificate fingerprint. Only trust it if this is your phone.".into();
            }
            Err(error) => self.status = format!("HTTPS connection failed: {error}"),
        }
    }

    fn response_matches_pin(&self, response: &Response) -> bool {
        match (&self.fingerprint, certificate_fingerprint(response)) {
            (Some(expected), Some(actual)) => expected == &actual,
            _ => false,
        }
    }

    fn request_login_code(&mut self) {
        let Some(client) = self.client.clone() else { return };
        match client.post(format!("{}/code", self.base_url())).send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) {
                    self.status = "The phone's certificate changed. Connection stopped; verify the device again.".into();
                    self.client = None; self.trusted = false; return;
                }
                if response.status().is_success() {
                    match response.text() {
                        Ok(challenge) if !challenge.trim().is_empty() => {
                            self.challenge = Some(challenge.trim().to_owned());
                            self.status = "Login code requested. Check VLC on your phone; it expires after 60 seconds.".into();
                        }
                        _ => self.status = "VLC returned an empty login challenge.".into(),
                    }
                } else { self.status = format!("VLC refused the code request: {}.", response.status()); }
            }
            Err(error) => self.status = format!("Could not request login code: {error}"),
        }
    }

    fn verify_login_code(&mut self) {
        let (Some(client), Some(challenge)) = (self.client.clone(), self.challenge.clone()) else { return };
        let mut hasher = Sha256::new();
        hasher.update(format!("{}{}", self.otp_code.trim(), challenge).as_bytes());
        let digest = hasher.finalize();
        let mut hashed_code = String::with_capacity(64);
        for byte in digest { let _ = write!(&mut hashed_code, "{byte:02x}"); }
        match client.post(format!("{}/verify-code", self.base_url())).form(&[("code", hashed_code)]).send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) {
                    self.status = "The phone's certificate changed during verification. Login stopped.".into();
                    self.client = None; self.trusted = false; return;
                }
                let accepted = response.status().is_redirection()
                    && response.headers().get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v == "/" || v.ends_with("/")).unwrap_or(false);
                if accepted {
                    self.authenticated = true;
                    self.start_playback_polling();
                    self.challenge = None;
                    self.otp_code.clear();
                    self.status = "Connected. Loading your VLC music library…".into();
                    self.load_library("All");
                    self.refresh_now_playing();
                } else {
                    self.status = format!("VLC did not confirm login (HTTP {}). The code may be wrong or expired.", response.status());
                }
            }
            Err(error) => self.status = format!("Login verification failed: {error}"),
        }
    }

    fn get_json_as<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let client = self.client.as_ref().ok_or("Not connected")?;
        let response = client.get(format!("{}{}", self.base_url(), path)).send().map_err(|e| e.to_string())?;
        if !self.response_matches_pin(&response) { return Err("Phone certificate changed; request stopped.".into()); }
        if !response.status().is_success() { return Err(format!("VLC returned HTTP {}", response.status())); }
        response.json::<T>().map_err(|e| format!("Invalid VLC response: {e}"))
    }

    fn get_json(&self, path: &str) -> Result<Value, String> { self.get_json_as(path) }

    fn sort_library(&mut self) {
        let descending = self.sort_descending;
        self.library.sort_by(|a, b| {
            let order = compare_titles(&a.title, &b.title);
            if descending { order.reverse() } else { order }
        });
    }

    fn load_library(&mut self, filter: &str) {
        if !self.authenticated { return; }
        self.library_loading = true;
        self.filter = filter.to_owned();
        self.item_kind = filter.to_owned();
        let endpoint = match filter {
            "Artists" => "/artist-list",
            "Albums" => "/album-list",
            "Genres" => "/genre-list",
            _ => "/track-list",
        };
        match self.get_json_as::<Vec<LibraryItem>>(endpoint) {
            Ok(items) => {
                self.library = items;
                self.sort_library();
                self.status = format!("Loaded {} item(s) from VLC.", self.library.len());
            }
            Err(error) => self.status = format!("Could not load music library: {error}"),
        }
        self.library_loading = false;
    }

    fn open_library_item(&mut self, item: &LibraryItem) {
        match self.item_kind.as_str() {
            "Artists" => {
                match self.get_json(&format!("/artist?id={}", item.id)) {
                    Ok(value) => {
                        if let Some(albums) = value.get("albums").and_then(Value::as_array) {
                            self.library = serde_json::from_value(Value::Array(albums.clone())).unwrap_or_default();
                            self.sort_library();
                            self.item_kind = "Artist Albums".into();
                            self.status = format!("Albums by {}. Select an album to view its tracks.", item.title);
                        } else { self.status = "VLC returned no albums for this artist.".into(); }
                    }
                    Err(e) => self.status = e,
                }
            }
            "Albums" | "Artist Albums" => {
                match self.get_json(&format!("/album?id={}", item.id)) {
                    Ok(value) => {
                        self.library = value.get("tracks").cloned().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
                        self.sort_library();
                        self.item_kind = "Tracks".into();
                        self.status = format!("Tracks in {}.", item.title);
                    }
                    Err(e) => self.status = e,
                }
            }
            "Genres" => {
                match self.get_json(&format!("/genre?id={}", item.id)) {
                    Ok(value) => {
                        self.library = value.get("tracks").cloned().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
                        self.item_kind = "Tracks".into();
                        self.status = format!("Tracks in {}.", item.title);
                    }
                    Err(e) => self.status = e,
                }
            }
            _ => self.play_track(item),
        }
    }

    fn play_track(&mut self, item: &LibraryItem) {
        let Some(client) = self.client.clone() else { return };
        match client.get(format!("{}/play", self.base_url()))
            .query(&[("id", item.id.to_string()), ("audio", "true".to_owned())]).send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) { self.status = "Phone certificate changed.".into(); return; }
                if response.status().is_success() {
                    self.current_id = Some(item.id);
                    self.now_title = item.title.clone();
                    self.now_artist = item.artist.clone();
                    self.now_playing = true;
                    self.position_ms = 0;
                    self.duration_ms = item.duration;
                    self.last_tick = Some(Instant::now());
                    self.status = format!("Playing {}.", item.title);
                    self.refresh_now_playing();
                } else { self.status = format!("VLC could not play this item (HTTP {}).", response.status()); }
            }
            Err(error) => self.status = format!("Playback request failed: {error}"),
        }
    }

    fn playback_event(&mut self, message: &str, id: Option<i64>, long_value: Option<i64>) -> bool {
        let Some(client) = self.client.clone() else { return false };
        let mut request = client.get(format!("{}/playback-event", self.base_url())).query(&[("message", message)]);
        if let Some(value) = id { request = request.query(&[("id", value.to_string())]); }
        if let Some(value) = long_value { request = request.query(&[("longValue", value.to_string())]); }
        match request.send() {
            Ok(response) => {
                if !self.response_matches_pin(&response) { self.status = "Phone certificate changed.".into(); return false; }
                if response.status().is_success() { true } else { self.status = format!("VLC rejected control command (HTTP {}).", response.status()); false }
            }
            Err(error) => { self.status = format!("Control request failed: {error}"); false }
        }
    }

    fn toggle_play_pause(&mut self) {
        if self.playback_event(if self.now_playing { "pause" } else { "play" }, None, None) {
            self.now_playing = !self.now_playing;
            self.status = if self.now_playing { "Playback resumed.".into() } else { "Playback paused.".into() };
        }
    }

    fn seek_by(&mut self, delta: i64) {
        if self.current_id.is_none() { self.status = "Play a song first.".into(); return; }
        let target = (self.position_ms + delta).max(0);
        let target = if self.duration_ms > 0 { target.min(self.duration_ms) } else { target };
        // VLC's SET_PROGRESS handler reads the target from the integer id field.
        // It ignores longValue for this command.
        if self.playback_event("set-progress", Some(target.min(i32::MAX as i64)), None) {
            self.position_ms = target;
            self.last_tick = Some(Instant::now());
            self.status = if delta > 0 { "Skipped forward 5 seconds.".into() } else { "Skipped back 5 seconds.".into() };
        }
    }

    fn apply_playback_state(&mut self, value: &Value) {
        if let Some(messages) = value.as_array() {
            for message in messages {
                if message.get("type").and_then(Value::as_str) == Some("now-playing") {
                    let title = message.get("title").and_then(Value::as_str).unwrap_or("");
                    let id = message.get("id").and_then(Value::as_i64);

                    // VLC may report an empty now-playing entry when the current
                    // media session ends. Do not leave the previous track stuck.
                    if title.trim().is_empty() && id.is_none() {
                        self.clear_current_track();
                        continue;
                    }

                    self.now_title = title.to_owned();
                    self.now_artist = message.get("artist").and_then(Value::as_str).unwrap_or("").to_owned();
                    self.now_playing = message.get("playing").and_then(Value::as_bool).unwrap_or(false);
                    // VLC's NowPlaying JSON uses "progress" and "duration"
                    // (not "time"/"length"). Both values are milliseconds from
                    // the phone's active media session.
                    self.position_ms = message.get("progress").and_then(Value::as_i64).unwrap_or(self.position_ms);
                    self.duration_ms = message.get("duration").and_then(Value::as_i64).unwrap_or(self.duration_ms);
                    self.current_id = id;
                    self.last_tick = Some(Instant::now());
                }
            }
        }
    }

    fn clear_current_track(&mut self) {
        self.now_title.clear();
        self.now_artist.clear();
        self.now_playing = false;
        self.position_ms = 0;
        self.duration_ms = 0;
        self.current_id = None;
        self.last_tick = None;
    }

    fn start_playback_polling(&mut self) {
        let (Some(client), Some(fingerprint)) = (self.client.clone(), self.fingerprint.clone()) else { return };
        let base = self.base_url();
        // Keep at most one pending playback snapshot; stale snapshots are useless.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut consecutive_failures = 0_u8;
            loop {
                let result = client.get(format!("{base}/longpolling")).send();
                match result {
                    Ok(response) => {
                        if certificate_fingerprint(&response).as_deref() != Some(fingerprint.as_str()) || !response.status().is_success() {
                            let _ = tx.send(PollMessage::Disconnected);
                            break;
                        }
                        match response.json::<Value>() {
                            Ok(value) => {
                                consecutive_failures = 0;
                                // Never queue old playback states behind newer ones.
                                let _ = tx.try_send(PollMessage::Update(value));
                            }
                            Err(_) => {
                                consecutive_failures = consecutive_failures.saturating_add(1);
                            }
                        }
                    }
                    Err(_) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                    }
                }
                if consecutive_failures >= 3 {
                    let _ = tx.send(PollMessage::Disconnected);
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        self.poll_rx = Some(rx);
    }

    fn refresh_now_playing(&mut self) {
        match self.get_json("/longpolling") {
            Ok(value) => self.apply_playback_state(&value),
            Err(error) => self.status = format!("Connected, but couldn't refresh playback state: {error}"),
        }
    }

    fn disconnect(&mut self, reason: &str) {
        // Dropping the receiver stops the background polling worker on its next send.
        self.poll_rx = None;
        self.client = None;
        self.challenge = None;
        self.fingerprint = None;
        self.otp_code.clear();
        self.trusted = false;
        self.authenticated = false;
        self.library.clear();
        self.library_loading = false;
        self.filter = "All".into();
        self.item_kind = "All".into();
        self.now_title.clear();
        self.now_artist.clear();
        self.now_playing = false;
        self.position_ms = 0;
        self.duration_ms = 0;
        self.current_id = None;
        self.last_tick = None;
        self.status = reason.to_owned();
    }
}

fn certificate_fingerprint(response: &Response) -> Option<String> {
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


fn compare_titles(left: &str, right: &str) -> std::cmp::Ordering {
    let left_key: Vec<u32> = left.chars().map(sort_weight).collect();
    let right_key: Vec<u32> = right.chars().map(sort_weight).collect();
    left_key.cmp(&right_key)
}

// Arabic letters use their alphabetic sequence, not Unicode codepoint order.
fn sort_weight(ch: char) -> u32 {
    let c = ch.to_lowercase().next().unwrap_or(ch);
    let arabic = match c {
        'ء' => Some(1), 'آ' | 'أ' | 'إ' | 'ا' => Some(2),
        'ب' => Some(3), 'ة' | 'ت' => Some(4), 'ث' => Some(5),
        'ج' => Some(6), 'ح' => Some(7), 'خ' => Some(8),
        'د' => Some(9), 'ذ' => Some(10), 'ر' => Some(11),
        'ز' => Some(12), 'س' => Some(13), 'ش' => Some(14),
        'ص' => Some(15), 'ض' => Some(16), 'ط' => Some(17),
        'ظ' => Some(18), 'ع' => Some(19), 'غ' => Some(20),
        'ف' => Some(21), 'ق' => Some(22), 'ك' => Some(23),
        'ل' => Some(24), 'م' => Some(25), 'ن' => Some(26),
        'ه' => Some(27), 'و' | 'ؤ' => Some(28), 'ي' | 'ى' | 'ئ' => Some(29),
        _ => None,
    };
    if let Some(rank) = arabic { 0x110000 + rank } else { c as u32 }
}

fn format_time(ms: i64) -> String {
    let seconds = (ms.max(0) / 1000) as u64;
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

// egui's basic layout does not perform Arabic contextual shaping or bidi.
// Shape in logical order, then apply Unicode's bidi algorithm to reorder mixed
// Arabic/Latin runs. This keeps English words and numbers in their normal order.
fn display_text(text: &str) -> String {
    if !text.chars().any(is_arabic_char) {
        return text.to_owned();
    }

    let shaped = reshape(text, Direction::Logical);
    let bidi = BidiInfo::new(&shaped, None);
    let mut visual = String::with_capacity(shaped.len());

    for (index, paragraph) in bidi.paragraphs.iter().enumerate() {
        if index > 0 {
            visual.push('\n');
        }
        visual.push_str(&bidi.reorder_line(paragraph, paragraph.range.clone()));
    }

    visual
}

fn is_arabic_char(ch: char) -> bool {
    matches!(ch as u32,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF |
        0xFB50..=0xFDFF | 0xFE70..=0xFEFF
    )
    fn tick(&mut self) {
        let poll_message = self.poll_rx.as_ref().and_then(|rx| rx.try_recv().ok());
        match poll_message {
            Some(PollMessage::Update(update)) => self.apply_playback_state(&update),
            Some(PollMessage::Disconnected) => self.disconnect("Disconnected: VLC Remote Access is no longer reachable."),
            None => {}
        }
        if self.now_playing {
            if let Some(last) = self.last_tick {
                let elapsed = last.elapsed().as_millis() as i64;
                if elapsed > 0 {
                    self.position_ms = (self.position_ms + elapsed).min(if self.duration_ms > 0 { self.duration_ms } else { i64::MAX });
                    self.last_tick = Some(Instant::now());
                    if self.duration_ms > 0 && self.position_ms >= self.duration_ms {
                        self.clear_current_track();
                    }
                }
            } else {
                self.last_tick = Some(Instant::now());
            }
        } else {
            self.last_tick = None;
        }
    }

}

fn compare_titles(left: &str, right: &str) -> std::cmp::Ordering {
    let left_key: Vec<u32> = left.chars().map(sort_weight).collect();
    let right_key: Vec<u32> = right.chars().map(sort_weight).collect();
    left_key.cmp(&right_key)
}

// Arabic letters use their alphabetic sequence, not Unicode codepoint order.
fn sort_weight(ch: char) -> u32 {
    let c = ch.to_lowercase().next().unwrap_or(ch);
    let arabic = match c {
        'ء' => Some(1), 'آ' | 'أ' | 'إ' | 'ا' => Some(2),
        'ب' => Some(3), 'ة' | 'ت' => Some(4), 'ث' => Some(5),
        'ج' => Some(6), 'ح' => Some(7), 'خ' => Some(8),
        'د' => Some(9), 'ذ' => Some(10), 'ر' => Some(11),
        'ز' => Some(12), 'س' => Some(13), 'ش' => Some(14),
        'ص' => Some(15), 'ض' => Some(16), 'ط' => Some(17),
        'ظ' => Some(18), 'ع' => Some(19), 'غ' => Some(20),
        'ف' => Some(21), 'ق' => Some(22), 'ك' => Some(23),
        'ل' => Some(24), 'م' => Some(25), 'ن' => Some(26),
        'ه' => Some(27), 'و' | 'ؤ' => Some(28), 'ي' | 'ى' | 'ئ' => Some(29),
        _ => None,
    };
    if let Some(rank) = arabic { 0x110000 + rank } else { c as u32 }
}

fn format_time(ms: i64) -> String {
    let seconds = (ms.max(0) / 1000) as u64;
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

// egui's basic layout does not perform Arabic contextual shaping or bidi.
// Shape in logical order, then apply Unicode's bidi algorithm to reorder mixed
// Arabic/Latin runs. This keeps English words and numbers in their normal order.
fn display_text(text: &str) -> String {
    if !text.chars().any(is_arabic_char) {
        return text.to_owned();
    }

    let shaped = reshape(text, Direction::Logical);
    let bidi = BidiInfo::new(&shaped, None);
    let mut visual = String::with_capacity(shaped.len());

    for (index, paragraph) in bidi.paragraphs.iter().enumerate() {
        if index > 0 {
            visual.push('\n');
        }
        visual.push_str(&bidi.reorder_line(paragraph, paragraph.range.clone()));
    }

    visual
}

fn is_arabic_char(ch: char) -> bool {
    matches!(ch as u32,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF |
        0xFB50..=0xFDFF | 0xFE70..=0xFEFF
    )
}


#[derive(Default, NwgUi)]
pub struct PulseRemoteUi {
    #[nwg_control(size: (1000, 760), title: "Pulse Remote", flags: "WINDOW|VISIBLE")]
    #[nwg_events(OnWindowClose: [nwg::stop_thread_dispatch()])]
    window: nwg::Window,

    #[nwg_control(parent: window, text: "Pulse Remote — VLC Remote Control", position: (12, 10), size: (960, 28))]
    header: nwg::Label,

    #[nwg_control(parent: window, text: "Devices", position: (12, 48), size: (260, 22))]
    devices_heading: nwg::Label,

    #[nwg_control(parent: window, text: "Scan for devices", position: (12, 74), size: (260, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::scan])]
    scan_button: nwg::Button,

    #[nwg_control(parent: window, position: (12, 112), size: (300, 112))]
    #[nwg_events(OnListBoxSelect: [PulseRemoteUi::select_device])]
    devices: nwg::ListBox<String>,

    #[nwg_control(parent: window, text: "VLC HTTPS address", position: (330, 48), size: (620, 22))]
    address_label: nwg::Label,

    #[nwg_control(parent: window, text: "https://192.168.x.x:8443", position: (330, 74), size: (500, 28))]
    address: nwg::TextInput,

    #[nwg_control(parent: window, text: "Check", position: (842, 74), size: (110, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::check_address])]
    check_button: nwg::Button,

    #[nwg_control(parent: window, text: "Certificate fingerprint will appear here after checking the phone.", position: (330, 112), size: (620, 44))]
    fingerprint: nwg::Label,

    #[nwg_control(parent: window, text: "Trust this phone and request login code", position: (330, 160), size: (300, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::trust_phone])]
    trust_button: nwg::Button,

    #[nwg_control(parent: window, text: "Enter the six-digit VLC code", position: (650, 160), size: (190, 24))]
    otp_label: nwg::Label,

    #[nwg_control(parent: window, position: (650, 186), size: (120, 28))]
    otp: nwg::TextInput,

    #[nwg_control(parent: window, text: "Verify", position: (778, 186), size: (78, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::verify_code])]
    verify_button: nwg::Button,

    #[nwg_control(parent: window, text: "New code", position: (862, 186), size: (90, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::new_code])]
    new_code_button: nwg::Button,

    #[nwg_control(parent: window, text: "Not connected", position: (330, 228), size: (480, 24))]
    connection_status: nwg::Label,

    #[nwg_control(parent: window, text: "Disconnect", position: (842, 224), size: (110, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::disconnect])]
    disconnect_button: nwg::Button,

    #[nwg_control(parent: window, text: "Now Playing", position: (12, 270), size: (150, 24))]
    player_heading: nwg::Label,

    #[nwg_control(parent: window, text: "Nothing playing", position: (12, 298), size: (700, 28))]
    title: nwg::Label,

    #[nwg_control(parent: window, text: "", position: (12, 326), size: (700, 24))]
    artist: nwg::Label,

    #[nwg_control(parent: window, text: "Back 5 sec", position: (12, 356), size: (110, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::seek_back])]
    seek_back_button: nwg::Button,

    #[nwg_control(parent: window, text: "Play", position: (130, 356), size: (110, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::play_pause])]
    play_button: nwg::Button,

    #[nwg_control(parent: window, text: "Forward 5 sec", position: (248, 356), size: (110, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::seek_forward])]
    seek_forward_button: nwg::Button,

    #[nwg_control(parent: window, text: "0:00 / 0:00", position: (370, 356), size: (220, 30))]
    time_label: nwg::Label,

    #[nwg_control(parent: window, text: "Refresh player", position: (842, 356), size: (110, 30))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::refresh_player])]
    refresh_button: nwg::Button,

    #[nwg_control(parent: window, text: "Music Library", position: (12, 402), size: (180, 24))]
    library_heading: nwg::Label,

    #[nwg_control(parent: window, text: "All", position: (12, 432), size: (70, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::filter_all])]
    all_button: nwg::Button,

    #[nwg_control(parent: window, text: "Artists", position: (88, 432), size: (80, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::filter_artists])]
    artists_button: nwg::Button,

    #[nwg_control(parent: window, text: "Albums", position: (174, 432), size: (80, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::filter_albums])]
    albums_button: nwg::Button,

    #[nwg_control(parent: window, text: "Genres", position: (260, 432), size: (80, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::filter_genres])]
    genres_button: nwg::Button,

    #[nwg_control(parent: window, text: "A–Z", position: (390, 432), size: (70, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::sort_ascending])]
    sort_ascending_button: nwg::Button,

    #[nwg_control(parent: window, text: "Z–A", position: (466, 432), size: (70, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::sort_descending])]
    sort_descending_button: nwg::Button,

    #[nwg_control(parent: window, text: "Back to category", position: (700, 432), size: (120, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::back_to_category])]
    back_button: nwg::Button,

    #[nwg_control(parent: window, text: "Reload", position: (842, 432), size: (110, 28))]
    #[nwg_events(OnButtonClick: [PulseRemoteUi::reload_library])]
    reload_button: nwg::Button,

    #[nwg_control(parent: window, position: (12, 468), size: (940, 224))]
    #[nwg_events(OnListBoxSelect: [PulseRemoteUi::activate_library_item])]
    library: nwg::ListBox<String>,

    #[nwg_control(parent: window, text: "Ready.", position: (12, 704), size: (940, 28))]
    status: nwg::Label,

    #[nwg_control(parent: window, interval: Duration::from_millis(250), active: true)]
    #[nwg_events(OnTimerTick: [PulseRemoteUi::tick])]
    timer: nwg::AnimationTimer,

    state: RefCell<PulseRemoteApp>,
}

impl PulseRemoteUi {
    fn sync_connection(&self) {
        let state = self.state.borrow();
        self.connection_status.set_text(if state.authenticated { "Connected to VLC" } else { "Not connected" });
        self.fingerprint.set_text(state.fingerprint.as_deref().unwrap_or("Certificate fingerprint will appear here after checking the phone."));
        self.trust_button.set_visible(state.fingerprint.is_some() && !state.trusted);
        let show_otp = state.challenge.is_some() && !state.authenticated;
        self.otp_label.set_visible(show_otp);
        self.otp.set_visible(show_otp);
        self.verify_button.set_visible(show_otp);
        self.new_code_button.set_visible(show_otp);
        self.disconnect_button.set_visible(state.authenticated);
    }

    fn sync_player(&self) {
        let state = self.state.borrow();
        self.title.set_text(if state.now_title.is_empty() { "Nothing playing" } else { &state.now_title });
        self.artist.set_text(&state.now_artist);
        self.play_button.set_text(if state.now_playing { "Pause" } else { "Play" });
        self.time_label.set_text(&format!("{} / {}", format_time(state.position_ms), format_time(state.duration_ms)));
        let active = state.current_id.is_some() && !state.now_title.is_empty();
        self.seek_back_button.set_visible(active);
        self.play_button.set_visible(active);
        self.seek_forward_button.set_visible(active);
        self.time_label.set_visible(active);
        self.refresh_button.set_visible(state.authenticated);
    }

    fn sync_status(&self) {
        self.status.set_text(&self.state.borrow().status);
    }

    fn sync_all(&self) {
        self.sync_connection();
        self.sync_player();
        self.sync_status();
    }

    fn sync_library(&self) {
        let state = self.state.borrow();
        let rows = state.library.iter().map(|item| {
            if item.artist.is_empty() {
                item.title.clone()
            } else {
                format!("{}  —  {}", item.title, item.artist)
            }
        }).collect::<Vec<_>>();
        self.library.set_collection(rows);
        self.back_button.set_visible(state.item_kind != state.filter);
    }

    fn scan(&self) {
        self.state.borrow_mut().scan_devices();
        let rows = self.state.borrow().candidates.iter()
            .map(|d| format!("{}  —  {}:{}", d.interface, d.address, d.port))
            .collect::<Vec<_>>();
        self.devices.set_collection(rows);
        self.sync_status();
    }

    fn select_device(&self) {
        if let Some(index) = self.devices.selection() {
            let mut state = self.state.borrow_mut();
            if let Some(device) = state.candidates.get(index) {
                state.selected = Some(index);
                state.manual_address = format!("https://{}:{}", device.address, device.port);
                self.address.set_text(&state.manual_address);
            }
        }
    }

    fn check_address(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.manual_address = self.address.text();
            state.connect_for_certificate();
        }
        self.sync_all();
    }

    fn trust_phone(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.trusted = true;
            state.request_login_code();
        }
        self.sync_all();
    }

    fn verify_code(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.otp_code = self.otp.text();
            state.verify_login_code();
        }
        self.sync_all();
        self.sync_library();
    }

    fn new_code(&self) {
        self.state.borrow_mut().request_login_code();
        self.sync_all();
    }

    fn disconnect(&self) {
        self.state.borrow_mut().disconnect("Disconnected from phone.");
        self.sync_all();
        self.sync_library();
    }

    fn refresh_player(&self) {
        self.state.borrow_mut().refresh_now_playing();
        self.sync_all();
    }

    fn play_pause(&self) {
        self.state.borrow_mut().toggle_play_pause();
        self.sync_all();
    }

    fn seek_back(&self) {
        self.state.borrow_mut().seek_by(-5000);
        self.sync_all();
    }

    fn seek_forward(&self) {
        self.state.borrow_mut().seek_by(5000);
        self.sync_all();
    }

    fn load_filter(&self, filter: &str) {
        self.state.borrow_mut().load_library(filter);
        self.sync_library();
        self.sync_status();
    }

    fn filter_all(&self) { self.load_filter("All"); }
    fn filter_artists(&self) { self.load_filter("Artists"); }
    fn filter_albums(&self) { self.load_filter("Albums"); }
    fn filter_genres(&self) { self.load_filter("Genres"); }

    fn sort_ascending(&self) {
        let mut state = self.state.borrow_mut();
        state.sort_descending = false;
        state.sort_library();
        drop(state);
        self.sync_library();
    }

    fn sort_descending(&self) {
        let mut state = self.state.borrow_mut();
        state.sort_descending = true;
        state.sort_library();
        drop(state);
        self.sync_library();
    }

    fn back_to_category(&self) {
        let filter = self.state.borrow().filter.clone();
        self.load_filter(&filter);
    }

    fn reload_library(&self) {
        let filter = self.state.borrow().filter.clone();
        self.load_filter(&filter);
    }

    fn activate_library_item(&self) {
        let Some(index) = self.library.selection() else { return };
        {
            let mut state = self.state.borrow_mut();
            let Some(item) = state.library.get(index).cloned() else { return };
            let is_track = state.item_kind == "All" || state.item_kind == "Tracks";
            if is_track { state.play_track(&item); } else { state.open_library_item(&item); }
        }
        self.sync_library();
        self.sync_all();
    }

    fn tick(&self) {
        self.state.borrow_mut().tick();
        self.sync_all();
    }
}

fn main() {
    nwg::init().expect("Failed to initialize native Windows UI");
    nwg::enable_visual_styles();
    let _ui = PulseRemoteUi::build_ui(Default::default()).expect("Failed to build Pulse Remote window");
    nwg::dispatch_thread_events();
}
