fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut resource = winres::WindowsResource::new();
        resource.set_icon("../note_audio_music_3097.ico");
        resource.compile().expect("failed to embed Pulse Remote icon");
    }
}
