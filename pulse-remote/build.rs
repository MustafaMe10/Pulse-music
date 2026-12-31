fn main() {
    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=pulse-remote.manifest");

        let mut resource = winres::WindowsResource::new();
        resource.set_icon("../note_audio_music_3097.ico");
        // Load the manifest from a standalone UTF-8 XML file. This avoids
        // constructing the resource from escaped RC string literals.
        resource.set_manifest_file("pulse-remote.manifest");
        resource.compile().expect("failed to embed Pulse Remote icon and manifest");
    }
}
