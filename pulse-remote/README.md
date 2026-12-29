# Pulse Remote

Pulse Remote is a native Rust desktop companion for VLC for Android. It uses egui; it does not embed a browser, WebView2, or Electron.

## Implemented so far

- Native Windows desktop window.
- Windows adapter-gateway discovery for VLC's preferred HTTPS port (8443) and nearby fallback ports.
- Manual HTTPS address entry.
- HTTPS preflight and display of the phone certificate's SHA-256 fingerprint.
- Explicit first-connection trust confirmation before requesting an OTP.
- VLC's actual OTP flow: POST `/code`, enter the six-digit code displayed by VLC on the phone, SHA-256 hash of `code + challenge`, then POST `/verify-code`.
- Session cookies retained in memory by the HTTP client for the current app session.

## Not implemented yet

Music-library browsing, artist/album/genre/favorites filters, artwork, playback commands, WebSocket updates, persistent certificate pin storage, and a verified fully-offline runtime test. The current login milestone does not yet make the Music panel functional.

## TLS trust

VLC for Android creates a local self-signed HTTPS certificate. Pulse Remote therefore allows the TLS handshake to complete only so it can display the certificate fingerprint. It does not request an OTP until the user explicitly confirms the fingerprint. The fingerprint is checked again on subsequent login requests. Only approve a fingerprint when you know the endpoint is your own phone. Trust is currently session-only.

## Build on Windows 10 x64

Install the stable Rust toolchain, then run:

    cd pulse-remote
    cargo run

For an optimized build:

    cargo build --release

The executable will be at `target\\release\\pulse-remote.exe`. The first build needs internet access to download Rust crates; the application is designed to use the local network at runtime.

## VLC compatibility

The client follows VLC for Android Remote Access authentication endpoints. VLC uses HTTPS on port 8443 by default and increments to a nearby free port when needed. The HTTP listener is not used for OTP authentication.
