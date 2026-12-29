# Pulse Remote

Pulse Remote is a native Rust desktop companion for VLC for Android. It uses egui; it does not embed a browser or Electron.

## Current implementation

- Native Windows desktop window and Windows adapter-gateway discovery for VLC HTTPS (8443 and nearby fallback ports).
- Manual HTTPS address entry and first-connection certificate fingerprint review.
- VLC's actual OTP flow: POST `/code`, enter the six-digit code shown by VLC, SHA-256 hash of `code + challenge`, then POST `/verify-code`.
- Session cookies retained in memory for the current app session.
- Music library lists for tracks, artists, albums, and genres using VLC's audio endpoints.
- Artist, album, and genre detail browsing.
- Play and pause controls, plus 5-second backward/forward seeking using VLC's `set-progress` command and its `longValue` parameter.
- Background polling of VLC's `/longpolling` endpoint for current title, artist, playing state, position, and duration.
- Elapsed-time display advances locally between VLC state updates.
- Loads Windows Tahoma (or Arial) as an Arabic-capable font when available, so Arabic track names are not rendered as missing-glyph squares.

## Still to do

Artwork presentation, favorites and recently-added views, a true added/download timestamp, persistent certificate-pin storage, stronger first-connection verification, and a verified fully-offline runtime test are not complete.

## TLS trust

VLC for Android creates a local self-signed HTTPS certificate. Pulse Remote currently allows the TLS handshake to complete so it can display the certificate fingerprint. It checks that fingerprint again on requests and asks for explicit approval before requesting an OTP. This first-connection trust is session-only; compare the fingerprint through a trusted channel before approving it.

## Build on Windows 10 x64

Install the stable Rust toolchain, then run:

    cd pulse-remote
    cargo run

For an optimized build:

    cargo build --release

The executable will be at `target\\release\\pulse-remote.exe`. The first build needs internet access to download Rust crates; the application is designed to use the local connection at runtime.

## VLC compatibility

The client follows VLC for Android Remote Access authentication endpoints. VLC uses HTTPS on port 8443 by default and increments to a nearby free port when needed.
