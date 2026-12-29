# Pulse Remote

Pulse Remote is a lightweight, native Windows desktop companion for VLC for Android.

## Goals

- Rust application with a simple native GUI.
- No Electron, embedded browser, or WebView2.
- Detect VLC for Android over a local USB-tethered network.
- Browse the phone's music library with filters.
- Control playback from Windows.
- Work without an internet connection after installation.

## Current status

This is the initial desktop scaffold. It currently provides:

- A native egui window.
- Windows network-adapter inspection.
- A first-pass scan of adapter gateways for VLC's usual HTTP/HTTPS listener ports.
- A manual address field for the upcoming connection layer.

Not implemented yet: VLC login/session handling, library loading, filters backed by phone data, playback commands, artwork, and a verified fully-offline workflow. A detected open port is only a candidate; it is not yet proof that VLC is responding.

## Build on Windows 10 x64

Install the stable Rust toolchain, then run:

    cd pulse-remote
    cargo run

For an optimized build:

    cargo build --release

The executable will be at target\release\pulse-remote.exe.

The first build needs internet access to download Rust crates. The application is being designed to use only the local network at runtime.

## VLC compatibility

The companion targets the Remote Access server built into compatible versions of VLC for Android. The server uses local HTTP and HTTPS listeners and may choose a nearby free port if its preferred port is occupied. Authentication and the exact API contract must be implemented before the desktop client can control playback.
