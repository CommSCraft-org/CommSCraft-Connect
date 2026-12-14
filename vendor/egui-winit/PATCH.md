# egui-winit 0.38.0 with a CommSCraft patch

This directory is the published `egui-winit` crate, version 0.38.0, from crates.io
(<https://github.com/emilk/egui/tree/main/crates/egui-winit>), used through `[patch.crates-io]` in
the workspace's `Cargo.toml`. egui-winit is dual-licensed under MIT or Apache-2.0, as CommSCraft
is; the MIT notice is in [`LICENSE-MIT`](LICENSE-MIT), the Apache licence text is the repository's
`LICENSE-APACHE`.

## What is changed

Only the place marked `CommSCraft patch`, in `Cargo.toml`: `accesskit_winit` (the screen reader
bridge) is used without its default features. Those also switch on winit's X11 backend, and the
desktop client is Wayland only. The features kept are the Linux adapter (`accesskit_unix`, AT-SPI
over D-Bus, with `async-io`) and `rwh_06`; winit's Wayland backend comes from egui-winit's own
`wayland` feature, as before. The source code is unchanged.

Updating egui-winit means taking the new version and carrying this change over (or dropping it
once egui-winit no longer pulls in the X11 backend with the bridge).
