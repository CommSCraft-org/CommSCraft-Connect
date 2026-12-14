# eframe 0.38.0 with a CommSCraft patch

This directory is the published `eframe` crate, version 0.38.0, from crates.io
(<https://github.com/emilk/egui/tree/main/crates/eframe>), used through `[patch.crates-io]` in the
workspace's `Cargo.toml`. eframe is dual-licensed under MIT or Apache-2.0, as CommSCraft is; the
MIT notice is in [`LICENSE-MIT`](LICENSE-MIT), the Apache licence text is the repository's
`LICENSE-APACHE`.

## What is changed

Only the places marked `CommSCraft patch`:

- `src/native/glow_integration.rs`: when the compositor withholds a window's frames (on Wayland a
  minimized main window gets no frame callbacks, and eframe then runs only `App::logic`), the
  window's UI still runs, without painting the window itself. Immediate child viewports – the
  conversation, call and options windows – are drawn inline in their parent's pass on their own
  surfaces, so they keep being painted, answer input and can be opened, and the app goes on
  reacting (an incoming call opens its window). Without it, minimizing the main window froze every
  other window until it was restored.
- `src/native/run.rs`: that pass runs in the event loop's context (it may now open windows), and
  it starts after 40 ms instead of 250 ms, so child windows keep 15 frames per second of video.
  A window that is shown gets its frame callbacks long before, so nothing changes for it.

Updating eframe means taking the new version and carrying these changes over (or dropping them
once eframe paints child viewports of a hidden parent itself).
