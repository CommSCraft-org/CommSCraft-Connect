# user-idle-time 0.7.0 with a CommSCraft patch

This directory is the published `user-idle-time` crate, version 0.7.0, from crates.io
(<https://github.com/BenjaminBrienen/user-idle-time>), used through `[patch.crates-io]` in the
workspace's `Cargo.toml`, on Windows only (the desktop client's idle time). It is dual-licensed
under MIT or Apache-2.0, as CommSCraft is; the licence texts are in [`LICENSE-MIT`](LICENSE-MIT)
and [`LICENSE-APACHE`](LICENSE-APACHE).

## What is changed

Only the place marked `CommSCraft patch`:

- `src/windows_impl.rs`: the idle time is `GetTickCount() − LASTINPUTINFO.dwTime` taken with
  `wrapping_sub` instead of `saturating_sub`. Both are 32-bit millisecond tick counts that wrap
  after 49.7 days of uptime; Microsoft documents `dwTime` as the tick count of the last input
  event (Microsoft Learn, `LASTINPUTINFO`) and the wrap of `GetTickCount` (Microsoft Learn,
  `GetTickCount`). With `saturating_sub` the idle time read 0 from the wrap until the next key or
  mouse input, so a user who had left showed as available; the difference modulo 2^32 is right
  across the wrap (for idle times below 49.7 days).

Updating the crate means taking the new version and carrying this change over (or dropping it
once the crate computes the difference across the wrap itself).
