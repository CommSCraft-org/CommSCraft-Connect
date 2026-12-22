//! RDP channel data and graphics pipeline messages (issue #489): the length checks in front of
//! IronRDP's reassembly, the surface and output budget, ZGFX decompression and IronRDP's
//! graphics pipeline client.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    commscraft_rdp_view::fuzz_graphics(data);
});
