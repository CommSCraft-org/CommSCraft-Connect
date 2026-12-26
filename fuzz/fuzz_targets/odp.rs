//! OpenDocument presentations: hostile packages (Zip) and flat documents read into slides.
//! Whatever reads must give slides the meeting content accepts. Encoding pictures (slow, the
//! image crate's own decoders) is left to the reader's tests.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = commscraft_odp::read(data) {
        assert!(p.pages.len() <= usize::from(commscraft_meeting_content::slides::MAX_SLIDES));
        for page in &p.pages {
            assert!(page.slide.check(), "a slide the content refuses");
            assert!(page.notes.len() <= commscraft_odp::MAX_NOTES);
        }
    }
});
