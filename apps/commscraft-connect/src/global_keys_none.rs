//! No global shortcuts on this platform yet (Windows): the shortcuts inside the window stay;
//! the same type as `global_keys`.

use commscraft_ui::GlobalKey;

/// Binds nothing; [`GlobalKeys::take`] stays empty.
pub struct GlobalKeys;

impl GlobalKeys {
    pub fn start(_: &str, _: &str, _: crate::desktop::Repaint) -> GlobalKeys {
        GlobalKeys
    }

    pub fn take(&self) -> Vec<GlobalKey> {
        Vec::new()
    }
}
