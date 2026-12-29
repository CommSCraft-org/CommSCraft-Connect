//! Starting with the desktop session (XDG Autostart: a desktop entry in
//! `$XDG_CONFIG_HOME/autostart`, Desktop Application Autostart Specification 0.5).
//!
//! Security by design: the entry is written only when the user turns it on, with the path of
//! this program quoted per the Desktop Entry Specification (1.5, "The Exec key"); a path that
//! cannot be quoted safely is refused; the file is replaced, never written through a link.

use std::path::PathBuf;

/// The XDG autostart entry.
fn autostart_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("commscraft.desktop"))
}

/// Whether CommSCraft starts with the desktop session.
pub fn autostart_enabled() -> bool {
    autostart_file().is_some_and(|p| p.is_file())
}

/// Quotes a path for the Exec key: double quotes, with `"`, `` ` ``, `$` and `\` escaped; a
/// path with control characters or a `%` (field codes) is refused.
fn exec_quoted(path: &str) -> Option<String> {
    if path.chars().any(|c| c.is_control() || c == '%') {
        return None;
    }
    let mut q = String::from("\"");
    for c in path.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            q.push('\\');
        }
        q.push(c);
    }
    q.push('"');
    Some(q)
}

/// The desktop entry that starts this program.
fn entry(exe: &str) -> Option<String> {
    Some(format!(
        "[Desktop Entry]\nType=Application\nName=CommSCraft\nComment=Skype for Business client\nExec={}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        exec_quoted(exe)?
    ))
}

/// Turns starting with the session on or off.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let file = autostart_file().ok_or("no configuration directory")?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // In its own AppImage the `.AppImage` file: the running binary lies in a mount that goes
    // away when the program ends.
    let program = commscraft_client::openh264::appimage().unwrap_or(exe);
    set_autostart_at(&file, on, &program.to_string_lossy())
}

fn set_autostart_at(file: &std::path::Path, on: bool, exe: &str) -> Result<(), String> {
    if !on {
        return match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    let text = entry(exe).ok_or("the program's path cannot be quoted")?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    // A new file renamed into place, never written through a symbolic link (issue #387).
    commscraft_client::setup::replace_private(file, text.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn the_autostart_entry_is_written_and_removed() {
        let dir = std::env::temp_dir().join(format!("commscraft-autostart-{}", std::process::id()));
        let file = dir.join("autostart").join("commscraft.desktop");
        set_autostart_at(&file, true, "/usr/bin/commscraft-connect").unwrap();
        assert!(std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("[Desktop Entry]"));
        set_autostart_at(&file, false, "/usr/bin/commscraft-connect").unwrap();
        assert!(!file.exists());
        // Off when already off is fine; a path that cannot be quoted is refused.
        set_autostart_at(&file, false, "").unwrap();
        assert!(set_autostart_at(&file, true, "/tmp/%u").is_err());
        // A symbolic link where the entry goes is replaced, its target untouched (issue #387).
        let target = dir.join("other-file");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        set_autostart_at(&file, true, "/usr/bin/commscraft-connect").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(!std::fs::symlink_metadata(&file)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_exec_key_is_quoted_or_refused() {
        assert_eq!(
            exec_quoted("/opt/Comm S$craft/bin").as_deref(),
            Some("\"/opt/Comm S\\$craft/bin\"")
        );
        assert!(exec_quoted("/tmp/%f").is_none());
        assert!(exec_quoted("/tmp/a\nb").is_none());
        assert!(entry("/usr/bin/commscraft-connect")
            .unwrap()
            .contains("Exec=\"/usr/bin/commscraft-connect\""));
    }
}
