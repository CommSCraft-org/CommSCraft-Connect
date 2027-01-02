//! Starting when the user logs on to Windows: a string value under the user's own
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key (the same functions as
//! `autostart` elsewhere).
//!
//! Security by design: written only when the user turns it on, removed when off; the program's
//! path in double quotes, so no part of a path with spaces is started as another program; a
//! path with a quote or a control character is refused. The option shows on only when the
//! value starts this very program (a value left by an older copy in another folder shows off,
//! and turning the option on writes this program's path) and Windows has not been told to skip
//! it.
//!
//! The "Startup apps" switch of Settings and Task Manager (inference, from observing Windows:
//! Microsoft does not document it): a binary value of the same name under
//! `…\Explorer\StartupApproved\Run`, whose first byte is odd when the entry is turned off
//! there. Turning the option on removes that value, so the entry runs again; one turned off
//! there shows off here.

/// The user's Run key (the user's own, writable by the user alone) and the value naming us.
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "CommSCraft Connect";
/// Where Settings and Task Manager keep their "Startup apps" switch (inference, see above).
const APPROVED_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// Whether this program starts when the user logs on.
pub fn autostart_enabled() -> bool {
    std::env::current_exe().is_ok_and(|exe| starts(RUN_VALUE, &exe.to_string_lossy()))
}

/// Whether the value `name` starts `exe` and is not turned off in "Startup apps".
fn starts(name: &str, exe: &str) -> bool {
    run_value(name).as_deref() == Some(quoted(exe).as_str()) && !skipped(name)
}

fn quoted(exe: &str) -> String {
    format!("\"{exe}\"")
}

/// Whether "Startup apps" turned the entry off (the first byte of its value odd).
fn skipped(name: &str) -> bool {
    windows_registry::CURRENT_USER
        .open(APPROVED_KEY)
        .and_then(|k| k.get_value(name))
        .is_ok_and(|v| v.first().is_some_and(|b| b & 1 == 1))
}

/// A value under the Run key, if there is one.
fn run_value(name: &str) -> Option<String> {
    windows_registry::CURRENT_USER
        .open(RUN_KEY)
        .and_then(|k| k.get_string(name))
        .ok()
}

/// What removing a value that is not there answers: `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`,
/// a failure (1) of `FACILITY_WIN32` (7) with the code 2.
const NOT_THERE: windows_result::HRESULT = windows_result::HRESULT::from_components(1, 7, 2);

/// Turns starting at logon on or off: this program's path in double quotes under the Run key.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    set_run_value(RUN_VALUE, on, &exe.to_string_lossy())
}

fn set_run_value(name: &str, on: bool, exe: &str) -> Result<(), String> {
    let key = windows_registry::CURRENT_USER
        .create(RUN_KEY)
        .map_err(|e| e.to_string())?;
    if !on {
        return remove(&key, name);
    }
    if exe.is_empty() || exe.chars().any(|c| c == '"' || c.is_control()) {
        return Err("the program's path cannot be quoted".into());
    }
    key.set_string(name, quoted(exe))
        .map_err(|e| e.to_string())?;
    // Turned off in "Startup apps" earlier: on again (no such key is fine).
    // Opened for writing (`open` alone reads only).
    match windows_registry::CURRENT_USER
        .options()
        .read()
        .write()
        .open(APPROVED_KEY)
    {
        Ok(approved) => remove(&approved, name),
        Err(_) => Ok(()),
    }
}

/// Removes a value; one that is not there is fine.
fn remove(key: &windows_registry::Key, name: &str) -> Result<(), String> {
    match key.remove_value(name) {
        Err(e) if e.code() != NOT_THERE => Err(e.to_string()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The "not there" answer is the one Windows gives for a missing value.
    #[test]
    fn not_there_is_file_not_found() {
        assert_eq!(NOT_THERE.0 as u32, 0x8007_0002);
    }

    /// The runner's own Run key, under a value of the test's own: written quoted, read, removed
    /// (twice is fine); a path with a quote is refused; a value for another program or one
    /// turned off in "Startup apps" counts as off, and turning on clears that switch.
    #[test]
    fn the_run_value_is_written_and_removed() {
        let name = format!("CommSCraft Connect test {}", std::process::id());
        let exe = r"C:\Program Files\CommSCraft Connect\commscraft-connect.exe";
        set_run_value(&name, true, exe).unwrap();
        assert!(starts(&name, exe));
        assert_eq!(run_value(&name), Some(quoted(exe)));
        assert!(
            !starts(&name, r"C:\Other\commscraft-connect.exe"),
            "another copy's value"
        );

        let approved = windows_registry::CURRENT_USER.create(APPROVED_KEY).unwrap();
        let off = [3u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        approved
            .set_bytes(&name, windows_registry::Type::Bytes, &off)
            .unwrap();
        assert!(!starts(&name, exe), "turned off in Startup apps");
        set_run_value(&name, true, exe).unwrap();
        assert!(starts(&name, exe), "on again");
        assert!(approved.get_value(&name).is_err());

        set_run_value(&name, false, exe).unwrap();
        assert!(run_value(&name).is_none());
        set_run_value(&name, false, exe).unwrap();
        assert!(set_run_value(&name, true, "C:\\a\" b.exe").is_err());
        assert!(run_value(&name).is_none());
    }
}
