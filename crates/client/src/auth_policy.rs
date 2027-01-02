//! The administrator's authentication policy (issue #488, SR-90): which mechanisms a sign-in
//! may use, per account and service. One file at a fixed place – not found through an
//! environment variable, so a user cannot point the client elsewhere – owned by root and
//! writable by nobody else, in a directory of the same kind (on Windows
//! `CommSCraft-Connect\auth-policy.conf` in the Program Files known folder, where only
//! administrators may create anything; it and its directory owned by the system, the
//! administrators or TrustedInstaller, whom alone they let change them):
//!
//! ```text
//! # service  account             mechanisms
//! sip        *@contoso.test      kerberos
//! web        *@contoso.test      kerberos
//! *          alice@contoso.test  kerberos, tls-dsk
//! ```
//!
//! - service: `sip` (the registration), `web` (address book, photos, Exchange, UCWA, the
//!   certificate and web ticket services) or `*` (both);
//! - account: `user@domain`, `*@domain` or `*` (case does not matter);
//! - mechanisms: `kerberos`, `ntlm`, `tls-dsk`, `oauth` (an identity provider token).
//!
//! Per service the most specific line wins (an exact account before `*@domain` before `*`, then
//! a named service before `*`); lines of the same rank allow only what all of them allow. An
//! account without a line keeps every mechanism (the compatibility behaviour). A file that is
//! there but unsafe or invalid ends the sign-in: fail closed, never "no policy".

use commscraft_register::{AuthPolicy, Mechanisms};
use std::path::Path;

/// The policy's folder and file under the Program Files known folder (Windows).
#[cfg(windows)]
const POLICY_DIR: &str = "CommSCraft-Connect";
#[cfg(windows)]
const POLICY_NAME: &str = "auth-policy.conf";

/// The policy file (Unix; on Windows see [`policy_files`]).
pub const SYSTEM_FILE: &str = "/etc/xdg/CommSCraft-Connect/auth-policy.conf";
/// The policy file of versions before the name CommSCraft Connect: read when [`SYSTEM_FILE`]
/// does not exist, so a policy is never lost with the new name (SR-90).
pub const LEGACY_SYSTEM_FILE: &str = "/etc/xdg/CommSCraft/auth-policy.conf";
/// The largest policy read, and the most lines (design: a few lines per domain).
const MAX_FILE: u64 = 64 * 1024;
const MAX_LINES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Sip,
    Web,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Account {
    Exact(String),
    Domain(String),
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    service: Service,
    account: Account,
    allowed: Mechanisms,
}

/// The parsed policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules(Vec<Rule>);

fn mechanisms(words: &[&str], line: usize) -> Result<Mechanisms, String> {
    let mut m = Mechanisms::NONE;
    for w in words
        .iter()
        .flat_map(|w| w.split(','))
        .map(str::trim)
        .filter(|w| !w.is_empty())
    {
        match w.to_ascii_lowercase().as_str() {
            "kerberos" => m.kerberos = true,
            "ntlm" => m.ntlm = true,
            "tls-dsk" => m.tls_dsk = true,
            "oauth" => m.oauth = true,
            _ => return Err(format!("line {line}: unknown mechanism")),
        }
    }
    if m == Mechanisms::NONE {
        return Err(format!("line {line}: no mechanism"));
    }
    Ok(m)
}

fn account(word: &str, line: usize) -> Result<Account, String> {
    let w = word.trim_start_matches("sip:").to_ascii_lowercase();
    if w == "*" {
        return Ok(Account::Any);
    }
    let bad = || format!("line {line}: account is not user@domain, *@domain or *");
    let (user, domain) = w.split_once('@').ok_or_else(bad)?;
    let dns = !domain.is_empty()
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    if !dns || user.is_empty() || (user.contains('*') && user != "*") || user.contains('@') {
        return Err(bad());
    }
    Ok(if user == "*" {
        Account::Domain(domain.to_string())
    } else {
        Account::Exact(w)
    })
}

/// Parses the policy text; any line that is not understood is an error.
pub fn parse(text: &str) -> Result<Rules, String> {
    // A UTF-8 byte order mark, as Windows tools write one, is no part of the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rules = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        if line > MAX_LINES {
            return Err("too many lines".into());
        }
        let content = raw.split('#').next().unwrap_or_default().trim();
        if content.is_empty() {
            continue;
        }
        let words: Vec<&str> = content.split_whitespace().collect();
        let (Some(service), Some(who), Some(rest)) = (words.first(), words.get(1), words.get(2..))
        else {
            return Err(format!(
                "line {line}: service, account and mechanisms expected"
            ));
        };
        if rest.is_empty() {
            return Err(format!("line {line}: no mechanism"));
        }
        let service = match service.to_ascii_lowercase().as_str() {
            "sip" => Service::Sip,
            "web" => Service::Web,
            "*" => Service::Both,
            _ => return Err(format!("line {line}: unknown service")),
        };
        rules.push(Rule {
            service,
            account: account(who, line)?,
            allowed: mechanisms(rest, line)?,
        });
    }
    Ok(Rules(rules))
}

impl Rules {
    /// The mechanisms of one service for `aor`.
    fn resolve(&self, aor: &str, web: bool) -> Mechanisms {
        let me = aor.trim_start_matches("sip:").to_ascii_lowercase();
        let domain = me.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        let rank = |r: &Rule| -> Option<(u8, u8)> {
            let account = match &r.account {
                Account::Exact(a) if *a == me => 2,
                Account::Domain(d) if !domain.is_empty() && d == domain => 1,
                Account::Any => 0,
                _ => return None,
            };
            let service = match (r.service, web) {
                (Service::Sip, false) | (Service::Web, true) => 1,
                (Service::Both, _) => 0,
                _ => return None,
            };
            Some((account, service))
        };
        let best = self.0.iter().filter_map(rank).max();
        let Some(best) = best else {
            return Mechanisms::ALL;
        };
        self.0
            .iter()
            .filter(|r| rank(r) == Some(best))
            .fold(Mechanisms::ALL, |m, r| m.narrow(r.allowed))
    }

    /// The policy of the account `aor`.
    pub fn for_account(&self, aor: &str) -> AuthPolicy {
        AuthPolicy {
            sip: self.resolve(aor, false),
            web: self.resolve(aor, true),
        }
    }
}

/// Reads the policy at `path`, which must belong to `owner` (root, 0) and be writable by
/// nobody else, as must its directory. `Ok(None)` when there is no file.
#[cfg(unix)]
pub fn load_from(path: &Path, owner: u32) -> Result<Option<Rules>, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let unsafe_file = |what: &str| format!("the authentication policy {}: {what}", path.display());
    let dir = path.parent().ok_or_else(|| unsafe_file("no directory"))?;
    match std::fs::metadata(dir) {
        Ok(d) => {
            if d.uid() != owner || d.mode() & 0o022 != 0 {
                return Err(unsafe_file(
                    "its directory is not owned by root or is writable by others",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unsafe_file(&e.to_string())),
    }
    let file =
        match crate::private_file::sys::no_follow_read(std::fs::OpenOptions::new().read(true))
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(unsafe_file(&e.to_string())),
        };
    let meta = file.metadata().map_err(|e| unsafe_file(&e.to_string()))?;
    if !meta.is_file() {
        return Err(unsafe_file("not a regular file"));
    }
    if meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(unsafe_file("not owned by root or writable by others"));
    }
    if meta.len() > MAX_FILE {
        return Err(unsafe_file("too large"));
    }
    let mut text = String::new();
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| unsafe_file(&e.to_string()))?;
    if text.len() as u64 > MAX_FILE {
        return Err(unsafe_file("too large"));
    }
    parse(&text).map(Some).map_err(|e| unsafe_file(&e))
}

/// The policy files in the order they are read: on Windows the one under Program Files, on
/// Unix [`SYSTEM_FILE`], then [`LEGACY_SYSTEM_FILE`].
fn policy_files() -> Result<Vec<std::path::PathBuf>, String> {
    #[cfg(windows)]
    return Ok(vec![crate::private_file::sys::program_files()
        .ok_or("the authentication policy: the Program Files folder is unknown")?
        .join(POLICY_DIR)
        .join(POLICY_NAME)]);
    #[cfg(not(windows))]
    Ok([SYSTEM_FILE, LEGACY_SYSTEM_FILE]
        .iter()
        .map(std::path::PathBuf::from)
        .collect())
}

/// The administrator's policy for `aor` ([`policy_files`]); without the file every mechanism.
pub fn for_account(aor: &str) -> Result<AuthPolicy, String> {
    let files = policy_files()?;
    let files: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
    Ok(first_policy(&files, 0)?
        .map(|r| r.for_account(aor))
        .unwrap_or_default())
}

/// Windows: reads the policy at `path` when the administrators alone control it and its
/// directory (`private_file::sys::read_administrators_file`; the owner argument is Unix's).
/// `Ok(None)` when there is none.
#[cfg(windows)]
pub fn load_from(path: &Path, _: u32) -> Result<Option<Rules>, String> {
    let refused = |what: &str| format!("the authentication policy {}: {what}", path.display());
    let Some(data) = crate::private_file::sys::read_administrators_file(path, MAX_FILE)
        .map_err(|e| format!("the authentication policy {e}"))?
    else {
        return Ok(None);
    };
    let text = String::from_utf8(data).map_err(|_| refused("not UTF-8"))?;
    parse(&text).map(Some).map_err(|e| refused(&e))
}

/// The first of `files` that exists, read under the rules of [`load_from`]; a file that exists
/// but is refused stops here (fail closed), it never falls through to an older one.
fn first_policy(files: &[&Path], owner: u32) -> Result<Option<Rules>, String> {
    for f in files {
        if let Some(p) = load_from(f, owner)? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const POLICY: &str = "# strict for contoso, Alice may use her certificate too
sip   *@contoso.test       kerberos
web   *@Contoso.test       kerberos   # comment
*     sip:alice@contoso.test  kerberos, tls-dsk
*     *                    kerberos ntlm tls-dsk oauth
";

    /// SR-90: the most specific line wins per service; an account without a line keeps all.
    #[test]
    fn the_most_specific_line_decides() {
        let r = parse(POLICY).unwrap();
        let bob = r.for_account("sip:Bob@contoso.test");
        assert_eq!(bob.sip, Mechanisms::KERBEROS_ONLY);
        assert_eq!(bob.web, Mechanisms::KERBEROS_ONLY);
        let alice = r.for_account("sip:alice@contoso.test");
        let kt = Mechanisms {
            kerberos: true,
            tls_dsk: true,
            ..Mechanisms::NONE
        };
        assert_eq!((alice.sip, alice.web), (kt, kt));
        assert_eq!(
            r.for_account("sip:eve@fabrikam.test"),
            AuthPolicy::default()
        );
        // A sub-domain is another domain.
        assert_eq!(r.for_account("sip:x@eu.contoso.test").sip, Mechanisms::ALL);
        assert_eq!(
            parse("").unwrap().for_account("sip:a@b.test"),
            AuthPolicy::default()
        );
        // Lines of the same rank allow only what all of them allow.
        let two = parse("sip *@c.test kerberos ntlm\nsip *@c.test ntlm tls-dsk\n").unwrap();
        assert_eq!(
            two.for_account("sip:a@c.test").sip,
            Mechanisms {
                ntlm: true,
                ..Mechanisms::NONE
            }
        );
    }

    /// SR-90: anything not understood is an error, never an empty policy.
    #[test]
    fn invalid_policies_are_refused() {
        for bad in [
            "sip *@c.test",
            "sip *@c.test kerberoz",
            "smtp *@c.test kerberos",
            "sip a*@c.test kerberos",
            "sip c.test kerberos",
            "sip *@ kerberos",
            "sip a@b@c.test kerberos",
            "sip *@c_d.test kerberos",
            "sip *@c.test ,",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&"# x\n".repeat(MAX_LINES + 1)).is_err());
        // A byte order mark at the start is no part of the first word; elsewhere it is.
        assert!(parse("\u{feff}sip *@c.test kerberos\n").is_ok());
        assert!(parse("sip *@c.test \u{feff}kerberos\n").is_err());
    }

    /// SR-90 with the new name: the policy under `CommSCraft-Connect` comes first; without it
    /// the one of earlier versions under `CommSCraft` applies; a new file that is refused stops
    /// there and never falls back to the old one.
    #[cfg(unix)]
    #[test]
    fn the_new_policy_comes_first_and_the_old_one_still_applies() {
        use std::os::unix::fs::PermissionsExt;
        let me = crate::private_file::sys::me();
        let base = std::env::temp_dir().join(format!("cc-auth-first-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (new_dir, old_dir) = (base.join("CommSCraft-Connect"), base.join("CommSCraft"));
        for d in [&new_dir, &old_dir] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (new, old) = (
            new_dir.join("auth-policy.conf"),
            old_dir.join("auth-policy.conf"),
        );
        let files = [new.as_path(), old.as_path()];
        assert_eq!(first_policy(&files, me), Ok(None), "no policy at all");
        std::fs::write(&old, POLICY).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        let rules = first_policy(&files, me).unwrap().unwrap();
        assert_eq!(
            rules.for_account("sip:bob@contoso.test").sip,
            Mechanisms::KERBEROS_ONLY,
            "the old file applies"
        );
        std::fs::write(&new, "sip *@other.test kerberos\n").unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).unwrap();
        let rules = first_policy(&files, me).unwrap().unwrap();
        assert_eq!(
            rules.for_account("sip:bob@contoso.test"),
            AuthPolicy::default(),
            "the new file wins"
        );
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(first_policy(&files, me).is_err(), "refused, no fallback");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SR-90: the file must belong to the owner and be writable by nobody else, as must its
    /// directory; a link, a directory or an oversized file is refused; no file is no policy.
    #[cfg(unix)]
    #[test]
    fn only_a_protected_file_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let me = crate::private_file::sys::me();
        let base = std::env::temp_dir().join(format!("cc-auth-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("CommSCraft");
        let file = dir.join("auth-policy.conf");
        assert_eq!(load_from(&file, me), Ok(None), "no directory");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(load_from(&file, me), Ok(None), "no file");
        std::fs::write(&file, POLICY).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let rules = load_from(&file, me).unwrap().unwrap();
        assert_eq!(
            rules.for_account("sip:bob@contoso.test").sip,
            Mechanisms::KERBEROS_ONLY
        );
        // Another owner (as root's file would be for this test user) is refused.
        assert!(load_from(&file, me.wrapping_add(1)).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load_from(&file, me).is_err(), "group-writable file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            load_from(&file, me).is_err(),
            "directory writable by others"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&file, "sip *@c.test kerberoz\n").unwrap();
        assert!(load_from(&file, me).is_err(), "invalid content");
        std::fs::remove_file(&file).unwrap();
        let elsewhere = base.join("other.conf");
        std::fs::write(&elsewhere, POLICY).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert!(load_from(&file, me).is_err(), "link");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(load_from(&file, me).is_err(), "directory");
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, "#".repeat(MAX_FILE as usize + 1)).unwrap();
        assert!(load_from(&file, me).is_err(), "too large");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Runs `icacls` on `path` with `args` (S-1-5-18 the system, S-1-5-32-544 the
    /// administrators, S-1-5-32-545 the users).
    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) {
        let ok = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "icacls {args:?}");
    }

    /// Whether this process runs elevated (the high mandatory level, S-1-16-12288, in its
    /// token): giving a file to the administrators (`icacls /setowner`) needs it.
    #[cfg(windows)]
    fn elevated() -> bool {
        std::process::Command::new("whoami")
            .arg("/groups")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("S-1-16-12288"))
    }

    /// SR-90 on Windows: the policy is used when the administrators alone control it and its
    /// directory; no directory or no file is no policy; a directory others may change, a file
    /// others may change or one that is not theirs ends the sign-in.
    ///
    /// Environment: the test makes the administrators the owner, which only an elevated
    /// process may do. The CI runners are elevated, and there (`CI` set) the test must run; a
    /// developer's unelevated session says so and leaves it out.
    #[cfg(windows)]
    #[test]
    fn only_the_administrators_policy_counts() {
        if !elevated() {
            assert!(
                std::env::var_os("CI").is_none(),
                "the CI runner must run this test elevated"
            );
            eprintln!("left out: needs an elevated process (icacls /setowner)");
            return;
        }
        let dir = std::env::temp_dir().join(format!("cs-policy-win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("auth-policy.conf");
        assert_eq!(
            load_from(&dir.join("none").join("auth-policy.conf"), 0),
            Ok(None),
            "no directory"
        );
        // A byte order mark as Windows tools write it.
        std::fs::write(&file, "\u{feff}sip *@contoso.test kerberos\n").unwrap();
        // The administrators' directory and file, readable by the users. The temporary
        // directory carries an explicit entry for this user, which `/inheritance:r` keeps: it
        // is taken away, as a user with full access may change the directory.
        let me = std::env::var("USERNAME").unwrap();
        let admins = ["/setowner", "*S-1-5-32-544"];
        icacls(&dir, &admins);
        icacls(&file, &admins);
        icacls(
            &dir,
            &[
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
        );
        icacls(&dir, &["/remove:g", &me]);
        icacls(&file, &["/remove:g", &me]);
        // Full access for this user: the directory is not theirs alone.
        icacls(&dir, &["/grant", &format!("{me}:(OI)(CI)F")]);
        assert!(load_from(&file, 0).is_err(), "directory open to this user");
        icacls(&dir, &["/remove:g", &me]);
        icacls(
            &file,
            &[
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
                "*S-1-5-32-545:R",
            ],
        );
        // On failure the access lists as icacls shows them.
        let shown = |p: &Path| {
            String::from_utf8_lossy(
                &std::process::Command::new("icacls")
                    .arg(p)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .into_owned()
        };
        let rules = match load_from(&file, 0) {
            Ok(Some(r)) => r,
            other => panic!("{other:?}\n{}\n{}", shown(&dir), shown(&file)),
        };
        // No file in the administrators' directory: no policy.
        let other = dir.join("other.conf");
        assert_eq!(load_from(&other, 0), Ok(None), "no file");
        assert_eq!(
            rules.for_account("sip:bob@contoso.test").sip,
            Mechanisms::KERBEROS_ONLY
        );
        // Others may write it: refused.
        icacls(&file, &["/grant", "*S-1-5-32-545:W"]);
        assert!(load_from(&file, 0).is_err(), "writable by the users");
        icacls(&file, &["/remove:g", "*S-1-5-32-545"]);
        assert!(load_from(&file, 0).unwrap().is_some());
        // Others may delete what is in the directory: refused.
        icacls(&dir, &["/grant", "*S-1-5-32-545:(DC)"]);
        assert!(load_from(&file, 0).is_err(), "directory open to the users");
        icacls(&dir, &["/remove:g", "*S-1-5-32-545"]);
        assert!(load_from(&file, 0).unwrap().is_some());
        // A file a user owns is not the administrators': refused.
        icacls(&file, &["/setowner", &me]);
        assert!(load_from(&file, 0).is_err(), "a user's file");
        // A directory a user owns: refused, whatever is inside.
        icacls(&file, &admins);
        icacls(&dir, &["/setowner", &me]);
        assert!(load_from(&file, 0).is_err(), "a user's directory");
        icacls(&dir, &["/reset", "/T"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
