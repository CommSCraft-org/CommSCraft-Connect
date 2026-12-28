//! Cisco's OpenH264 binary for the AppImage: H.264 is what Skype for Business sends and expects,
//! and Cisco pays the H.264 patent royalties only for its own binary, fetched by the user from
//! Cisco (<https://www.openh264.org/BINARY_LICENSE.txt>). So the AppImage carries a stand-in
//! library with the same interface that encodes nothing (noopenh264), and this module downloads
//! Cisco's release on the user's request, checks it (the archive's and the library's SHA-256, both
//! pinned here) and keeps it in `$XDG_DATA_HOME/CommSCraft/openh264/`. The AppImage's start
//! script checks the library's SHA-256 again and puts the directory first in the library path,
//! so the next start uses it. Distribution packages and the Flatpak bring their own H.264
//! encoder and never use this.
//!
//! On Windows the program's FFmpeg loads `openh264-8.dll` from the program's folder when the
//! program starts (the folder comes first in Windows' search order): the checked DLL is put
//! there in the stand-in's place, which is kept beside it under another name (a loaded DLL can be
//! renamed, not overwritten), and the next start uses it. Whoever can write that folder can also
//! replace the program itself, so the folder is the boundary of trust, as for the program; a
//! folder the user cannot write (an installation by an administrator) is refused.

use commscraft_net::download::{download, Connector, DownloadError, Fetch};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The text Cisco's licence asks to show wherever the codec is offered.
pub const NOTICE: &str = "OpenH264 Video Codec provided by Cisco Systems, Inc.";
/// The licence of Cisco's binary.
pub const LICENCE_URL: &str = "https://www.openh264.org/BINARY_LICENSE.txt";

/// One release of Cisco's binary for one architecture.
#[derive(Debug, Clone, Copy)]
pub struct Binary {
    /// The release.
    pub version: &'static str,
    /// The library's name, the one the AppImage's FFmpeg needs.
    pub soname: &'static str,
    /// Where Cisco serves it.
    pub url: &'static str,
    /// The bzip2 archive Cisco serves: size and SHA-256 (hex).
    pub archive_size: u64,
    /// See `archive_size`.
    pub archive_sha256: &'static str,
    /// The library inside (Cisco's signed SHA-256 file names this value).
    pub size: u64,
    /// See `size`.
    pub sha256: &'static str,
}

/// Cisco OpenH264 2.7.0 for x86-64 (the AppImage's architecture). Its interface is the one the
/// stand-in the AppImage's FFmpeg is built against (noopenh264 2.6.0) declares: the headers
/// differ only in the version numbers.
pub const X86_64: Binary = Binary {
    version: "2.7.0",
    soname: "libopenh264.so.8",
    url: "https://ciscobinary.openh264.org/libopenh264-2.7.0-linux64.8.so.bz2",
    archive_size: 628_667,
    archive_sha256: "44ad0dd2c5af2bac84d26f89f2eb4e268708b8739323d15d33837f7221ce4980",
    size: 1_701_040,
    sha256: "1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3",
};

/// Cisco OpenH264 2.7.0 for 64-bit Windows: the DLL takes the place of the stand-in the Windows
/// FFmpeg is built against (`openh264-8.dll`, packaging/windows/ffmpeg-lgpl.sh, which exports
/// exactly this DLL's functions), beside the program (`install_beside`).
pub const WIN64: Binary = Binary {
    version: "2.7.0",
    soname: "openh264-8.dll",
    url: "https://ciscobinary.openh264.org/openh264-2.7.0-win64.dll.bz2",
    archive_size: 456_237,
    archive_sha256: "7073fda55e904ac515f787d9728c4bcf9965ec7c91c9f84eae3f260ef9b9b37c",
    size: 975_352,
    sha256: "0ef5e7f3b38753b15c13afa0418d4d7805fa228e6adfd3e425bbf758cff1c288",
};

/// Cisco's binary for this machine, if Cisco builds one and CommSCraft uses it there: the AppImage
/// (Linux, x86-64) and the Windows program (x86-64).
pub fn binary() -> Option<&'static Binary> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some(&WIN64)
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(&X86_64)
    } else {
        None
    }
}

/// The `.AppImage` file this program runs from: its runtime sets `APPIMAGE` (the file) and
/// `APPDIR` (its mount), and the running binary must lie in that mount – both variables are
/// inherited by every program an AppImage starts, also by a packaged CommSCraft.
pub fn appimage() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    appimage_of(
        std::env::var_os("APPIMAGE"),
        std::env::var_os("APPDIR"),
        &exe,
    )
}

fn appimage_of(
    image: Option<std::ffi::OsString>,
    appdir: Option<std::ffi::OsString>,
    exe: &Path,
) -> Option<PathBuf> {
    let (image, appdir) = (PathBuf::from(image?), PathBuf::from(appdir?));
    let ours = image.is_absolute() && appdir.is_absolute() && exe.starts_with(&appdir);
    (ours && image.is_file()).then_some(image)
}

/// Whether this program runs from its own AppImage.
pub fn in_appimage() -> bool {
    appimage().is_some()
}

/// Where the library is kept.
pub fn dir() -> Option<PathBuf> {
    crate::models::data_dir().map(|d| d.join("openh264"))
}

/// Whether the library is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Not downloaded (or the file there is not Cisco's).
    Missing,
    /// Downloaded and checked; the next start uses it.
    Installed,
    /// This process uses it.
    Active,
}

/// The state of `b` in `dir`; `maps` is this process's `/proc/self/maps` (empty if unknown).
pub fn status_in(dir: &Path, b: &Binary, maps: &str) -> Status {
    let file = dir.join(b.soname);
    if !verified(&file, b) {
        return Status::Missing;
    }
    let loaded = file
        .to_str()
        .is_some_and(|f| maps.lines().any(|l| l.ends_with(f)));
    if loaded {
        Status::Active
    } else {
        Status::Installed
    }
}

/// This process's state of Cisco's library (the AppImage's, Linux; on Windows see
/// `beside_is_cisco`).
pub fn status() -> Option<Status> {
    let (dir, b) = (dir()?, binary()?);
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    Some(status_in(&dir, b, &maps))
}

/// A regular file (not a link) of the expected size and SHA-256.
fn verified(file: &Path, b: &Binary) -> bool {
    let regular = is_regular(file) && std::fs::metadata(file).is_ok_and(|m| m.len() == b.size);
    regular
        && commscraft_net::download::file_sha256(file)
            .is_ok_and(|s| Some(s) == crate::models::unhex(b.sha256))
}

/// Only Cisco's download host.
fn allowed_host(h: &str) -> bool {
    h == "ciscobinary.openh264.org"
}

/// Downloads `b` from Cisco into `dir`, checks the archive and the library, and puts the library
/// in place (written as a new private file, never through a link). `progress(done, total)`
/// returning `false` cancels.
pub fn install_in(
    connector: &dyn Connector,
    dir: &Path,
    b: &Binary,
    user_agent: &str,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<(), DownloadError> {
    // Only for its owner (the start script loads code from it).
    crate::private_file::ensure_dir(dir).map_err(std::io::Error::other)?;
    let library = fetch_checked(connector, dir, b, user_agent, progress)?;
    crate::setup::replace_private(&dir.join(b.soname), &library)?;
    Ok(())
}

/// Downloads `b`'s archive into `dir` (a partial file, removed again) and returns the library
/// inside once its size and SHA-256 are Cisco's.
fn fetch_checked(
    connector: &dyn Connector,
    dir: &Path,
    b: &Binary,
    user_agent: &str,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<Vec<u8>, DownloadError> {
    let check = |what: &str| DownloadError::Check(what.to_string());
    let archive = dir.join(format!("{}.bz2.partial", b.soname));
    let fetch = Fetch {
        url: b.url,
        size: b.archive_size,
        sha256: crate::models::unhex(b.archive_sha256).ok_or_else(|| check("archive checksum"))?,
        user_agent,
        allow: &allowed_host,
    };
    download(connector, &fetch, &archive, progress)?;
    // Decompressed at most one byte beyond the expected size: a bigger library is refused
    // without being held whole.
    let mut library = Vec::new();
    let unpacked = bzip2::read::BzDecoder::new(std::fs::File::open(&archive)?)
        .take(b.size.saturating_add(1))
        .read_to_end(&mut library);
    let _ = std::fs::remove_file(&archive);
    unpacked.map_err(|e| check(&format!("archive: {e}")))?;
    let sum: [u8; 32] =
        sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&library)).into();
    if library.len() as u64 != b.size || Some(sum) != crate::models::unhex(b.sha256) {
        return Err(check("the library is not Cisco's release"));
    }
    Ok(library)
}

/// The folder of the running program (Windows: where its DLLs are loaded from).
pub fn program_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

/// Beside the program: the stand-in while Cisco's DLL is in its place, a DLL set aside until it
/// can be removed (a loaded DLL cannot be deleted), and the new DLL before it goes in place.
fn beside(dir: &Path, b: &Binary, what: &str) -> PathBuf {
    dir.join(format!("{}.{what}", b.soname))
}

/// The DLL beside the program is Cisco's release (size and SHA-256), not the stand-in.
pub fn beside_is_cisco(dir: &Path, b: &Binary) -> bool {
    verified(&dir.join(b.soname), b)
}

/// Downloads `b` from Cisco, checks archive and DLL, and puts the DLL in place of the one in
/// `dir` (the program's folder), which is kept as `….stand-in` the first time; the next start
/// of the program uses it. Nothing in `dir` changes unless the download is Cisco's.
pub fn install_beside(
    connector: &dyn Connector,
    dir: &Path,
    b: &Binary,
    user_agent: &str,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<(), DownloadError> {
    remove_replaced(dir, b);
    if beside_is_cisco(dir, b) {
        return Ok(());
    }
    let library = fetch_checked(connector, dir, b, user_agent, progress)?;
    let (dll, stand_in) = (dir.join(b.soname), beside(dir, b, "stand-in"));
    let new = beside(dir, b, "new");
    write_new(&new, &library)?;
    let swapped = (|| {
        let moved = if is_regular(&stand_in) {
            // A stand-in is kept already: the file in its place is no Cisco release (checked
            // above), so it goes.
            set_aside(dir, b, &dll)?
        } else if is_regular(&dll) {
            std::fs::rename(&dll, &stand_in)?;
            Some(stand_in.clone())
        } else {
            None
        };
        put_in_place(&new, &dll, moved)
    })();
    if swapped.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    swapped?;
    if !beside_is_cisco(dir, b) {
        return Err(DownloadError::Check(
            "the DLL in place is not Cisco's release".into(),
        ));
    }
    Ok(())
}

/// Puts the stand-in back in Cisco's DLL's place (the next start uses it again); Cisco's DLL is
/// set aside and removed once no program has it loaded.
pub fn remove_beside(dir: &Path, b: &Binary) -> std::io::Result<()> {
    let (dll, stand_in) = (dir.join(b.soname), beside(dir, b, "stand-in"));
    if !is_regular(&stand_in) {
        return Ok(());
    }
    let moved = set_aside(dir, b, &dll)?;
    put_in_place(&stand_in, &dll, moved)?;
    remove_replaced(dir, b);
    Ok(())
}

/// Renames `from` to `dll`; if that fails (a scanner holding the new file, for example), the file
/// `moved` away from `dll` before goes back, so the program always finds a DLL to start with.
fn put_in_place(from: &Path, dll: &Path, moved: Option<PathBuf>) -> std::io::Result<()> {
    std::fs::rename(from, dll).inspect_err(|_| {
        if let Some(m) = moved {
            let _ = std::fs::rename(m, dll);
        }
    })
}

/// A regular file, not a link.
fn is_regular(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

/// Writes `data` as a new file (an existing one, or a link of that name, is removed first and
/// never followed). Not a private file: everyone who may start the program must be able to load
/// the DLL, as the stand-in it replaces.
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// How many DLLs set aside can wait for removal at once (each still loaded by a running program).
const ASIDE: usize = 16;

/// Moves `from` (if it is there) to a free `….replaced-N` (one whose earlier DLL no program has
/// loaded any more is removed and taken) and says where.
fn set_aside(dir: &Path, b: &Binary, from: &Path) -> std::io::Result<Option<PathBuf>> {
    if std::fs::symlink_metadata(from).is_err() {
        return Ok(None);
    }
    for n in 0..ASIDE {
        let to = beside(dir, b, &format!("replaced-{n}"));
        if std::fs::symlink_metadata(&to).is_err() || std::fs::remove_file(&to).is_ok() {
            std::fs::rename(from, &to)?;
            return Ok(Some(to));
        }
    }
    Err(std::io::Error::other(
        "too many replaced DLLs still in use: close the running programs",
    ))
}

/// Removes the DLLs set aside earlier, except those a running program still has loaded.
fn remove_replaced(dir: &Path, b: &Binary) {
    for n in 0..ASIDE {
        let _ = std::fs::remove_file(beside(dir, b, &format!("replaced-{n}")));
    }
}

/// Removes the downloaded library (the next start uses the stand-in again).
pub fn remove_in(dir: &Path, b: &Binary) -> std::io::Result<()> {
    match std::fs::remove_file(dir.join(b.soname)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commscraft_net::download::Stream;
    use commscraft_net::NetError;
    use std::io::Write;

    struct Reply(std::io::Cursor<Vec<u8>>);

    impl Stream for Reply {
        fn send(&mut self, _: &[u8]) -> Result<(), NetError> {
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
            self.0.read(buf).map_err(NetError::Io)
        }
    }

    /// Serves `body` from Cisco's host only.
    struct Cisco(Vec<u8>);

    impl Connector for Cisco {
        fn open(&self, host: &str, _: u16) -> Result<Box<dyn Stream>, NetError> {
            assert_eq!(host, "ciscobinary.openh264.org");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                self.0.len()
            );
            Ok(Box::new(Reply(std::io::Cursor::new(
                [head.into_bytes(), self.0.clone()].concat(),
            ))))
        }
    }

    fn hex(b: &[u8]) -> &'static str {
        let s: String = <sha2::Sha256 as sha2::Digest>::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        Box::leak(s.into_boxed_str())
    }

    fn bz2(b: &[u8]) -> Vec<u8> {
        let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    /// A release made of `library`, served as `archive`.
    fn release(library: &[u8], archive: &[u8]) -> Binary {
        Binary {
            version: "0.0.0",
            soname: "libopenh264.so.8",
            url: "https://ciscobinary.openh264.org/test.so.bz2",
            archive_size: archive.len() as u64,
            archive_sha256: hex(archive),
            size: library.len() as u64,
            sha256: hex(library),
        }
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cc-openh264-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Only the AppImage the running binary lies in counts, not one that started this program.
    #[cfg(unix)]
    #[test]
    fn appimage_only_our_own() {
        let dir = temp("image");
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("x.AppImage");
        std::fs::write(&image, b"").unwrap();
        let ours = Path::new("/tmp/.mount_ab/usr/bin/commscraft-connect");
        let packaged = Path::new("/usr/bin/commscraft-connect");
        let s = |p: &Path| Some(p.as_os_str().to_owned());
        let mount = Path::new("/tmp/.mount_ab");
        assert_eq!(appimage_of(s(&image), s(mount), ours), Some(image.clone()));
        assert_eq!(appimage_of(s(&image), s(mount), packaged), None);
        assert_eq!(appimage_of(s(&image), None, ours), None);
        assert_eq!(appimage_of(Some("x.AppImage".into()), s(mount), ours), None);
        assert_eq!(appimage_of(s(&dir.join("gone")), s(mount), ours), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pinned_release_is_well_formed() {
        let b = X86_64;
        assert!(b.url.starts_with("https://ciscobinary.openh264.org/"));
        assert!(b.url.contains(b.version) && b.url.ends_with(".8.so.bz2"));
        assert!(crate::models::unhex(b.archive_sha256).is_some());
        assert!(crate::models::unhex(b.sha256).is_some());
        let w = WIN64;
        assert!(w.url.starts_with("https://ciscobinary.openh264.org/"));
        assert!(w.url.contains(w.version) && w.url.ends_with("-win64.dll.bz2"));
        assert!(crate::models::unhex(w.archive_sha256).is_some());
        assert!(crate::models::unhex(w.sha256).is_some());
        assert!(allowed_host("ciscobinary.openh264.org") && !allowed_host("example.test"));
    }

    /// A checked download lands as a private file; the status follows the process's mappings.
    #[cfg(unix)]
    #[test]
    fn installs_cisco_release() {
        let library = b"\x7fELF stand-in for the test".repeat(100);
        let archive = bz2(&library);
        let b = release(&library, &archive);
        let dir = temp("ok");
        assert_eq!(status_in(&dir, &b, ""), Status::Missing);
        install_in(&Cisco(archive), &dir, &b, "test", &mut |_, _| true).unwrap();
        let file = dir.join(b.soname);
        assert_eq!(std::fs::read(&file).unwrap(), library);
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&file) & 0o077, 0, "only the owner");
        assert!(!dir.join(format!("{}.bz2.partial", b.soname)).exists());
        assert_eq!(status_in(&dir, &b, ""), Status::Installed);
        let maps = format!("7f00-7f10 r-xp 00000000 08:01 42   {}\n", file.display());
        assert_eq!(status_in(&dir, &b, &maps), Status::Active);
        remove_in(&dir, &b).unwrap();
        assert_eq!(status_in(&dir, &b, ""), Status::Missing);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Windows' way, on any system: Cisco's checked DLL takes the stand-in's place beside the
    /// program, the stand-in is kept and comes back on removal; a second install changes nothing,
    /// and a refused download leaves the folder as it was.
    #[test]
    fn swaps_beside_the_program() {
        let library = b"MZ Cisco stand-in for the test".repeat(100);
        let archive = bz2(&library);
        let b = Binary {
            soname: "openh264-8.dll",
            ..release(&library, &archive)
        };
        let dir = temp("beside");
        std::fs::create_dir_all(&dir).unwrap();
        let (dll, stand_in) = (dir.join(b.soname), dir.join("openh264-8.dll.stand-in"));
        std::fs::write(&dll, b"noopenh264").unwrap();
        assert!(!beside_is_cisco(&dir, &b));
        // Another archive: refused, nothing changes.
        let other = bz2(b"something else");
        let e = install_beside(&Cisco(other), &dir, &b, "test", &mut |_, _| true);
        assert!(e.is_err());
        assert_eq!(std::fs::read(&dll).unwrap(), b"noopenh264");
        assert!(!stand_in.exists() && !dir.join("openh264-8.dll.new").exists());
        install_beside(&Cisco(archive.clone()), &dir, &b, "test", &mut |_, _| true).unwrap();
        assert!(beside_is_cisco(&dir, &b));
        assert_eq!(std::fs::read(&stand_in).unwrap(), b"noopenh264");
        assert!(!dir.join("openh264-8.dll.bz2.partial").exists());
        // Already Cisco's: nothing is downloaded (this connector would serve rubbish).
        install_beside(&Cisco(vec![0; 8]), &dir, &b, "test", &mut |_, _| true).unwrap();
        assert!(beside_is_cisco(&dir, &b));
        // A changed DLL in Cisco's place is replaced, the stand-in stays as it is.
        std::fs::write(&dll, b"changed").unwrap();
        install_beside(&Cisco(archive), &dir, &b, "test", &mut |_, _| true).unwrap();
        assert!(beside_is_cisco(&dir, &b));
        assert_eq!(std::fs::read(&stand_in).unwrap(), b"noopenh264");
        remove_beside(&dir, &b).unwrap();
        assert_eq!(std::fs::read(&dll).unwrap(), b"noopenh264");
        assert!(!stand_in.exists() && !dir.join("openh264-8.dll.replaced-0").exists());
        // Without a kept stand-in there is nothing to put back.
        remove_beside(&dir, &b).unwrap();
        assert_eq!(std::fs::read(&dll).unwrap(), b"noopenh264");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// When the last rename fails, the DLL moved away goes back: the program still finds one. A
    /// slot that cannot be cleared (here a directory, as a DLL still loaded) is skipped.
    #[test]
    fn a_failed_swap_leaves_a_dll_in_place() {
        let b = Binary {
            soname: "openh264-8.dll",
            ..X86_64
        };
        let dir = temp("rollback");
        std::fs::create_dir_all(dir.join("openh264-8.dll.replaced-0")).unwrap();
        let dll = dir.join(b.soname);
        std::fs::write(&dll, b"stand-in").unwrap();
        let moved = set_aside(&dir, &b, &dll).unwrap();
        assert_eq!(moved, Some(dir.join("openh264-8.dll.replaced-1")));
        assert!(put_in_place(&dir.join("missing"), &dll, moved).is_err());
        assert_eq!(std::fs::read(&dll).unwrap(), b"stand-in");
        assert_eq!(set_aside(&dir, &b, &dir.join("missing")).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An archive whose library is not the pinned one – other content, or bigger (a bomb) – is
    /// refused and nothing is kept.
    #[test]
    fn refuses_other_library() {
        let library = vec![7u8; 4096];
        let good = bz2(&library);
        for other in [vec![8u8; 4096], vec![7u8; 1 << 20]] {
            let archive = bz2(&other);
            let b = Binary {
                archive_size: archive.len() as u64,
                archive_sha256: hex(&archive),
                ..release(&library, &good)
            };
            let dir = temp("bad");
            let e = install_in(&Cisco(archive), &dir, &b, "test", &mut |_, _| true).unwrap_err();
            assert!(matches!(e, DownloadError::Check(_)), "{e}");
            assert!(!dir.join(b.soname).exists());
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A changed archive fails the archive's checksum before it is unpacked.
    #[test]
    fn refuses_changed_archive() {
        let library = vec![7u8; 4096];
        let b = release(&library, &bz2(&library));
        let dir = temp("changed");
        let mut archive = bz2(&library);
        if let Some(x) = archive.last_mut() {
            *x ^= 1;
        }
        let e = install_in(&Cisco(archive), &dir, &b, "test", &mut |_, _| true).unwrap_err();
        assert!(matches!(e, DownloadError::Check(_)), "{e}");
        assert!(!dir.join(b.soname).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link put where the library goes is not taken for it.
    #[cfg(unix)]
    #[test]
    fn link_is_not_the_library() {
        let library = vec![7u8; 64];
        let b = release(&library, &bz2(&library));
        let dir = temp("link");
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        std::fs::write(&real, &library).unwrap();
        std::os::unix::fs::symlink(&real, dir.join(b.soname)).unwrap();
        assert_eq!(status_in(&dir, &b, ""), Status::Missing);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
