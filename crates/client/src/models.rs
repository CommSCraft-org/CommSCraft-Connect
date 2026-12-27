//! The local models of the Modern Client Extensions and their setup (owner decision of
//! 2026-11-30): a manifest shipped with each release names, per function, the model's files at
//! a fixed revision with size and SHA-256; the setup assistant downloads them after the user's
//! confirmation, checks every file, and installs them below `$XDG_DATA_HOME/CommSCraft-Connect/models/`.
//! A newer manifest (a new release) offers the update; nothing else contacts the model host.
//!
//! Installation is atomic per model: the files go to `<name>.partial/`, a marker with the
//! revision is written last, then the directory replaces the old one.

use commscraft_net::download::{download, Connector, DownloadError, Fetch};
use std::path::{Path, PathBuf};

/// The manifest's version: raised whenever a model or revision changes (the assistant then
/// offers the change once more).
pub const MANIFEST_VERSION: u32 = 2;

/// What a model is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Function {
    /// Captions.
    Captions,
    /// Translation of the captions, German to English / English to German.
    TranslationDeEn,
    /// Translation of the captions, English to German.
    TranslationEnDe,
}

/// One file of a model.
#[derive(Debug, Clone, Copy)]
pub struct ModelFile {
    /// Path in the repository at the revision.
    pub remote: &'static str,
    /// Name in the model directory.
    pub local: &'static str,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256, hex.
    pub sha256: &'static str,
}

/// A model the client can download.
#[derive(Debug, Clone, Copy)]
pub struct Model {
    /// The directory below `models/` (also what the feature looks for).
    pub name: &'static str,
    /// What it is for.
    pub function: Function,
    /// Hugging Face repository and its commit.
    pub repo: &'static str,
    /// See `repo`.
    pub revision: &'static str,
    /// Its licence.
    pub licence: &'static str,
    /// Its files.
    pub files: &'static [ModelFile],
}

impl Model {
    /// The size of all its files in bytes.
    pub fn size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    /// The repository's web page.
    pub fn source_url(&self) -> String {
        format!("https://huggingface.co/{}", self.repo)
    }

    fn file_url(&self, f: &ModelFile) -> String {
        format!(
            "https://huggingface.co/{}/resolve/{}/{}",
            self.repo, self.revision, f.remote
        )
    }
}

/// The models of this release. Revisions and checksums from the repository at the commit
/// (the large files' SHA-256 as Hugging Face's LFS lists them, the small ones computed;
/// checked 2026-11-30).
pub const MODELS: &[Model] = &[
    Model {
        name: "whisper",
        function: Function::Captions,
        repo: "onnx-community/whisper-small",
        revision: "36050c46d777d46dc4b5f43f6d90574fc38f8732",
        licence: "Apache-2.0 (OpenAI Whisper small, ONNX export by onnx-community)",
        files: &[
            ModelFile {
                remote: "config.json",
                local: "config.json",
                size: 2227,
                sha256: "457854d452f17661e197d74aee12b8e74fb75ba30ebfaa7426d0d61ea1e08a18",
            },
            ModelFile {
                remote: "tokenizer.json",
                local: "tokenizer.json",
                size: 2_480_466,
                sha256: "27fc476bfe7f17299480be2273fc0608e4d5a99aba2ab5dec5374b4482d1a566",
            },
            ModelFile {
                remote: "onnx/encoder_model.onnx",
                local: "encoder_model.onnx",
                size: 352_825_870,
                sha256: "b37cd6625dc36f9178ec7539a1876b9680ea26a910097e092be39dc766320c7b",
            },
            ModelFile {
                remote: "onnx/decoder_model.onnx",
                local: "decoder_model.onnx",
                size: 614_865_004,
                sha256: "12130ce1e82372a8e54e753d3fb4339f289470cbbe2eceb9c8bf89cb2cc6fe63",
            },
            ModelFile {
                remote: "onnx/decoder_with_past_model.onnx",
                local: "decoder_with_past_model.onnx",
                size: 558_117_914,
                sha256: "8e17aa98d76cd503552b39b6a716bc51d896f61aeab022f8cfbaf9aa6540e72a",
            },
        ],
    },
    Model {
        name: "opus-mt-de-en",
        function: Function::TranslationDeEn,
        repo: "Xenova/opus-mt-de-en",
        revision: "399dfd68706739fffd503f876093e455ae268a06",
        licence: "Apache-2.0 (Helsinki-NLP OPUS-MT de-en, ONNX export by Xenova)",
        files: &[
            ModelFile {
                remote: "config.json",
                local: "config.json",
                size: 1376,
                sha256: "6754743ec4754957d8552dad869d1314f3af6626b67446ec4cebe5e2fbaa0fc4",
            },
            ModelFile {
                remote: "tokenizer.json",
                local: "tokenizer.json",
                size: 5_498_450,
                sha256: "8e0fcf45621ea87fa680c7f9969c37a7f819c1f4c7658a2e6e0879b866a14b17",
            },
            ModelFile {
                remote: "onnx/encoder_model.onnx",
                local: "encoder_model.onnx",
                size: 195_807_020,
                sha256: "53dfa5f4acb6a933396191376b9b7ef4e27c5b7f0d344de8af44444f34b0c2d1",
            },
            ModelFile {
                remote: "onnx/decoder_model.onnx",
                local: "decoder_model.onnx",
                size: 221_444_869,
                sha256: "7cc1879f86337fa4278a8c2139eab7a4917c52d076afe6d52d7c9c26dae358ff",
            },
            ModelFile {
                remote: "onnx/decoder_with_past_model.onnx",
                local: "decoder_with_past_model.onnx",
                size: 208_794_360,
                sha256: "83e23c57592337878ccbb5f7586c5a2d6ae0216f56e11f8f242965fa5f6234a3",
            },
        ],
    },
    Model {
        name: "opus-mt-en-de",
        function: Function::TranslationEnDe,
        repo: "Xenova/opus-mt-en-de",
        revision: "1ca130c44c4c5441ef16d48aae521a424ab644f7",
        licence: "CC-BY-4.0 (Helsinki-NLP OPUS-MT en-de, ONNX export by Xenova)",
        files: &[
            ModelFile {
                remote: "config.json",
                local: "config.json",
                size: 1411,
                sha256: "517955ebf66cd6523f9982851dd41771b74fb2d9c00b4933ba2922ac7a63336f",
            },
            ModelFile {
                remote: "tokenizer.json",
                local: "tokenizer.json",
                size: 5_498_450,
                sha256: "8e0fcf45621ea87fa680c7f9969c37a7f819c1f4c7658a2e6e0879b866a14b17",
            },
            ModelFile {
                remote: "onnx/encoder_model.onnx",
                local: "encoder_model.onnx",
                size: 195_807_020,
                sha256: "21bd75239e95412a523b993467781d902d4b14e86e49422ffabfe48e15ed3ca1",
            },
            ModelFile {
                remote: "onnx/decoder_model.onnx",
                local: "decoder_model.onnx",
                size: 221_444_869,
                sha256: "a642689a46e4b140cee262ab6e775f4c84427b7e3d567b8cbbc32989a771244d",
            },
            ModelFile {
                remote: "onnx/decoder_with_past_model.onnx",
                local: "decoder_with_past_model.onnx",
                size: 208_794_360,
                sha256: "e2feed7ef7ca0ffc6d1ff1c1f102c7e932b1bfc8f51bcbc345da116502a71adf",
            },
        ],
    },
];

/// The model of a name.
pub fn model(name: &str) -> Option<&'static Model> {
    MODELS.iter().find(|m| m.name == name)
}

/// `$XDG_DATA_HOME/CommSCraft-Connect/models` (in the Flatpak the sandbox's data directory).
pub fn root() -> Option<PathBuf> {
    data_dir().map(|d| d.join("models"))
}

/// CommSCraft's data directory: `$XDG_DATA_HOME/CommSCraft` (an absolute `XDG_DATA_HOME` only),
/// else `~/.local/share/CommSCraft`.
pub fn data_dir() -> Option<PathBuf> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    Some(data.join("CommSCraft"))
}

/// The marker written last into an installed model's directory.
const MARKER: &str = "commscraft-model.json";

/// Whether a model is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Not installed.
    Missing,
    /// Installed at another revision (or by hand, without our marker).
    Outdated,
    /// Installed at its revision.
    Current,
}

/// The state of model `m` below `root`.
pub fn status_in(root: &Path, m: &Model) -> Status {
    let dir = root.join(m.name);
    match std::fs::read_to_string(dir.join(MARKER)) {
        Ok(s) if marker_revision(&s).as_deref() == Some(m.revision) => Status::Current,
        Ok(_) => Status::Outdated,
        Err(_) if m.files.iter().all(|f| dir.join(f.local).is_file()) => Status::Outdated,
        Err(_) => Status::Missing,
    }
}

/// The state of model `m` in the model directory.
pub fn status(m: &Model) -> Status {
    root().map_or(Status::Missing, |r| status_in(&r, m))
}

fn marker_revision(s: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(s)
        .ok()?
        .get("revision")?
        .as_str()
        .map(str::to_string)
}

pub(crate) fn unhex(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if s.len() != 64 {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Model directories whose files were checked against the manifest in this run (issue #316:
/// the SHA-256 is computed once per program start, before the model is first loaded).
static VERIFIED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Checks the installed files of `m` in `dir` against the manifest before they are parsed:
/// each a regular file (not a symbolic link) of the manifest's size and SHA-256. A model
/// changed on disk, damaged or placed by hand in another version is not loaded (issue #316).
pub fn verify_in(dir: &Path, m: &Model) -> Result<(), String> {
    let again = || {
        format!(
            "set up the model \"{}\" again in the setup assistant",
            m.name
        )
    };
    for f in m.files {
        let path = dir.join(f.local);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|_| format!("{} is missing – {}", f.local, again()))?;
        if !meta.is_file() || meta.len() != f.size {
            return Err(format!("{} is damaged (size) – {}", f.local, again()));
        }
    }
    if VERIFIED.lock().is_ok_and(|v| v.iter().any(|d| d == dir)) {
        return Ok(());
    }
    for f in m.files {
        let want = unhex(f.sha256).ok_or_else(|| format!("manifest: {}", f.local))?;
        let have = commscraft_net::download::file_sha256(&dir.join(f.local))
            .map_err(|e| format!("{}: {e}", f.local))?;
        if have != want {
            return Err(format!("{} is damaged (checksum) – {}", f.local, again()));
        }
    }
    if let Ok(mut v) = VERIFIED.lock() {
        v.push(dir.to_path_buf());
    }
    Ok(())
}

/// [`verify_in`] for the model `name` installed below [`root`].
pub fn verify(name: &str) -> Result<(), String> {
    let m = model(name).ok_or_else(|| format!("no model {name} in the manifest"))?;
    let root = root().ok_or("no data directory")?;
    verify_in(&root.join(m.name), m)
}

/// Only the model host and its CDN.
pub fn allowed_host(h: &str) -> bool {
    h == "huggingface.co" || h.ends_with(".hf.co")
}

/// Progress of an installation: the file, bytes of the model done, the model's size.
pub type Progress<'a> = dyn FnMut(&str, u64, u64) -> bool + 'a;

/// Downloads, checks and installs `m` below `root`. `progress` returning `false` cancels (the
/// partial files stay and are continued next time).
pub fn install_in(
    connector: &dyn Connector,
    root: &Path,
    m: &Model,
    user_agent: &str,
    progress: &mut Progress<'_>,
) -> Result<(), DownloadError> {
    let partial = root.join(format!("{}.partial", m.name));
    std::fs::create_dir_all(&partial)?;
    let total = m.size();
    let mut before = 0u64;
    for f in m.files {
        let sum = unhex(f.sha256)
            .ok_or_else(|| DownloadError::Check(format!("manifest: {}", f.local)))?;
        let url = m.file_url(f);
        let fetch = Fetch {
            url: &url,
            size: f.size,
            sha256: sum,
            user_agent,
            allow: &allowed_host,
        };
        download(connector, &fetch, &partial.join(f.local), &mut |done, _| {
            progress(f.local, before + done, total)
        })?;
        before += f.size;
    }
    std::fs::write(
        partial.join(MARKER),
        serde_json::json!({
            "name": m.name,
            "repo": m.repo,
            "revision": m.revision,
            "manifest": MANIFEST_VERSION,
        })
        .to_string(),
    )?;
    let dir = root.join(m.name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::rename(&partial, &dir)?;
    Ok(())
}

/// Removes an installed model (and a partial download).
pub fn remove_in(root: &Path, m: &Model) -> std::io::Result<()> {
    for d in [root.join(m.name), root.join(format!("{}.partial", m.name))] {
        if d.exists() {
            std::fs::remove_dir_all(d)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest is well-formed: checksums are 64 hex digits, local names are plain file
    /// names, sizes are sane, URLs go to the model host only.
    #[test]
    fn manifest_is_well_formed() {
        for m in MODELS {
            assert!(m.revision.len() == 40 && m.revision.chars().all(|c| c.is_ascii_hexdigit()));
            for f in m.files {
                assert!(unhex(f.sha256).is_some(), "{}", f.local);
                assert!(!f.local.contains('/') && !f.local.starts_with('.'));
                assert!(f.size > 0 && f.size < 4_000_000_000);
                let u = commscraft_url::parse_https(&m.file_url(f)).unwrap();
                assert!(allowed_host(&u.host));
            }
        }
        assert!(model("whisper").is_some_and(|m| m.function == Function::Captions));
        assert!(!allowed_host("huggingface.co.evil.example"));
        assert!(allowed_host("us.aws.cdn.hf.co"));
    }

    /// Installing needs the private files' Unix checks.
    #[cfg(unix)]
    mod install {
        use super::*;
        use {
            commscraft_net::download::Stream, commscraft_net::NetError, sha2::Digest, std::io::Read,
        };

        struct Reply(std::io::Cursor<Vec<u8>>);

        impl Stream for Reply {
            fn send(&mut self, _: &[u8]) -> Result<(), NetError> {
                Ok(())
            }
            fn recv(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
                self.0.read(buf).map_err(NetError::Io)
            }
        }

        /// Answers with the next file in turn (the installer asks in manifest order).
        struct Seq(std::sync::Mutex<Vec<Vec<u8>>>);

        impl Connector for Seq {
            fn open(&self, host: &str, _: u16) -> Result<Box<dyn Stream>, NetError> {
                assert_eq!(host, "huggingface.co");
                let body = self.0.lock().unwrap().remove(0);
                Ok(Box::new(Reply(std::io::Cursor::new(
                    [
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                            .into_bytes(),
                        body,
                    ]
                    .concat(),
                ))))
            }
        }

        fn sha_hex(b: &[u8]) -> String {
            sha2::Sha256::digest(b)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect()
        }

        /// Install: files checked and moved into place with the marker; status Current; an old
        /// revision's marker reads Outdated; remove clears it.
        #[test]
        fn install_status_remove() {
            let root = std::env::temp_dir().join(format!("cc-models-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let bodies: Vec<Vec<u8>> = vec![b"{\"a\":1}".to_vec(), b"tok".to_vec()];
            let files: &'static [ModelFile] = Box::leak(
                vec![
                    ModelFile {
                        remote: "config.json",
                        local: "config.json",
                        size: bodies[0].len() as u64,
                        sha256: Box::leak(sha_hex(&bodies[0]).into_boxed_str()),
                    },
                    ModelFile {
                        remote: "x/tokenizer.json",
                        local: "tokenizer.json",
                        size: bodies[1].len() as u64,
                        sha256: Box::leak(sha_hex(&bodies[1]).into_boxed_str()),
                    },
                ]
                .into_boxed_slice(),
            );
            let m = Model {
                name: "test",
                function: Function::Captions,
                repo: "o/r",
                revision: "0123456789012345678901234567890123456789",
                licence: "test",
                files,
            };
            assert_eq!(status_in(&root, &m), Status::Missing);
            let c = Seq(std::sync::Mutex::new(bodies.clone()));
            let mut last = (String::new(), 0, 0);
            install_in(&c, &root, &m, "t", &mut |f, d, t| {
                last = (f.to_string(), d, t);
                true
            })
            .unwrap();
            assert_eq!(last, ("tokenizer.json".into(), 10, 10));
            assert_eq!(
                std::fs::read(root.join("test/tokenizer.json")).unwrap(),
                b"tok"
            );
            assert!(!root.join("test.partial").exists());
            assert_eq!(status_in(&root, &m), Status::Current);
            // Issue #316: the installed files pass the check …
            assert!(verify_in(&root.join("test"), &m).is_ok());
            // … a copy changed on disk (same size, other bytes), cut short or replaced by a link
            // does not.
            let bad = root.join("bad");
            std::fs::create_dir_all(&bad).unwrap();
            std::fs::write(bad.join("config.json"), &bodies[0]).unwrap();
            std::fs::write(bad.join("tokenizer.json"), b"tak").unwrap();
            assert!(verify_in(&bad, &m).is_err_and(|e| e.contains("checksum")));
            std::fs::write(bad.join("tokenizer.json"), b"t").unwrap();
            assert!(verify_in(&bad, &m).is_err_and(|e| e.contains("size")));
            std::fs::remove_file(bad.join("tokenizer.json")).unwrap();
            std::os::unix::fs::symlink(
                root.join("test/tokenizer.json"),
                bad.join("tokenizer.json"),
            )
            .unwrap();
            assert!(verify_in(&bad, &m).is_err());
            let newer = Model {
                revision: "9999999999999999999999999999999999999999",
                ..m
            };
            assert_eq!(status_in(&root, &newer), Status::Outdated);
            remove_in(&root, &m).unwrap();
            assert_eq!(status_in(&root, &m), Status::Missing);
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
