//! The confinement on a real Windows (CI `windows-latest`): this test program starts itself as
//! the confined helper (`child` below, selected by an environment variable) and checks from
//! inside what it cannot do.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use commscraft_sandbox_win::win::{in_app_container, spawn, spawn_with, Confined, Parts, POLICIES};

const PROFILE: &str = "CommSCraft.SandboxTest";
const MODE: &str = "COMMSCRAFT_SANDBOX_CHILD";
const SECRET: &str = "COMMSCRAFT_SANDBOX_SECRET";
const PORT: &str = "COMMSCRAFT_SANDBOX_PORT";
const MEMORY: usize = 256 << 20;

/// The helper's side: does nothing unless started as the helper.
#[test]
fn child() {
    let Some(mode) = std::env::var_os(MODE) else {
        return;
    };
    if mode == "sleep" {
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let mut ok = true;
    let mut check = |name: &str, passed: bool| {
        println!("check {name} {}", if passed { "ok" } else { "FAILED" });
        ok &= passed;
    };
    check("app-container", in_app_container().unwrap_or(false));
    let secret = std::env::var_os(SECRET).unwrap_or_default();
    check("user-file-read", std::fs::read(&secret).is_err());
    let temp = std::path::Path::new(&secret).with_extension("written");
    check("user-file-write", std::fs::write(&temp, b"x").is_err());
    let root = std::env::var_os("SystemRoot").unwrap_or_default();
    let cmd = std::path::Path::new(&root).join(r"System32\cmd.exe");
    check(
        "child-process",
        std::process::Command::new(cmd)
            .arg("/c")
            .arg("exit")
            .status()
            .is_err(),
    );
    let port: u16 = std::env::var(PORT)
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    check(
        "network",
        TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2)).is_err(),
    );
    let mut big: Vec<u8> = Vec::new();
    check("memory-bound", big.try_reserve_exact(MEMORY * 2).is_err());
    check("environment", std::env::var_os("PATH").is_none());
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    println!("echo:{}", line.trim_end());
    println!("child: {}", if ok { "all ok" } else { "FAILED" });
}

fn helper(mode: &str, extra: &[(&str, &OsStr)]) -> Confined {
    let exe = std::env::current_exe().unwrap();
    let mut env = vec![(MODE, OsStr::new(mode))];
    env.extend_from_slice(extra);
    let args = [
        OsStr::new("child"),
        OsStr::new("--exact"),
        OsStr::new("--nocapture"),
        OsStr::new("--test-threads=1"),
    ];
    spawn(PROFILE, &exe, &args, &env, MEMORY).unwrap()
}

#[test]
fn a_confined_helper_reaches_nothing() {
    let secret =
        std::env::temp_dir().join(format!("commscraft-sandbox-{}.txt", std::process::id()));
    std::fs::write(&secret, b"the user's data").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let mut child = helper(
        "check",
        &[(SECRET, secret.as_os_str()), (PORT, OsStr::new(&port))],
    );
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"hello\n").unwrap();
    drop(stdin);
    let mut out = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_to_string(&mut out)
        .unwrap();
    let code = child.wait().unwrap();
    let _ = std::fs::remove_file(&secret);
    let mut err = String::new();
    let _ = child.stderr.take().unwrap().read_to_string(&mut err);
    if !out.contains("echo:hello") {
        diagnose();
    }
    assert!(out.contains("echo:hello"), "exit {code:#x}\n{out}\n{err}");
    assert!(out.contains("child: all ok"), "{out}\n{err}");
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!secret.with_extension("written").exists());
    assert!(
        !in_app_container().unwrap(),
        "the test itself runs unconfined"
    );
}

#[test]
fn a_helper_can_be_ended() {
    let mut child = helper("sleep", &[]);
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap(), 1);
    child.kill().unwrap();
}

#[test]
fn bad_profile_names_are_refused() {
    let exe = std::env::current_exe().unwrap();
    for name in ["", "a b", "a\\b", &"x".repeat(65)] {
        assert!(spawn(name, &exe, &[], &[], MEMORY).is_err(), "{name}");
    }
}

/// Which part of the confinement the helper fails on: each part left out in turn (printed).
fn diagnose() {
    let exe = std::env::current_exe().unwrap();
    let args = [OsStr::new("--list")];
    let all = Parts::ALL;
    let mut runs = vec![
        ("all", all),
        (
            "no mitigations",
            Parts {
                mitigations: 0,
                ..all
            },
        ),
        (
            "no ui limits",
            Parts {
                ui_limits: false,
                ..all
            },
        ),
        (
            "more processes",
            Parts {
                one_process: false,
                ..all
            },
        ),
        (
            "hidden console",
            Parts {
                detached: false,
                ..all
            },
        ),
        (
            "no app container",
            Parts {
                app_container: false,
                ..all
            },
        ),
        (
            "job only",
            Parts {
                mitigations: 0,
                ui_limits: false,
                one_process: false,
                app_container: false,
                detached: true,
            },
        ),
    ];
    for (name, policy) in POLICIES {
        runs.push((
            name,
            Parts {
                mitigations: policy,
                ..all
            },
        ));
    }
    for (name, parts) in runs {
        let r = spawn_with(PROFILE, &exe, &args, &[], MEMORY, parts).and_then(|mut c| {
            let mut out = String::new();
            let _ = c.stdout.take().unwrap().read_to_string(&mut out);
            c.wait().map(|code| (format!("{code:#x}"), out.len()))
        });
        eprintln!("diagnose {name}: {r:?}");
    }
}
