//! A helper process confined on Windows (SR-54 for Windows): the video decoder of a call reads
//! the most exposed input of the client, so it runs where a decoder fault reaches nothing.
//!
//! - An AppContainer of its own without any capability ([`win::spawn`]): no network, no access
//!   to the user's files, the registry or other processes beyond what every AppContainer gets
//!   (Microsoft Learn, "AppContainer isolation", "Implementing an AppContainer").
//! - A job object: the helper may not start any process (also by the child process policy), it
//!   ends with the client (kill on close), its memory is bounded, and it gets no desktop,
//!   clipboard or other window station access (UI restrictions).
//! - Mitigation policies from the start: no dynamic code, no images from remote or low-label
//!   locations, strict handle checks, no extension points, no fonts, heap termination,
//!   bottom-up and high-entropy ASLR.
//! - It inherits exactly its three pipe ends (handle list), and only the environment given.
//!
//! The helper itself checks that it runs in an AppContainer before it reads anything
//! ([`win::in_app_container`]): fail closed.
//!
//! This part is platform-neutral and safe; the Win32 calls are in `win`, the one module of
//! this crate that may use `unsafe` (owner decision).

#[cfg(windows)]
pub mod win;

/// Why a value cannot be passed to a helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// An argument or a value with a NUL character (it would end the string early).
    Nul,
    /// A program path with a quote or a NUL character (no file name has them).
    Program,
    /// A variable name that is empty or holds `=` (it would change another variable).
    Name,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::Nul => "a NUL character in an argument or a value",
            Refused::Program => "a quote or a NUL character in the program's path",
            Refused::Name => "an empty variable name or one with '='",
        })
    }
}

impl std::error::Error for Refused {}

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;
const EQUALS: u16 = b'=' as u16;

/// Appends one argument to a command line so that the C runtime's parser gives it back as it
/// is (Microsoft Learn, "Parsing C command-line arguments": backslashes are literal unless
/// they precede a quote; 2n backslashes and a quote give n and end the quoting, 2n+1 and a
/// quote give n and a literal quote). Every argument is quoted, so an empty one survives.
fn quote(arg: &[u16], line: &mut Vec<u16>) -> Result<(), Refused> {
    if arg.contains(&0) {
        return Err(Refused::Nul);
    }
    line.push(QUOTE);
    let mut backslashes = 0;
    for &unit in arg {
        if unit == BACKSLASH {
            backslashes += 1;
            continue;
        }
        // Before a quote every backslash is doubled and the quote escaped.
        let n = if unit == QUOTE {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        line.extend(std::iter::repeat_n(BACKSLASH, n));
        line.push(unit);
        backslashes = 0;
    }
    // Before the closing quote, too.
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    line.push(QUOTE);
    Ok(())
}

/// The command line of a helper: the program and its arguments, each quoted, separated by a
/// space, ending in NUL. The program's path comes first as the C runtime expects; it may hold
/// no quote (a file name cannot).
pub fn command_line(program: &[u16], args: &[Vec<u16>]) -> Result<Vec<u16>, Refused> {
    let mut line = Vec::new();
    if program.contains(&QUOTE) || program.contains(&0) {
        return Err(Refused::Program);
    }
    line.push(QUOTE);
    line.extend_from_slice(program);
    line.push(QUOTE);
    for arg in args {
        line.push(SPACE);
        quote(arg, &mut line)?;
    }
    line.push(0);
    Ok(line)
}

/// An environment block for `CreateProcessW` with `CREATE_UNICODE_ENVIRONMENT`: `NAME=value`
/// strings, each ending in NUL, sorted by name without regard to case as the system expects,
/// and a final NUL (Microsoft Learn, "Changing Environment Variables"). An empty list gives
/// two NULs, an empty block.
pub fn environment_block(vars: &[(Vec<u16>, Vec<u16>)]) -> Result<Vec<u16>, Refused> {
    let mut sorted: Vec<&(Vec<u16>, Vec<u16>)> = vars.iter().collect();
    for (name, value) in &sorted {
        if name.is_empty() || name.contains(&EQUALS) {
            return Err(Refused::Name);
        }
        if name.contains(&0) || value.contains(&0) {
            return Err(Refused::Nul);
        }
    }
    sorted.sort_by_cached_key(|(name, _)| upper(name));
    let mut block = Vec::new();
    for (name, value) in sorted {
        block.extend_from_slice(name);
        block.push(EQUALS);
        block.extend_from_slice(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// A name in upper case for sorting (ASCII letters; the names passed are ASCII).
fn upper(name: &[u16]) -> Vec<u16> {
    name.iter()
        .map(|&u| {
            if (u16::from(b'a')..=u16::from(b'z')).contains(&u) {
                u - 32
            } else {
                u
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
