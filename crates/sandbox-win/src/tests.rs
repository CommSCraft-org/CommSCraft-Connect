use super::*;

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn line(program: &str, args: &[&str]) -> String {
    let args: Vec<Vec<u16>> = args.iter().map(|a| w(a)).collect();
    let mut l = command_line(&w(program), &args).unwrap();
    assert_eq!(l.pop(), Some(0));
    String::from_utf16(&l).unwrap()
}

/// The C runtime's parser as Microsoft Learn describes it ("Parsing C command-line arguments"),
/// for the arguments after the program: what a helper's `main` would get.
fn parse(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    // The program: up to the closing quote.
    assert_eq!(chars.next(), Some('"'));
    for c in chars.by_ref() {
        if c == '"' {
            break;
        }
    }
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        if chars.peek().is_none() {
            return out;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            if !quoted && (c == ' ' || c == '\t') {
                break;
            }
            chars.next();
            if c == '\\' {
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                if chars.peek() == Some(&'"') {
                    arg.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        arg.push('"');
                    }
                } else {
                    arg.extend(std::iter::repeat_n('\\', n));
                }
            } else if c == '"' {
                quoted = !quoted;
            } else {
                arg.push(c);
            }
        }
        out.push(arg);
    }
}

#[test]
fn arguments_come_back_as_they_were() {
    let cases: &[&[&str]] = &[
        &["video-window", "7", "cpu", "h264"],
        &[""],
        &["a b", "c\td"],
        &[
            r#"say "hi""#,
            r"C:\dir\",
            r#"\""#,
            r"\\server\share",
            r#"a\\"b"#,
        ],
        &["ü€😀"],
    ];
    for args in cases {
        let l = line(
            r"C:\Program Files\CommSCraft\commscraft-connect-cli.exe",
            args,
        );
        assert_eq!(
            parse(&l),
            args.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            "{l}"
        );
    }
    assert_eq!(line(r"C:\x.exe", &[r"C:\dir\"]), r#""C:\x.exe" "C:\dir\\""#);
    assert_eq!(line(r"C:\x.exe", &[r#"a"b"#]), r#""C:\x.exe" "a\"b""#);
}

#[test]
fn nul_and_quotes_in_the_program_are_refused() {
    assert_eq!(command_line(&w("a\0b"), &[]), Err(Refused::Program));
    assert_eq!(command_line(&w("a\"b"), &[]), Err(Refused::Program));
    assert_eq!(command_line(&w("a"), &[w("x\0")]), Err(Refused::Nul));
}

#[test]
fn the_environment_block_is_sorted_and_closed() {
    let vars = vec![
        (w("ZETA"), w("1")),
        (w("SystemRoot"), w(r"C:\Windows")),
        (w("alpha"), w("")),
    ];
    let block = environment_block(&vars).unwrap();
    assert_eq!(
        String::from_utf16(&block).unwrap(),
        "alpha=\0SystemRoot=C:\\Windows\0ZETA=1\0\0"
    );
    assert_eq!(environment_block(&[]).unwrap(), vec![0, 0]);
    assert_eq!(environment_block(&[(w(""), w("x"))]), Err(Refused::Name));
    assert_eq!(environment_block(&[(w("A=B"), w("x"))]), Err(Refused::Name));
    assert_eq!(environment_block(&[(w("A"), w("x\0y"))]), Err(Refused::Nul));
}
