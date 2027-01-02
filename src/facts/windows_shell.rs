//! Command lines of `cmd` and `powershell` / `pwsh` called from a shell.
//!
//! The code they are given is not POSIX shell, so this module only finds it.
//! It is still re-parsed as if it were bash, which judges the commands both
//! spell alike (`powershell -c "rm -rf /"`), and `core.engine.dynamic-eval`
//! asks for the rest.

pub(crate) fn is_windows_shell(head: &str) -> bool {
    matches!(head, "cmd" | "powershell" | "pwsh")
}

/// The code `head` is told to run in its own arguments.
pub(crate) fn payload(head: &str, args: &[String]) -> Option<String> {
    match read(head, args) {
        Input::Code(code) => Some(code),
        Input::File | Input::Stdin => None,
    }
}

/// Whether `head` takes its code from stdin.
pub(super) fn reads_stdin(head: &str, args: &[String]) -> bool {
    matches!(read(head, args), Input::Stdin)
}

enum Input {
    Code(String),
    /// A script file, or nothing (`-Help`).
    File,
    Stdin,
}

fn read(head: &str, args: &[String]) -> Input {
    if head == "cmd" {
        read_cmd(args)
    } else {
        read_powershell(head, args)
    }
}

/// `cmd [/a | /u] [/q] [/d] [/s] [/e:on] … /c CODE`. Git Bash needs `//c`.
/// Switches may share a word (`/s/c`) and the code may touch its switch
/// (`/cdel`).
fn read_cmd(args: &[String]) -> Input {
    for (i, arg) in args.iter().enumerate() {
        let mut rest = arg.as_str();
        while let Some(switch) = rest.strip_prefix('/') {
            let mut chars = switch.chars();
            match chars.next().map(|c| c.to_ascii_lowercase()) {
                // `/r` is an old spelling of `/c`.
                Some('c' | 'k' | 'r') => {
                    let code = std::iter::once(chars.as_str())
                        .chain(args[i + 1..].iter().map(String::as_str));
                    return Input::Code(join(code));
                },
                // The second `/` of `//c` ends up here too.
                _ => rest = switch.find('/').map_or("", |at| &switch[at..]),
            }
        }
    }
    Input::Stdin
}

/// Parameters that take the next word, none of which is code.
const POWERSHELL_VALUES: &[&str] = &[
    "configurationfile",
    "configurationname",
    "custompipename",
    "ep",
    "executionpolicy",
    "if",
    "inputformat",
    "of",
    "outputformat",
    "psconsolefile",
    "settingsfile",
    "version",
    "wd",
    "windowstyle",
    "workingdirectory",
];

/// Parameters that take no value.
const POWERSHELL_SWITCHES: &[&str] = &[
    "interactive",
    "login",
    "mta",
    "noexit",
    "nologo",
    "noninteractive",
    "noprofile",
    "noprofileloadtime",
    "sta",
];

/// `powershell [-NoProfile] … -Command CODE`. Parameter names may be cut
/// short and may start with `/`. What follows an unknown one is read as
/// code. A bare operand is code for `powershell` and a file for `pwsh`.
fn read_powershell(head: &str, args: &[String]) -> Input {
    let mut rest = args.iter().map(String::as_str).filter(|a| !a.is_empty());
    while let Some(arg) = rest.next() {
        let name = arg.trim_start_matches(['-', '/']).to_ascii_lowercase();
        let is = |full: &str| full.starts_with(&name);
        let any = |names: &[&str]| names.iter().any(|full| is(full));
        if arg == "-" {
            return Input::Stdin;
        }
        if !arg.starts_with(['-', '/']) {
            // PowerShell also takes `–c` with a typographic dash.
            return if head == "pwsh" && arg.starts_with(|c: char| c.is_ascii()) {
                Input::File
            } else {
                Input::Code(join(std::iter::once(arg).chain(rest)))
            };
        }
        if any(&["command", "commandwithargs", "cwa", "encodedcommand", "ec"]) {
            let code = join(rest);
            return if code == "-" {
                Input::Stdin
            } else {
                Input::Code(code)
            };
        }
        if is("file") {
            return match rest.next() {
                Some("-") | None => Input::Stdin,
                Some(_) => Input::File,
            };
        }
        if any(&["help", "?"]) {
            return Input::File;
        }
        if any(POWERSHELL_SWITCHES) {
            continue;
        }
        if any(POWERSHELL_VALUES) {
            rest.next();
        } else if head == "pwsh" && arg.starts_with('/') {
            return Input::File;
        } else {
            return Input::Code(join(rest));
        }
    }
    Input::Stdin
}

fn join<'a>(words: impl Iterator<Item = &'a str>) -> String {
    words.collect::<Vec<_>>().join(" ").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Ok(code)`, or whether stdin is read.
    fn read(head: &str, args: &[&str]) -> Result<String, bool> {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        payload(head, &args).ok_or_else(|| reads_stdin(head, &args))
    }

    #[test]
    fn cmd_code_follows_its_switch() {
        for args in [
            &["/c", "del x"][..],
            &["//c", "del", "x"],
            &["/C", "del x"],
            &["/k", "del x"],
            &["/r", "del x"],
            &["/cdel", "x"],
            &["/d", "/s", "/c", "del x"],
            &["/q/e:on/cdel x"],
        ] {
            assert_eq!(read("cmd", args), Ok("del x".into()), "{args:?}");
        }
        for args in [&[][..], &["/q"], &["x/c"], &["c"]] {
            assert_eq!(read("cmd", args), Err(true), "{args:?}");
        }
    }

    #[test]
    fn powershell_code_follows_its_parameter() {
        for args in [
            &["-c", "del x"][..],
            &["-Command", "del", "x"],
            &["/c", "del x"],
            &["--comm", "del x"],
            &["-cwa", "del x"],
            &["-ec", "del x"],
            &["-enc", "del x"],
            &["-nop", "-ExecutionPolicy", "Bypass", "-c", "del x"],
            &["-ep", "", "file", "-c", "del x"],
            &["-Unknown", "del x"],
            &["–c", "del x"],
        ] {
            for head in ["powershell", "pwsh"] {
                let code = read(head, args).unwrap();
                assert!(code.ends_with("del x"), "{head} {args:?}: {code}");
            }
        }
        assert_eq!(read("powershell", &["del", "x"]), Ok("del x".into()));
        assert_eq!(read("powershell", &["/opt/x.ps1", "a"]), Ok("a".into()));
    }

    #[test]
    fn powershell_files_and_stdin_are_not_code() {
        for head in ["powershell", "pwsh"] {
            for args in [
                &["-File", "x.ps1", "-c"][..],
                &["-nop", "-f", "x"],
                &["-?"],
                &["-h"],
            ] {
                assert_eq!(read(head, args), Err(false), "{head} {args:?}");
            }
            for args in [
                &[][..],
                &["-"],
                &["-c", "-"],
                &["-File", "-"],
                &["-f"],
                &["-v"],
            ] {
                assert_eq!(read(head, args), Err(true), "{head} {args:?}");
            }
        }
        assert_eq!(read("pwsh", &["x.ps1", "a"]), Err(false));
        assert_eq!(read("pwsh", &["/opt/x.ps1", "a"]), Err(false));
    }
}
