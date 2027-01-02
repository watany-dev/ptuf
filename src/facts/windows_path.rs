//! The ways Git Bash on Windows spells a drive path.
//!
//! MSYS opens `/c/repo/x` and `/proc/cygdrive/c/repo/x` as `C:\repo\x`, and
//! Windows itself takes `\\localhost\C$\repo\x` and `\\?\C:\repo\x` for the
//! same file. [`std::path`] knows none of these equalities. The functions
//! here work on text alone, so they are tested on every OS; callers apply
//! the ones that would misread a Unix path only when [`GIT_BASH`].

use std::borrow::Cow;

/// Whether the shell may be Git Bash, in which `/c` is a drive.
pub(crate) const GIT_BASH: bool = cfg!(windows);

/// What a word may start with for its `\` to be separators. Any other `\`
/// may well be an escape: `grep '\.env'` does not name `/.env`.
const DIRECTORIES: &[&str] = &[
    "$HOME",
    "${HOME}",
    "$USERPROFILE",
    "${USERPROFILE}",
    "$PWD",
    "${PWD}",
];

/// `word` with `/` for every `\` of the Windows path in it. The path may
/// follow an option or a curl marker (`if=C:\x`, `@C:\x`).
pub(crate) fn forward_slashes(word: &str) -> Cow<'_, str> {
    if !word.contains('\\') {
        return Cow::Borrowed(word);
    }
    let start = std::iter::once(0)
        .chain(word.match_indices(['=', '@', '<']).map(|(at, _)| at + 1))
        .find(|at| starts_windows_path(&word[*at..]));
    start.map_or(Cow::Borrowed(word), |at| {
        Cow::Owned(format!("{}{}", &word[..at], word[at..].replace('\\', "/")))
    })
}

fn starts_windows_path(text: &str) -> bool {
    if let Some(rest) = text.strip_prefix(r"\\") {
        return rest.starts_with(|c: char| c.is_ascii_alphanumeric())
            || rest.starts_with(r"?\")
            || rest.starts_with(r".\");
    }
    // `C:\x`, and `/c\x` or `/c/x\y`, which MSYS opens all the same.
    after_drive_colon(text)
        .or_else(|| after_drive_letter(text.strip_prefix('/')?))
        .is_some_and(|(_, rest)| rest.starts_with(['/', '\\']))
        || DIRECTORIES
            .iter()
            .any(|dir| text.strip_prefix(dir).is_some_and(|r| r.starts_with('\\')))
}

/// A word known to be a file, in which every `\` separates.
pub(crate) fn operand(word: &str) -> Cow<'_, str> {
    if GIT_BASH {
        word.replace('\\', "/").into()
    } else {
        word.into()
    }
}

/// `C:rest` as `('C', "rest")`.
fn after_drive_colon(text: &str) -> Option<(char, &str)> {
    let (drive, rest) = after_drive_letter(text)?;
    Some((drive, rest.strip_prefix(':')?))
}

fn after_drive_letter(text: &str) -> Option<(char, &str)> {
    let letter = text.chars().next().filter(char::is_ascii_alphabetic)?;
    Some((letter.to_ascii_uppercase(), &text[1..]))
}

fn drive_letter(name: &str) -> Option<char> {
    let (drive, rest) = after_drive_letter(name)?;
    rest.is_empty().then_some(drive)
}

/// The drive a path spelled the native way is on, and the path below the
/// drive's root: `C:/x`, `\\?\C:\x`, `\\HOST\C$\x`.
pub(crate) fn native_drive(path: &str) -> Option<(char, String)> {
    native_drive_on(path, |_| true)
}

/// [`native_drive`], with the admin shares of the hosts `accepts` holds for.
fn native_drive_on(path: &str, accepts: impl Fn(&str) -> bool) -> Option<(char, String)> {
    let path = path.replace('\\', "/");
    let in_drive = |path: &str| {
        let (drive, rest) = after_drive_colon(path)?;
        // `C:x` is relative to the current directory of the drive.
        (rest.is_empty() || rest.starts_with('/')).then(|| (drive, below_root(rest)))
    };
    if let Some(device) = path.strip_prefix("/??/") {
        return in_drive(device);
    }
    let Some(mut rest) = path.strip_prefix("//") else {
        return in_drive(&path);
    };
    if let Some(device) = rest.strip_prefix("?/").or_else(|| rest.strip_prefix("./")) {
        let is_unc = device
            .get(..4)
            .is_some_and(|d| d.eq_ignore_ascii_case("unc/"));
        if !is_unc {
            return in_drive(device);
        }
        rest = &device[4..];
    }
    let (host, rest) = rest.split_once('/')?;
    let (share, rest) = rest.split_once('/').unwrap_or((rest, ""));
    let drive = drive_letter(share.strip_suffix('$')?)?;
    (!host.is_empty() && accepts(host)).then(|| (drive, below_root(rest)))
}

/// Whether `host` names this machine, called `name`. Its IP addresses are
/// not known here.
fn is_this_machine(host: &str, name: Option<&str>) -> bool {
    let first = host.split('.').next().unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host.starts_with("127.")
        || host.eq_ignore_ascii_case("--1.ipv6-literal.net")
        || name.is_some_and(|name| first.eq_ignore_ascii_case(name))
}

fn below_root(path: &str) -> String {
    path.trim_start_matches('/').to_owned()
}

/// Like [`native_drive`], for a path as MSYS mounts the drives: `/c/x`,
/// `/proc/cygdrive/c/x`, `/proc/self/root/c/x`, `/tmp/../c/x`. A `..` below the drive is kept, as it
/// may follow a symlink.
fn mounted_drive(path: &str) -> Option<(char, String)> {
    // `\c\x` is a native path on the current drive.
    let path = path.strip_prefix('/')?.replace('\\', "/");
    // Two slashes start a UNC path, three or more are one.
    if path.starts_with('/') && !path.starts_with("//") {
        return None;
    }
    let mut mount: Vec<&str> = Vec::new();
    let mut drive = None;
    let mut below: Vec<&str> = Vec::new();
    let mut depth = 0_usize;
    for part in path.split('/') {
        match part {
            "" | "." => {},
            ".." if depth > 0 => {
                depth -= 1;
                below.push(part);
            },
            ".." => {
                mount.pop();
                drive = None;
                below.clear();
            },
            _ if drive.is_some() => {
                depth += 1;
                below.push(part);
            },
            _ => {
                if matches!(mount.as_slice(), [] | ["cygdrive"] | ["proc", "cygdrive"]) {
                    drive = drive_letter(part);
                }
                mount.push(part);
                if matches!(mount.as_slice(), ["proc", _, "root"]) {
                    mount.clear();
                }
            },
        }
    }
    drive.map(|drive| (drive, below.join("/")))
}

/// The drive `path` is on and the path below its root, in any spelling that
/// Git Bash accepts.
pub(crate) fn drive(path: &str) -> Option<(char, String)> {
    native_drive(path).or_else(|| mounted_drive(path))
}

/// `path` as `C:/…` when it is on a drive of this machine. A `..` that climbs
/// out of the drive leads to the other ones, as it does from `$PWD`, which is
/// `/c/repo` to the shell and `C:\repo` to ptuf.
pub(crate) fn native(path: &str) -> Option<String> {
    let name = std::env::var("COMPUTERNAME").ok();
    let (drive, below) = native_drive_on(path, |host| is_this_machine(host, name.as_deref()))
        .or_else(|| mounted_drive(path))?;
    let (drive, below) = mounted_drive(&format!("/{drive}/{below}")).unwrap_or((drive, below));
    Some(format!("{drive}:/{below}"))
}

/// `relative` from `base`, when that leads through the directory the drives
/// are mounted in, which the native `base` cannot express: `../../c/x` from
/// `C:\repo`, and `c/x` after `cd /`, whose native form is `C:\`.
pub(crate) fn join(base: &str, relative: &str) -> Option<String> {
    let in_cwd = relative.strip_prefix("/proc/self/cwd/");
    let relative = in_cwd.unwrap_or(relative);
    if relative.starts_with(['/', '\\']) || after_drive_colon(relative).is_some() {
        return None;
    }
    let (_, below) = native_drive(base)?;
    // Unless `base` itself is in a directory like `C:\c`.
    if mounted_drive(&format!("/./{below}")).is_none()
        && let Some(path) = mounted_drive(&format!("/./{below}/{relative}"))
            .and_then(|(drive, below)| native(&format!("{drive}:/{below}")))
    {
        return Some(path);
    }
    (in_cwd.is_some() || relative.contains(".."))
        .then(|| native(&format!("{base}/{relative}")))
        .flatten()
}

/// The POSIX directory that stands for a system directory of a drive, given
/// the lowercase path below the drive's root.
pub(crate) fn system_root(below: &str) -> Option<&'static str> {
    let mut parts = Vec::new();
    for part in below.split('/') {
        match part {
            "" | "." | "*" => {},
            ".." => {
                parts.pop();
            },
            _ => parts.push(part),
        }
    }
    match parts.as_slice() {
        [] => Some("/"),
        ["users"] => Some("/Users"),
        ["users", _] => Some("/Users/user"),
        [
            "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "progra~1"
            | "progra~2"
            | "progra~3",
        ]
        | ["windows", "system32", ..] => Some("/usr"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backslashes_separate_only_in_windows_paths() {
        for (word, want) in [
            (r"C:\r1\.env", "C:/r1/.env"),
            (r"c:/r1\.env", "c:/r1/.env"),
            (r"if=C:\r1\.env", "if=C:/r1/.env"),
            (r"f=@C:\r1\.env", "f=@C:/r1/.env"),
            (r"f=<C:\r1\.env", "f=<C:/r1/.env"),
            (r"\\host\C$\.env", "//host/C$/.env"),
            (r"\\?\C:\.env", "//?/C:/.env"),
            (r"\\.\C:\.env", "//./C:/.env"),
            (r"$USERPROFILE\.ssh\id_rsa", "$USERPROFILE/.ssh/id_rsa"),
            (r"${HOME}\.env", "${HOME}/.env"),
            (r"$PWD\.env", "$PWD/.env"),
            (r"/c\r1\.env", "/c/r1/.env"),
            (r"/c/r1\.env", "/c/r1/.env"),
        ] {
            assert_eq!(forward_slashes(word), want, "{word}");
        }
        for word in [
            r"\.env",
            r"\\.env",
            r"foo:\.env",
            r"C:x\.env",
            r"1:\.env",
            r"$HOMER\.env",
            r"/cc\.env",
            r"a=\.env",
            "/c/r1/.env",
        ] {
            assert_eq!(forward_slashes(word), word);
        }
    }

    #[test]
    fn every_spelling_of_a_drive_path_has_one_native_form() {
        for path in [
            "C:/r1/x",
            r"c:\r1\x",
            "C://r1/x",
            "/c/r1/x",
            "/C/r1/x",
            "///c/r1/x",
            "/./c//r1/./x",
            "/proc/cygdrive/c/r1/x",
            "/cygdrive/c/r1/x",
            "/tmp/../c/r1/x",
            "/../c/r1/x",
            "/d/../c/r1/x",
            "/d/a/../../c/r1/x",
            "//localhost/C$/r1/x",
            r"\\127.0.0.1\c$\r1\x",
            r"\\?\C:\r1\x",
            r"\\.\C:\r1\x",
            "//?/UNC/localhost/C$/r1/x",
            "C:/r1/../../c/r1/x",
            "/proc/self/root/c/r1/x",
            r"/c\r1\x",
            r"\??\C:\r1\x",
        ] {
            assert_eq!(native(path).as_deref(), Some("C:/r1/x"), "{path}");
        }
        for path in [
            "C:",
            "C:/",
            r"C:\",
            "/c",
            "/c/",
            "//localhost/C$",
            "/proc/cygdrive/c",
        ] {
            assert_eq!(native(path).as_deref(), Some("C:/"), "{path}");
        }
        assert_eq!(native("/c/link/../x").as_deref(), Some("C:/link/../x"));
    }

    #[test]
    fn other_paths_are_on_no_drive() {
        for path in [
            "",
            "/",
            "/tmp/x",
            "/tmp/c/x",
            "/proc/c/x",
            "/1/x",
            "/cc/x",
            "/c/..",
            "//c/x",
            "//c",
            "//host/share/x",
            "//host/CC$/x",
            "///",
            "//?/x",
            "//?/Volume{1}/x",
            "//?/é",
            "//otherhost/C$/x",
            r"\c\x",
            "/proc/self/cwd/c/x",
            "C:x",
            "CC:/x",
            "1:/x",
            "é:/x",
            "c/x",
            "./c",
            "~/c",
        ] {
            assert_eq!(native(path), None, "{path}");
        }
    }

    #[test]
    fn relative_paths_may_lead_to_the_drives() {
        for (base, relative, want) in [
            (r"C:\r1", "../../c/r1/x", Some("C:/r1/x")),
            (r"C:\r1", "../../d/x", Some("D:/x")),
            (r"C:\r1\a", "../x", Some("C:/r1/a/../x")),
            (r"C:\", "c/r1/x", Some("C:/r1/x")),
            (r"C:\", "../c/r1/x", Some("C:/r1/x")),
            (r"C:\proc\cygdrive", "c/r1/x", Some("C:/r1/x")),
            (r"C:\proc", "cygdrive/c/r1/x", Some("C:/r1/x")),
            (r"C:\", "r1/x", None),
            (r"C:\r1", "x", None),
            (r"C:\r1", "c/x", None),
            (r"C:\r1", "../../tmp/x", Some("C:/r1/../../tmp/x")),
            (r"C:\r1", "/../c/x", None),
            (r"C:\r1", r"\..\c", None),
            (r"C:\r1", "D:/../x", None),
            (r"\\host\share", "../../c/x", None),
            ("/repo", "../c/x", None),
            (r"C:\usr\bin", "../../c/r1/x", Some("C:/r1/x")),
            (r"C:\c\r1", "../r1/x", Some("C:/c/r1/../r1/x")),
            (r"C:\c\r1", "x", None),
            (r"C:\r1", "/proc/self/cwd/x", Some("C:/r1/x")),
        ] {
            assert_eq!(join(base, relative).as_deref(), want, "{base} {relative}");
        }
    }

    #[test]
    fn only_rm_reaches_drives_of_other_machines() {
        assert_eq!(drive("//otherhost/C$/x"), Some(('C', "x".into())));
        for (host, want) in [
            ("LOCALHOST", true),
            ("127.0.0.2", true),
            ("--1.ipv6-literal.net", true),
            ("desk", true),
            ("Desk.example.com", true),
            ("desk2", false),
            ("192.168.0.2", false),
        ] {
            assert_eq!(is_this_machine(host, Some("DESK")), want, "{host}");
        }
        assert!(!is_this_machine("desk", None));
    }

    #[test]
    fn long_words_are_scanned_once() {
        let word = format!("{}\\", "=".repeat(4_000_000));
        let start = std::time::Instant::now();
        assert_eq!(forward_slashes(&word), word);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn system_directories_stand_for_posix_ones() {
        for (below, want) in [
            ("", Some("/")),
            ("*", Some("/")),
            ("a/..", Some("/")),
            ("users", Some("/Users")),
            ("users/me/", Some("/Users/user")),
            ("program files", Some("/usr")),
            ("progra~1", Some("/usr")),
            ("./windows/system32/drivers", Some("/usr")),
            ("windows/temp/x", None),
            ("users/me/work", None),
            ("work", None),
        ] {
            assert_eq!(system_root(below), want, "{below}");
        }
    }
}
