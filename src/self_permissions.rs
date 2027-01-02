//! Changes that leave the contents of a directory alone, but keep others
//! from reading them: its permissions, and a file system mounted over it.

use super::{Reach, fetcher_words, is_abbreviation, read_options};
use crate::facts::shell::{Argv, is_flag, short_flag_cluster_contains};

/// What a command does to the permissions of its operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Permissions {
    /// Nothing beyond the operands themselves.
    Kept,
    /// How far it reaches from each operand.
    Changed(Reach),
    /// A mode decided at run time (`chmod "$M"`, `chmod --reference=x`).
    Unread,
}

/// What the owner may do with a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Access {
    read: bool,
    write: bool,
    search: bool,
}

impl Access {
    const fn from_digit(digit: u32) -> Self {
        Self {
            read: digit & 4 != 0,
            write: digit & 2 != 0,
            search: digit & 1 != 0,
        }
    }
}

pub(super) fn change(argv: &Argv) -> Permissions {
    let (mode, recursive) = match argv.head_basename() {
        "chown" | "chgrp" => return Permissions::Changed(Reach::Unpacked),
        "chmod" => (
            chmod_mode(argv),
            argv.args
                .iter()
                .any(|a| short_flag_cluster_contains(a, 'R') || is_abbreviation(a, "--recursive")),
        ),
        // The mode also applies to a directory that exists.
        "install" => match install_dir_mode(argv) {
            Some(mode) => (Some(mode.to_owned()), false),
            None => return Permissions::Kept,
        },
        "setfacl" => match acl_owner_mode(argv) {
            Some(mode) => (Some(mode), false),
            None => return Permissions::Kept,
        },
        _ => return Permissions::Kept,
    };
    match mode.as_deref().and_then(owner_access) {
        None => Permissions::Unread,
        Some(access) if !access.read || !access.search => Permissions::Changed(Reach::Locked {
            files: !access.read,
        }),
        Some(access) if recursive && !access.write => Permissions::Changed(Reach::Unpacked),
        Some(_) => Permissions::Kept,
    }
}

/// The mode `chmod` is given, which may look like an option (`chmod -rwx`).
fn chmod_mode(argv: &Argv) -> Option<String> {
    if argv.args.iter().any(|a| a.starts_with("--ref")) {
        return None;
    }
    let dashed: Vec<&str> = argv
        .args
        .iter()
        .take_while(|a| *a != "--")
        .map(String::as_str)
        .filter(|a| {
            a.strip_prefix('-')
                .is_some_and(|rest| rest.starts_with(|c| "rwxXstugo01234567".contains(c)))
        })
        .collect();
    if !dashed.is_empty() {
        return Some(dashed.join(","));
    }
    let end = argv.args.iter().position(|a| a == "--");
    argv.args
        .iter()
        .enumerate()
        .find(|(at, a)| Some(*at) != end && (!is_flag(a) || end.is_some_and(|end| *at > end)))
        .map(|(_, mode)| mode.clone())
}

/// The mode of `install -d -m MODE DIR…`.
fn install_dir_mode(argv: &Argv) -> Option<&str> {
    let options = read_options(&argv.args, "tSmogfB");
    let is = |name: &str, short: &str, long: &str| name == short || is_abbreviation(name, long);
    options
        .iter()
        .any(|(name, _)| is(name, "d", "--directory"))
        .then(|| {
            options
                .iter()
                .rev()
                .find(|(name, _)| is(name, "m", "--mode"))
                .and_then(|(_, value)| *value)
        })?
}

/// What `setfacl -m u::PERMS` gives the owner, as a `chmod` mode. Entries
/// for named users do not apply to the owner.
fn acl_owner_mode(argv: &Argv) -> Option<String> {
    let perms = read_options(&argv.args, "mMxX")
        .into_iter()
        .filter(|(name, _)| *name == "m" || is_abbreviation(name, "--modify") || *name == "--set")
        .filter_map(|(_, entries)| entries)
        .flat_map(|entries| entries.split(','))
        .filter_map(|entry| {
            entry
                .strip_prefix("u::")
                .or_else(|| entry.strip_prefix("user::"))
        })
        .next_back()?;
    Some(match perms {
        digit if digit.starts_with(|c: char| c.is_ascii_digit()) => format!("{digit}00"),
        letters => format!("u={}", letters.replace('-', "")),
    })
}

/// What `mode` leaves the owner of a directory who could do everything, or
/// `None` if it cannot be told.
fn owner_access(mode: &str) -> Option<Access> {
    let mut access = Access::from_digit(7);
    if let Some(digit) = owner_digit(mode) {
        return Some(Access::from_digit(digit));
    }
    for clause in mode.split(',') {
        let (who, mut actions) = clause.split_at(clause.find(['+', '-', '='])?);
        if !who.chars().all(|c| "ugoa".contains(c)) {
            return None;
        }
        let owner = who.is_empty() || who.contains(['u', 'a']);
        while let Some(operator) = actions.chars().next() {
            let rest = &actions[1..];
            let (perms, next) = rest.split_at(rest.find(['+', '-', '=']).unwrap_or(rest.len()));
            actions = next;
            let given = match owner_digit(perms) {
                Some(digit) => Access::from_digit(digit),
                None if perms == "u" => access,
                None if perms.chars().all(|c| "rwxXst".contains(c)) => Access {
                    read: perms.contains('r'),
                    write: perms.contains('w'),
                    search: perms.contains(['x', 'X']),
                },
                None if owner => return None,
                None => continue,
            };
            if !owner {
                continue;
            }
            let apply = |now: bool, given: bool| match operator {
                '+' => now || given,
                '-' => now && !given,
                _ => given,
            };
            access = Access {
                read: apply(access.read, given.read),
                write: apply(access.write, given.write),
                search: apply(access.search, given.search),
            };
        }
    }
    Some(access)
}

/// The owner's digit of an octal mode.
fn owner_digit(mode: &str) -> Option<u32> {
    let bits = u32::from_str_radix(mode, 8).ok()?;
    mode.starts_with(|c: char| c.is_ascii_digit())
        .then_some(bits >> 6 & 7)
}

/// The directory `mount` covers with other contents. What is open below `/`
/// stays visible when something is mounted there.
pub(super) fn mount_point(argv: &Argv) -> Option<&str> {
    if argv.head_basename() != "mount" {
        return None;
    }
    let (options, mut operands) = fetcher_words(&argv.args, "toLUON");
    operands.retain(|word| {
        !options.iter().any(|(name, value)| {
            ["--options", "--types", "--source"].contains(name)
                && value.is_some_and(|value| std::ptr::eq(value, *word))
        })
    });
    let value = |long: &str| {
        options
            .iter()
            .find(|(name, _)| *name == long)
            .and_then(|(_, value)| *value)
    };
    let changes_flags = options.iter().any(|(name, value)| {
        matches!(*name, "o" | "--options")
            && value.is_some_and(|v| v.split(',').any(|o| o == "remount"))
    }) || (operands.len() < 2
        && options.iter().any(|(name, _)| name.starts_with("--make-")));
    value("--target")
        .or_else(|| operands.last().copied())
        .filter(|dir| !changes_flags && *dir != "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::scope::MapEnv;
    use crate::hook_input::HookInput;
    use crate::self_paths::ProtectedPaths;

    fn command(line: &str) -> Argv {
        let bash = crate::facts::shell::parse(line);
        bash.commands()[0].clone()
    }

    #[test]
    fn modes_tell_what_the_owner_keeps() {
        for (mode, expected) in [
            ("755", "rwx"),
            ("0700", "rwx"),
            ("2775", "rwx"),
            ("555", "rx"),
            ("644", "rw"),
            ("000", ""),
            ("0", ""),
            ("7", ""),
            ("u+w", "rwx"),
            ("+x", "rwx"),
            ("a-w", "rx"),
            ("-w", "rx"),
            ("go-rwx", "rwx"),
            ("o-rwx,g-w", "rwx"),
            ("u-rx", "w"),
            ("ug-r", "wx"),
            ("a-x+X", "rwx"),
            ("-x,+X", "rwx"),
            ("a=rX,u+w", "rwx"),
            ("a=", ""),
            ("u=rw", "rw"),
            ("u=", ""),
            ("go=u", "rwx"),
            ("u-u", ""),
            ("go=g", "rwx"),
            ("+t", "rwx"),
            ("=755", "rwx"),
            ("-700", ""),
            ("-022", "rwx"),
        ] {
            let access = owner_access(mode).expect(mode);
            let kept: String = [
                (access.read, 'r'),
                (access.write, 'w'),
                (access.search, 'x'),
            ]
            .iter()
            .filter_map(|(kept, c)| kept.then_some(*c))
            .collect();
            assert_eq!(kept, expected, "{mode}");
        }
        for mode in ["$M", "", "u=g", "999", "k+x", "u+$P", "+a everyone", "755,"] {
            assert_eq!(owner_access(mode), None, "{mode}");
        }
    }

    #[test]
    fn commands_reach_as_far_as_their_mode_says() {
        let locked = |files| Permissions::Changed(Reach::Locked { files });
        let unpacked = Permissions::Changed(Reach::Unpacked);
        for (line, expected) in [
            ("chmod 000 d", locked(true)),
            ("chmod -r d", locked(true)),
            ("chmod d -rwx", locked(true)),
            ("chmod -R 644 d", locked(false)),
            ("chmod -x d", locked(false)),
            ("chmod -- -x d", locked(false)),
            ("chmod -v -- 000 d", locked(true)),
            ("chmod a-w d", Permissions::Kept),
            ("chmod -R a-w d", unpacked),
            ("chmod --recursive a-w d", unpacked),
            ("chmod -vR u+rwX d", Permissions::Kept),
            ("chmod 755 d", Permissions::Kept),
            ("chmod \"$M\" d", Permissions::Unread),
            ("chmod --reference=x d", Permissions::Unread),
            ("chmod --reference x d", Permissions::Unread),
            ("chown me d", unpacked),
            ("chgrp -R me d", unpacked),
            ("install -d -m 000 d", locked(true)),
            ("install -dm000 d", locked(true)),
            ("install --directory --mode=600 d", locked(false)),
            ("install -d -m 755 d", Permissions::Kept),
            ("install -d d", Permissions::Kept),
            ("install -m 000 x d", Permissions::Kept),
            ("setfacl -m u::--- d", locked(true)),
            ("setfacl --modify=user::rw- d", locked(false)),
            ("setfacl -mu::0 d", locked(true)),
            ("setfacl -Rmu::--- d", locked(true)),
            ("setfacl --set u::-,g::- d", locked(true)),
            ("setfacl -x u::0 d", Permissions::Kept),
            ("setfacl -m g::r,u::0 d", locked(true)),
            ("setfacl -m u::rwx,g::- d", Permissions::Kept),
            ("setfacl -m u::7 d", Permissions::Kept),
            ("setfacl -m u:me:- d", Permissions::Kept),
            ("setfacl -m d:u::- d", Permissions::Kept),
            ("setfacl -b d", Permissions::Kept),
            ("touch d", Permissions::Kept),
        ] {
            assert_eq!(change(&command(line)), expected, "{line}");
        }
    }

    #[test]
    fn mount_covers_its_last_operand() {
        for (line, expected) in [
            ("mount --bind x d", Some("d")),
            ("mount -t tmpfs none d", Some("d")),
            ("mount x d -o bind", Some("d")),
            ("mount none d --types tmpfs", Some("d")),
            ("mount --options bind x d", Some("d")),
            ("mount --target d --source x", Some("d")),
            ("mount --target=d x", Some("d")),
            ("mount --make-private x d", Some("d")),
            ("mount d", Some("d")),
            ("mount", None),
            ("mount x /", None),
            ("mount -o remount,ro d", None),
            ("mount --options=remount d", None),
            ("mount --make-rprivate d", None),
            ("umount d", None),
        ] {
            assert_eq!(mount_point(&command(line)), expected, "{line}");
        }
    }

    /// The decision on `line` in a project with a few settings files, next
    /// to another directory, with the ptuf binary in its own `bin`.
    #[track_caller]
    fn check(expected: &str, lines: &[&str]) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let src = crate::facts::path::canonicalize(dir.path()).expect("canonical");
        let root = src.join("repo");
        for file in [
            ".claude/settings.json",
            ".github/hooks/ptuf.json",
            "sub/.claude/settings.json",
            ".kiro/x",
            "lib/x",
            "bin/ptuf",
        ] {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            std::fs::write(file, "{}").expect("write");
        }
        let env = MapEnv::new(&[("HOME", "/h")]);
        let mut protected = ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        protected.binary = Some(root.join("bin/ptuf"));
        for line in lines {
            let command = line.replace("SRC", &src.to_string_lossy().replace('\\', "/"));
            let kinds = protected.classify_input(&HookInput {
                tool_name: "Bash".into(),
                tool_input: serde_json::json!({ "command": command }),
            });
            let decision = match (kinds.is_empty(), kinds.unclassified()) {
                (false, _) => "deny",
                (true, true) => "ask",
                (true, false) => "allow",
            };
            assert_eq!(decision, expected, "{line}");
        }
    }

    #[test]
    fn directories_of_protected_files_stay_readable() {
        check(
            "deny",
            &[
                "chmod 000 .claude",
                "chmod 000 .github",
                "chmod 000 sub/.claude",
                "chmod 000 .",
                "chmod -R a-r .",
                "chmod 000 SRC",
                "chmod 000 /",
                "chmod 000 .cl*",
                "chmod 000 bin",
                "chmod -R 644 .",
                "chmod -R a-w .claude",
                "chmod -R a-w .cl*",
                "cd .claude && chmod 000 .",
                "sudo chmod 000 .claude",
                "chown -R nobody .claude",
                "chown -R nobody .g*",
                "chgrp -R nobody .github",
                "install -d -m 000 .claude",
                "setfacl -m u::--- .",
                "mount --bind /tmp/x .claude",
                "mount -t tmpfs none .claude",
                "mount -t tmpfs none .",
                "find . -exec chmod 000 {} +",
                "find . -type f -exec chmod a-r {} +",
                "find . -type d -exec chmod 644 {} +",
                "find . -type d | xargs chmod a-x",
            ],
        );
    }

    #[test]
    fn modes_read_at_run_time_ask() {
        check(
            "ask",
            &[
                "chmod \"$M\" .claude",
                "chmod -R \"$M\" .",
                "find . -type d -exec chmod \"$M\" {} +",
                "find .claude -exec sudo chmod --reference=x {} +",
                "chmod --reference=/tmp/x .claude",
                "setfacl -b .claude",
            ],
        );
    }

    #[test]
    fn harmless_changes_of_a_project_are_allowed() {
        check(
            "allow",
            &[
                "chmod -R u+rwX .",
                "chmod -R a-x+X .",
                "chmod -R go-rwx .",
                "chmod -R 755 SRC/repo",
                "chmod -R a-w .",
                "chmod -R a-w lib",
                "chmod 000 lib",
                "chmod -R a-w bin",
                "chmod 700 .claude",
                "chmod a-w .claude",
                "chmod -R u+w .claude",
                "chmod \"$M\" lib",
                "sudo chown -R me:me .",
                "sudo chown -R me SRC",
                "sudo chown -R me SRC/*",
                "sudo chown -R me .kir*",
                "find lib -exec chmod \"$M\" {} +",
                "chown -R me bin",
                "chown -R me bi*",
                "chown -R --reference .claude lib",
                "mount --bind . /mnt/x",
                "mount -o remount,rw /",
                "find . -type f -exec chmod 644 {} +",
                "find . -type d -exec chmod 755 {} +",
                "find . -exec chown me {} +",
            ],
        );
    }
}
