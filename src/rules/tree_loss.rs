//! Commands other than `rm` and `find` that lose a directory tree.

use std::borrow::Cow;

use crate::facts::fd;
use crate::facts::shell::{
    Argv, find_action_command, long_flag_matches, short_flag_cluster_contains,
};
use crate::self_paths::{
    RSYNC_SHORT_VALUES, copied_name, join_dir, moved_or_emptied_trees, read_options,
};

use super::destructive_rm::{is_catch_all, removes_found_entry};

/// How a command loses a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Loss {
    /// It deletes the tree for good, like `rm -rf`.
    Deleted,
    /// It moves the tree away, or makes it a copy of another one. Done to
    /// parts of `/usr` or a home all the time (`mv /etc/x.conf /tmp`,
    /// `rsync --delete site/ /var/www/`), so only the loss of a whole root
    /// counts.
    Displaced,
}

/// The trees that `argv`, a command without its prefix wrappers, loses.
pub(super) fn lost_trees(argv: &Argv) -> Vec<(Loss, String)> {
    let words = argv.args.as_slice();
    let operands = || argv.positional().map(str::to_owned).collect();
    let (loss, trees): (_, Vec<String>) = match argv.head_basename() {
        "mv" => (Loss::Displaced, moved_or_emptied_trees("mv", words)),
        "rsync" => (Loss::Displaced, rsync_losses(words)),
        "tar" | "gtar" => (Loss::Displaced, tar_removed(words)),
        "trash" | "trash-put" => (Loss::Displaced, operands()),
        "gio" if words.first().is_some_and(|a| a == "trash") => (Loss::Displaced, operands()),
        "rimraf" if !asks_first(argv) => (Loss::Deleted, operands()),
        _ => (Loss::Deleted, fd_losses(argv)),
    };
    trees.into_iter().map(|tree| (loss, tree)).collect()
}

/// The command a JavaScript package runner starts (`npx -y rimraf@6 ~`).
pub(super) fn without_package_runner(argv: &Argv) -> Cow<'_, Argv> {
    let mut words = argv.args.iter().enumerate();
    let mut next = || words.find(|(_, w)| !w.is_empty() && !w.starts_with('-'));
    let named = match argv.head_basename() {
        "npx" | "bunx" | "pnpx" => next(),
        "npm" | "pnpm" | "yarn" | "bun" => match next() {
            Some((_, verb)) if matches!(verb.as_str(), "exec" | "dlx" | "x") => next(),
            // `yarn rimraf`, unlike `yarn rm`, runs the package.
            direct => direct.filter(|(_, w)| *w == "rimraf"),
        },
        _ => None,
    };
    named.map_or(Cow::Borrowed(argv), |(at, package)| {
        let mut inner = argv.clone();
        inner.head = package.split('@').take(1).collect();
        inner.args.drain(..=at);
        Cow::Owned(inner)
    })
}

/// `rimraf -i` deletes nothing without an answer.
fn asks_first(argv: &Argv) -> bool {
    argv.flags()
        .any(|f| f == "--interactive" || short_flag_cluster_contains(f, 'i'))
}

fn fd_losses(argv: &Argv) -> Vec<String> {
    fd::search(argv)
        .filter(|search| search.whole_tree)
        .filter(|search| {
            let action: Vec<&str> = std::iter::once("-exec")
                .chain(search.command.iter().map(String::as_str))
                .collect();
            find_action_command(&action).is_some_and(|c| removes_found_entry(&c))
        })
        .map_or_else(Vec::new, |search| search.starts)
}

/// The destination that `--delete` makes a copy of a source directory, and
/// the sources of `--remove-source-files`.
fn rsync_losses(args: &[String]) -> Vec<String> {
    if rsync_spares_everything(args) {
        return Vec::new();
    }
    let trees = moved_or_emptied_trees("rsync", args);
    if args.iter().any(|a| a.starts_with("--remove-s")) {
        return trees;
    }
    // `--delete` cleans the destination itself only when a source stands
    // for a directory's contents. With `src/*` it cleans `DEST/<name>`.
    let names_contents =
        |a: &str| a.ends_with('/') || (copied_name(a, true).is_none() && !a.ends_with('*'));
    trees
        .into_iter()
        .filter(|dest| {
            args.iter()
                .any(|a| a != dest && !a.starts_with('-') && names_contents(a))
        })
        .collect()
}

/// Whether the options keep `rsync` from deleting more than what they name:
/// a dry run, a list of files, or a filter that excludes all the rest.
/// Rules read from a file are not seen and do not count.
fn rsync_spares_everything(args: &[String]) -> bool {
    let options = read_options(args, RSYNC_SHORT_VALUES);
    let has = |names: &[&str]| options.iter().any(|(name, _)| names.contains(name));
    if has(&["n", "--dry-run", "--list-only", "--files-from"]) {
        return true;
    }
    // The first rule that matches a file decides.
    let first_for_all = options.iter().find_map(|(name, value)| {
        let value = (*value)?;
        let (keeps, pattern) = match *name {
            "--exclude" => (true, value),
            "--include" => (false, value),
            "f" | "--filter" => {
                let (rule, pattern) = value.split_once([' ', '_'])?;
                match rule {
                    "-" | "exclude" => (true, pattern),
                    "+" | "include" => (false, pattern),
                    _ => return None,
                }
            },
            _ => return None,
        };
        // `*/` is for directories only.
        is_catch_all(pattern.strip_prefix('/').unwrap_or(pattern)).then_some(keeps)
    });
    first_for_all == Some(true) && !has(&["--delete-excluded"])
}

/// What `tar --remove-files` puts in the archive and then deletes.
fn tar_removed(args: &[String]) -> Vec<String> {
    const SHORT_VALUES: &str = "bfgCFHIKLNTVX";
    const LONG_VALUES: &[&str] = &[
        "--after-date",
        "--blocking-factor",
        "--exclude",
        "--exclude-from",
        "--file",
        "--files-from",
        "--format",
        "--group",
        "--label",
        "--listed-incremental",
        "--mode",
        "--mtime",
        "--newer",
        "--newer-mtime",
        "--owner",
        "--transform",
        "--use-compress-program",
        "--xform",
    ];
    if !args
        .iter()
        .any(|a| a.starts_with("--rem") && long_flag_matches(a, "remove-files"))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut dir: Option<String> = None;
    let mut words = args.iter().map(String::as_str);
    let mut first = true;
    while let Some(word) = words.next() {
        // `tar cfC x.tar / usr`: old-style letters need no `-`.
        let old_style = std::mem::take(&mut first) && !word.starts_with('-');
        if word == "--" {
            out.extend(words.map(|w| join_dir(dir.as_deref(), w)));
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((word, None), |(name, v)| (&word[..name.len() + 2], Some(v)));
            let is_dir = name.len() > 3 && "--directory".starts_with(name);
            if is_dir || LONG_VALUES.contains(&name) {
                let value = inline.or_else(|| words.next());
                if let Some(value) = value.filter(|_| is_dir) {
                    dir = Some(join_dir(dir.as_deref(), value));
                }
            }
        } else if old_style || word.starts_with('-') {
            let letters = word.strip_prefix('-').unwrap_or(word);
            for (at, c) in letters.char_indices() {
                if !SHORT_VALUES.contains(c) {
                    continue;
                }
                let attached = &letters[at + c.len_utf8()..];
                let takes_next = old_style || attached.is_empty();
                let value = if takes_next {
                    words.next()
                } else {
                    Some(attached)
                };
                if let Some(value) = value.filter(|_| c == 'C') {
                    // Each `-C` is relative to the one before.
                    dir = Some(join_dir(dir.as_deref(), value));
                }
                if !old_style {
                    break;
                }
            }
        } else if !word.is_empty() {
            out.push(join_dir(dir.as_deref(), word));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::decision::Decision;
    use crate::hook_input::HookInput;
    use crate::rules::ConfigRule;
    use crate::rules::destructive_rm::{DestructiveRm, RmUnknownDirectory};

    fn judge(rule: &dyn ConfigRule, cmd: &str) -> Option<Decision> {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        };
        rule.evaluate(&crate::facts::extract(&input), &input)
    }

    fn assert_deny(cmds: &[&str]) {
        for cmd in cmds {
            let result = judge(&DestructiveRm, cmd);
            assert!(
                matches!(result, Some(Decision::Deny { .. })),
                "expected deny for {cmd:?}, got {result:?}"
            );
        }
    }

    fn assert_allow(cmds: &[&str]) {
        for cmd in cmds {
            let result = judge(&DestructiveRm, cmd);
            assert!(
                result.is_none(),
                "expected allow for {cmd:?}, got {result:?}"
            );
        }
    }

    #[test]
    // `${HOME:?}` is shell syntax, not a format string.
    #[allow(clippy::literal_string_with_formatting_args)]
    fn mv_may_not_take_a_whole_root_away() {
        assert_deny(&[
            "mv ~ /tmp/x",
            "mv ~/ /tmp/x",
            "mv ~/* /tmp/x",
            "mv ~/.[!.]* /tmp/x",
            "mv $HOME /tmp/x",
            "mv ${HOME:?} /tmp/x",
            "mv /usr /tmp/x",
            "mv /us* /tmp/x",
            "mv /usr/* /tmp/x",
            "mv /{usr,etc} /tmp/x",
            "mv /* /tmp/x",
            "mv /home /tmp/x",
            "mv /home/alice /tmp/x",
            "mv /home/* /tmp/x",
            "mv /home/alice/* /tmp/x",
            "mv /private/etc /tmp/x",
            "mv /usr/local/../../etc /tmp/x",
            "mv ~/a/.. /tmp/x",
            "mv ~/../bob /tmp/x",
            "mv ~/../.. /tmp/x",
            "mv a /usr /tmp/x",
            "mv -t /tmp/x a /usr",
            "mv -S .bak /usr /tmp/x",
            "sudo mv -f /usr /tmp/x",
            "echo ~ | xargs mv -t /tmp/x",
            "bash -c 'mv ~ /tmp/x'",
            "cd / && mv usr /tmp/x",
            "cd ~ && mv * /tmp/x",
            "cd /usr/lib && mv .. /tmp/x",
        ]);
        assert_allow(&[
            "mv a b",
            "mv ../a .",
            "mv .. x",
            "mv ~/a /tmp/x",
            "mv ~/*.log /tmp/x",
            "mv a ~",
            "mv a /usr",
            "mv -t /usr a",
            "mv /etc/nginx/nginx.conf /tmp/x",
            "mv /usr/local/foo /tmp/x",
            "mv /var/log/*.gz /tmp/x",
            "mv /home/alice/a /tmp/x",
            "mv /home/*/a /tmp/x",
            "mv /*.tar /tmp/x",
            "mv /tmp/* x",
            "mv /tmp/usr x",
            "mv /usr/../tmp/a x",
            "mv $X /tmp/x",
            "cp -r ~ /tmp/x",
            "cd /tmp && mv usr x",
            "cd /usr && mv lib x",
        ]);
    }

    #[test]
    fn a_shared_root_is_asked_about_whatever_empties_it() {
        let result = judge(&DestructiveRm, "mv /mnt/* /tmp/x");
        assert!(matches!(result, Some(Decision::Ask { .. })), "{result:?}");
    }

    #[test]
    fn the_reason_says_what_happens_to_the_directory() {
        for (cmd, text) in [
            ("mv ~ /tmp/x", "moves away or empties"),
            ("cd / && mv usr /tmp/x", "moves away or empties"),
            ("rimraf ~", "recursively deletes"),
            ("cd / && rimraf usr", "recursively deletes"),
            (
                "cd \"$D\" && mv /usr x; rm -rf lib",
                "moves away or empties",
            ),
        ] {
            let Some(Decision::Deny { reason, .. }) = judge(&DestructiveRm, cmd) else {
                panic!("expected deny for {cmd:?}");
            };
            assert!(reason.contains(text), "{cmd:?}: {reason}");
        }
    }

    #[test]
    fn only_deletion_in_an_unknown_directory_is_asked_about() {
        for (cmd, asks) in [
            ("cd \"$D\" && rimraf lib", true),
            ("cd \"$D\" && fd . lib -x rm", true),
            ("cd \"$D\" && mv a b", false),
            ("cd \"$D\" && rsync -a --delete a/ b/", false),
            ("cd \"$D\" && tar cf x.tar --remove-files a", false),
            ("cd \"$D\" && rm -rf lib && mv a b", true),
        ] {
            let result = judge(&RmUnknownDirectory, cmd);
            assert_eq!(result.is_some(), asks, "{cmd:?}: {result:?}");
        }
    }

    #[test]
    fn rsync_may_not_empty_a_whole_root() {
        assert_deny(&[
            "rsync -a --delete empty/ /usr/",
            "rsync -a --delete empty/ /usr",
            "rsync -a --delete empty/. ~",
            "rsync -a --delete . ~/",
            "rsync -a --del empty/ ~/",
            "rsync -a --delete-after empty/ /",
            "rsync -a --delete \"$SRC\" ~/",
            "rsync -a --delete \"$SRC/\" ~/",
            "rsync -a --delete host:/x/ /home/alice/",
            "rsync -a --delete host: ~/",
            "rsync -a --delete a empty/ /usr/",
            "rsync -a --delete --exclude=.cache empty/ ~/",
            "rsync -a --delete --exclude-from=f empty/ ~/",
            "rsync -a --delete --include='*' --exclude='*' empty/ ~/",
            "rsync -a --delete -f '+ *' -f '- *' empty/ ~/",
            "rsync -a --delete -f '. f' empty/ ~/",
            "rsync -a --delete --delete-excluded --exclude='*' empty/ ~/",
            "rsync -a --remove-source-files /usr/ /tmp/x",
            "rsync -a --remove-source-files /usr /tmp/x",
            "rsync -a --remove-sent-files ~ host:x",
            "cd ~ && rsync -a --delete bak/ .",
        ]);
        assert_allow(&[
            "rsync -a empty/ /usr/",
            "rsync -a --delete site/ /var/www/html/",
            "rsync -a --delete site/ ../public/",
            "rsync -a --delete ~/ /backup/",
            "rsync -a --delete / host:/backup/",
            "rsync -a --delete /usr /backup/",
            "rsync -a --delete .config ~/",
            "rsync -a --delete dotfiles/* ~/",
            "rsync -an --delete empty/ ~/",
            "rsync -a --dry-run --delete empty/ ~/",
            "rsync -a --list-only --delete empty/ ~/",
            "rsync -a --delete --files-from=f bak/ ~/",
            "rsync -a --delete --include='.vim/***' --exclude='*' bak/ ~/",
            "rsync -a --delete --include='*/' --include='*.md' --exclude '*' bak/ ~/",
            "rsync -a --delete --filter='exclude /**' bak/ ~/",
            "rsync -a --delete-missing-args empty/ ~/",
            "rsync -a --remove-source-files ~/a/ /tmp/x",
        ]);
    }

    #[test]
    fn tar_may_not_remove_a_whole_root() {
        assert_deny(&[
            "tar cf x.tar --remove-files /usr",
            "tar --remove-files -cf x.tar ~",
            "tar -cf x.tar ~ --remove",
            "tar -cfx.tar --remove-files -- /usr",
            "tar -C / -cf x.tar --remove-files usr",
            "tar cfC x.tar / --remove-files usr",
            "tar cf x.tar --remove-files --directory=/ usr",
            "tar cf x.tar --remove-files --directory / -C usr .",
            "tar cf x.tar --remove-files -C/ usr",
            "tar cf x.tar --remove-files --exclude .cache ~",
            "cd / && gtar cf x.tar --remove-files usr",
        ]);
        assert_allow(&[
            "tar cf x.tar /usr",
            "tar cf x.tar --remove-files build",
            "tar cf x.tar --remove-files /var/log/app",
            "tar cf x.tar --remove-files -C /var/log app",
            "tar cf x.tar --remove-files --exclude /usr build",
            "tar cf x.tar --remove-files --exclude=/usr build",
            "tar cf x.tar --remove-files -X ~ build",
            "tar cfX x.tar ~ --remove-files build",
            "tar cf x.tar --record-size=512 /usr",
        ]);
    }

    #[test]
    fn rimraf_is_rm_rf() {
        assert_deny(&[
            "rimraf ~",
            "rimraf build /usr/lib",
            "rimraf -g '/usr/*'",
            "npx rimraf ~",
            "npx -y rimraf@6 ~",
            "bunx rimraf ~",
            "pnpm dlx rimraf ~",
            "npm exec -- rimraf ~",
            "yarn rimraf ~",
            "npx rm -rf ~",
            "node_modules/.bin/rimraf ~",
        ]);
        assert_allow(&[
            "rimraf dist",
            "npx rimraf dist node_modules",
            "rimraf -i ~",
            "rimraf --interactive ~",
            "npx eslint ~",
            "pnpm rm -r /usr",
            "npm install rimraf",
            "npx",
        ]);
    }

    #[test]
    fn a_whole_root_may_not_go_to_the_trash() {
        assert_deny(&[
            "trash-put ~",
            "trash ~",
            "gio trash ~",
            "gio trash -f /home/alice",
        ]);
        assert_allow(&[
            "trash-put ~/a",
            "trash-put /etc/a",
            "trash ../a",
            "gio trash ~/a",
            "gio trash --list",
            "gio info ~",
            "gio",
        ]);
    }

    #[test]
    fn fd_is_read_like_find() {
        assert_deny(&[
            "fd . /usr -x rm",
            "fd . /usr -X rm -rf",
            "fdfind -H . ~ -t f -x unlink",
            "fd . ~ -x mv {} /tmp/x",
            "fd . ~ -x mv -t /tmp/x",
            "fd -C / . usr -x rm -rf",
            "fd . /usr | xargs rm -rf",
            "fd . /usr -t f -0 | xargs -0 unlink",
            "cd / && fd . usr -x rm",
            "fd x -x rm -rf /",
        ]);
        assert_allow(&[
            "fd . /usr",
            "fd . /usr -x ls",
            "fd . /usr -x rm -i",
            "fd . /usr -x mv /tmp/x {}",
            "fd x /usr -x rm",
            "fd -e pyc . ~ -x rm",
            "fd -e pyc . ~ | xargs rm",
            "fd . build -x rm -rf",
            "fd . /usr | xargs ls",
            "fd . /usr -x ls | xargs rm -f",
        ]);
    }
}
