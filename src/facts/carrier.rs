//! Tools that run a command, or shell code, given in their arguments.
//!
//! Wrappers that do nothing else (`sudo`, `fakeroot`) are peeled by
//! `shell::PREFIX_WRAPPERS`. The [`RUNNERS`] here are peeled too, but have a
//! name of their own (`uv`) that plugins may look for, so it stays
//! matchable. For the other tools (`npx`, `tar`) the outer command stays and
//! the code it runs is surfaced beside it.

use std::collections::HashMap;
use std::sync::LazyLock;

use super::embedded;
use super::shell::ValueFlag::{self, Both, Long, Short};
use super::shell::{Argv, PrefixWrapper, bare_argv};

/// A tool that runs its operands as a command, after a subcommand or a
/// marker.
struct Runner {
    /// The tool and its value-taking options.
    spec: PrefixWrapper,
    /// The subcommands that run a command; empty when none is needed.
    subcommands: &'static [&'static str],
    /// Words the command must follow. Empty: it follows the options.
    markers: &'static [&'static str],
    /// Operands before the command (`direnv exec DIR CMD`).
    operands: usize,
}

const fn runner(
    name: &'static str,
    subcommands: &'static [&'static str],
    value_flags: &'static [ValueFlag],
) -> Runner {
    Runner {
        spec: PrefixWrapper {
            name,
            value_flags,
            operands: 0,
        },
        subcommands,
        markers: &[],
        operands: 0,
    }
}

/// `uv` options of `uv run` that take a value, and the global ones.
const UV_VALUE_FLAGS: &[ValueFlag] = &[
    Both('p', "python"),
    Both('w', "with"),
    Both('i', "index-url"),
    Both('f', "find-links"),
    Both('P', "upgrade-package"),
    Both('C', "config-setting"),
    Long("with-editable"),
    Long("with-requirements"),
    Long("extra"),
    Long("no-extra"),
    Long("group"),
    Long("no-group"),
    Long("only-group"),
    Long("env-file"),
    Long("package"),
    Long("index"),
    Long("default-index"),
    Long("extra-index-url"),
    Long("index-strategy"),
    Long("keyring-provider"),
    Long("allow-insecure-host"),
    Long("project"),
    Long("directory"),
    Long("config-file"),
    Long("cache-dir"),
    Long("color"),
    Long("link-mode"),
    Long("resolution"),
    Long("prerelease"),
    Long("fork-strategy"),
    Long("exclude-newer"),
    Long("python-platform"),
    Long("refresh-package"),
    Long("reinstall-package"),
    Long("no-build-package"),
    Long("no-binary-package"),
];

const CONDA_VALUE_FLAGS: &[ValueFlag] = &[Both('n', "name"), Both('p', "prefix"), Long("cwd")];

const RUNNERS: &[Runner] = &[
    runner("uv", &["run"], UV_VALUE_FLAGS),
    runner(
        "poetry",
        &["run"],
        &[Both('C', "directory"), Both('P', "project")],
    ),
    runner("pipenv", &["run"], &[Long("python"), Long("pypi-mirror")]),
    runner("pdm", &["run"], &[Both('p', "project")]),
    runner("rye", &["run"], &[Long("pyproject")]),
    runner("conda", &["run"], CONDA_VALUE_FLAGS),
    runner("mamba", &["run"], CONDA_VALUE_FLAGS),
    runner("micromamba", &["run"], CONDA_VALUE_FLAGS),
    runner("bundle", &["exec"], &[]),
    runner("pnpm", &["exec"], &[Both('C', "dir"), Both('F', "filter")]),
    Runner {
        operands: 1,
        ..runner("direnv", &["exec"], &[])
    },
    // `mise exec [TOOL@VERSION]... -- CMD`
    Runner {
        markers: &["--"],
        ..runner("mise", &["exec", "x"], &[Both('C', "cd"), Both('E', "env")])
    },
    // `dotenv run CMD` (python-dotenv) and `dotenv CMD` (Ruby, Node).
    runner("dotenv", &["run"], DOTENV_VALUE_FLAGS),
    runner("dotenv", &[], DOTENV_VALUE_FLAGS),
    Runner {
        markers: &["-c", "--command"],
        ..runner("nix", &[], &[])
    },
    Runner {
        markers: &["--args", "-args"],
        ..runner("gdb", &[], &[])
    },
];

const DOTENV_VALUE_FLAGS: &[ValueFlag] = &[
    Both('f', "file"),
    Both('e', "export"),
    Both('q', "quote"),
    Short('v'),
];

impl Runner {
    fn command_start(&self, args: &[String]) -> Option<usize> {
        let mut start = 0;
        if !self.subcommands.is_empty() {
            start = self.spec.command_start(args);
            if !self.subcommands.contains(&args.get(start)?.as_str()) {
                return None;
            }
            start += 1;
        }
        let rest = args.get(start..)?;
        let offset = if self.markers.is_empty() {
            self.spec.command_start(rest) + self.operands
        } else {
            1 + rest
                .iter()
                .position(|a| self.markers.contains(&a.as_str()))?
        };
        Some(start + offset)
    }
}

/// The runners by name; see `shell::PREFIX_WRAPPERS_BY_NAME`.
static RUNNERS_BY_NAME: LazyLock<HashMap<&str, Vec<&Runner>>> = LazyLock::new(|| {
    let mut by_name: HashMap<&str, Vec<&Runner>> = HashMap::new();
    for runner in RUNNERS {
        by_name.entry(runner.spec.name).or_default().push(runner);
    }
    by_name
});

pub(super) fn is_runner(name: &str) -> bool {
    RUNNERS_BY_NAME.contains_key(name)
}

/// Index of the command that the runner `name` runs (`uv run CMD`,
/// `mise exec -- CMD`).
pub(super) fn command_start(name: &str, args: &[String]) -> Option<usize> {
    RUNNERS_BY_NAME
        .get(name)?
        .iter()
        .find_map(|r| r.command_start(args))
}

/// `fd` options that do not narrow what it finds. Like `find -type`, `-t`
/// still covers the whole tree in practice.
const FD_NEUTRAL: &[&str] = &[
    "hidden",
    "no-ignore",
    "no-ignore-vcs",
    "no-ignore-parent",
    "unrestricted",
    "absolute-path",
    "follow",
    "full-path",
    "print0",
    "one-file-system",
    "ignore-case",
    "case-sensitive",
    "threads",
    "type",
    "color",
    "max-depth",
    "search-path",
];

const FD: PrefixWrapper = PrefixWrapper {
    name: "fd",
    value_flags: &[
        Both('t', "type"),
        Both('j', "threads"),
        Both('c', "color"),
        Both('d', "max-depth"),
        Both('e', "extension"),
        Both('E', "exclude"),
        Both('S', "size"),
        Both('o', "owner"),
        Long("search-path"),
        Long("base-directory"),
        Long("min-depth"),
        Long("exact-depth"),
        Long("changed-within"),
        Long("changed-before"),
        Long("max-results"),
        Long("ignore-file"),
        Long("path-separator"),
        Long("format"),
        Long("and"),
    ],
    operands: 0,
};

fn fd_switches_are_neutral(letters: &str) -> bool {
    letters.chars().all(|c| "HIuaLp0is".contains(c))
}

/// Read the option of `fd` that starts a command (`-x`, `-HIx`, `--exec`):
/// the other switches in its cluster, and the first word of the command when
/// it is attached (`-xrm`, `--exec=rm`).
fn fd_exec_option(arg: &str) -> Option<(String, Option<String>)> {
    if let Some(long) = arg.strip_prefix("--exec") {
        let value = long.strip_prefix("-batch").unwrap_or(long);
        return match value.strip_prefix('=') {
            Some(word) => Some((String::new(), Some(word.to_string()))),
            None => value.is_empty().then(|| (String::new(), None)),
        };
    }
    let cluster = arg.strip_prefix('-').filter(|c| !c.starts_with('-'))?;
    let (switches, exec) = cluster.split_at(cluster.find(['x', 'X'])?);
    // `-ex`: the letters after a value option are its value.
    if FD.value_flag(&format!("-{switches}")).is_some() {
        return None;
    }
    let word = exec[1..].trim_start_matches('=');
    let attached = (!word.is_empty()).then(|| word.to_string());
    Some((switches.to_string(), attached))
}

/// The command of `fd PATTERN PATH -x CMD`. When nothing narrows the
/// search, every entry under `PATH` is an operand of it, as for
/// `find PATH -exec CMD {} +`, so `PATH` is appended.
pub(super) fn fd_command(command: &Argv) -> Option<Argv> {
    if !matches!(command.head_basename(), "fd" | "fdfind") {
        return None;
    }
    let args = command.args.as_slice();
    let (at, (switches, attached)) = args
        .iter()
        .enumerate()
        .find_map(|(at, arg)| Some((at, fd_exec_option(arg)?)))?;
    let block = args[at + 1..].split(|a| a == ";").next()?;
    let mut words = attached
        .iter()
        .chain(block)
        .filter(|a| !(a.starts_with('{') && a.ends_with('}')));
    let head = words.find(|a| !a.is_empty())?.clone();
    let mut words: Vec<String> = words.cloned().collect();

    let mut operands = Vec::new();
    let mut search_paths = Vec::new();
    let mut narrowed = !fd_switches_are_neutral(&switches);
    let mut rest = args[..at].iter();
    while let Some(arg) = rest.next() {
        if !arg.starts_with('-') {
            operands.push(arg.clone());
            continue;
        }
        let Some((flag, inline)) = FD.value_flag(arg) else {
            narrowed |= arg.strip_prefix("--").map_or_else(
                || !fd_switches_are_neutral(&arg[1..]),
                |long| !long.is_empty() && !FD_NEUTRAL.contains(&long),
            );
            continue;
        };
        let value = inline.map(str::to_string).or_else(|| rest.next().cloned());
        if flag.long() == Some("search-path") {
            search_paths.extend(value);
        } else {
            narrowed |= !flag.long().is_some_and(|l| FD_NEUTRAL.contains(&l));
        }
    }
    if !operands.is_empty() {
        let pattern = operands.remove(0);
        narrowed |= !matches!(pattern.as_str(), "" | "." | "^" | ".*");
    }
    if !narrowed {
        operands.append(&mut search_paths);
        words.append(&mut operands);
    }
    Some(bare_argv(head, words))
}

const NPX: PrefixWrapper = PrefixWrapper {
    name: "npx",
    value_flags: &[
        Both('c', "call"),
        Both('p', "package"),
        Both('w', "workspace"),
    ],
    operands: 0,
};

const NIX_SHELL: PrefixWrapper = PrefixWrapper {
    name: "nix-shell",
    value_flags: &[Long("run"), Long("command")],
    operands: 0,
};

const MISE_EXEC: PrefixWrapper = PrefixWrapper {
    name: "mise",
    value_flags: &[Both('c', "command"), Both('C', "cd"), Both('E', "env")],
    operands: 0,
};

const TAR: PrefixWrapper = PrefixWrapper {
    name: "tar",
    value_flags: &[
        Long("checkpoint-action"),
        Long("to-command"),
        Both('I', "use-compress-program"),
        Both('F', "info-script"),
        Long("new-volume-script"),
        Long("rsh-command"),
        // The rest only end a cluster: `-cfI x` writes a file named `I`.
        Both('f', "file"),
        Both('C', "directory"),
        Short('b'),
        Short('g'),
        Short('H'),
        Short('K'),
        Short('L'),
        Short('N'),
        Short('T'),
        Short('V'),
        Short('X'),
    ],
    operands: 0,
};

/// Values of the options of `spec` whose long name is in `names`.
fn values_of(spec: &PrefixWrapper, names: &[&str], args: &[String]) -> Vec<String> {
    spec.option_values(args)
        .into_iter()
        .filter(|(flag, _)| flag.long().is_some_and(|l| names.contains(&l)))
        .map(|(_, value)| value.to_string())
        .collect()
}

/// Shell code that the arguments of `head` carry.
pub(super) fn codes(head: &str, args: &[String]) -> Vec<String> {
    match head {
        // `npx eslint -c FILE`: options after the command are not npx's.
        "npx" => npx_codes(args),
        "npm" if args.first().is_some_and(|a| a == "exec" || a == "x") => npx_codes(&args[1..]),
        "nix-shell" => values_of(&NIX_SHELL, &["run", "command"], args),
        "mise" if args.iter().any(|a| a == "exec" || a == "x") => {
            let own = args.iter().position(|a| a == "--").unwrap_or(args.len());
            values_of(&MISE_EXEC, &["command"], &args[..own])
        },
        "hyperfine" => args.iter().filter_map(|a| hyperfine_code(a)).collect(),
        "tar" | "gtar" | "bsdtar" => TAR
            .option_values(args)
            .into_iter()
            .filter_map(|(flag, value)| match flag.long()? {
                "file" | "directory" => None,
                "checkpoint-action" => value.strip_prefix("exec="),
                _ => Some(value),
            })
            .map(str::to_string)
            .collect(),
        "awk" | "gawk" | "mawk" | "nawk" => awk_programs(args)
            .iter()
            .flat_map(|a| embedded::awk_codes(a))
            .collect(),
        "sed" | "gsed" => sed_scripts(args)
            .iter()
            .flat_map(|s| embedded::sed_codes(s))
            .collect(),
        "ssh" | "scp" | "sftp" => ssh_settings(head, args)
            .filter_map(|setting| {
                ssh_value(
                    setting,
                    &["proxycommand", "localcommand", "knownhostscommand"],
                )
            })
            .map(str::to_string)
            .collect(),
        "vim" | "vi" | "nvim" | "ex" | "view" | "gvim" => editor_commands(args)
            .into_iter()
            .flat_map(embedded::vim_codes)
            .collect(),
        _ => Vec::new(),
    }
}

fn npx_codes(args: &[String]) -> Vec<String> {
    let own = NPX.command_start(args).min(args.len());
    values_of(&NPX, &["call"], &args[..own])
}

/// `hyperfine` runs every operand, and the values of `--prepare` and its
/// like, in a shell. A value of any other option is read as code too: it is
/// a number, a name or a file, which as a command matches no rule.
fn hyperfine_code(arg: &str) -> Option<String> {
    let code = if let Some(long) = arg.strip_prefix("--") {
        long.split_once('=')?.1
    } else if arg.starts_with('-') {
        arg.get(2..)?
    } else {
        arg
    };
    (!code.is_empty()).then(|| code.to_string())
}

const AWK: PrefixWrapper = PrefixWrapper {
    name: "awk",
    value_flags: &[
        Both('e', "source"),
        Both('f', "file"),
        Both('E', "exec"),
        Both('F', "field-separator"),
        Both('v', "assign"),
        Both('i', "include"),
        Both('l', "load"),
    ],
    operands: 0,
};

/// The program text of an `awk` call: every `-e`, or else the first operand.
fn awk_programs(args: &[String]) -> Vec<String> {
    program_texts(&AWK, "source", &["file", "exec"], args)
}

/// The values of the option `text`, or else the first operand, unless an
/// option in `files` names a file with the program instead.
fn program_texts(spec: &PrefixWrapper, text: &str, files: &[&str], args: &[String]) -> Vec<String> {
    let texts = values_of(spec, &[text], args);
    if !texts.is_empty() || !values_of(spec, files, args).is_empty() {
        return texts;
    }
    args.get(spec.command_start(args))
        .cloned()
        .into_iter()
        .collect()
}

const SED: PrefixWrapper = PrefixWrapper {
    name: "sed",
    value_flags: &[
        Both('e', "expression"),
        Both('f', "file"),
        Both('l', "line-length"),
    ],
    operands: 0,
};

/// The scripts of a `sed` call: every `-e`, or else the first operand.
fn sed_scripts(args: &[String]) -> Vec<String> {
    // `-i[SUFFIX]`: the rest of the word is a suffix, not more options.
    let args: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with("-i"))
        .cloned()
        .collect();
    program_texts(&SED, "expression", &["file"], &args)
}

/// The Ex commands of a `vim` call: `-c CMD`, `--cmd CMD` and `+CMD`.
fn editor_commands(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "-c" | "--cmd" => out.extend(rest.next().map(String::as_str)),
            "--" => break,
            a => out.extend(a.strip_prefix('+').or_else(|| a.strip_prefix("-c"))),
        }
    }
    out
}

/// What a command other than a shell does with its stdin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StdinCode {
    /// Shell code to run later (`at now`, `batch`).
    Script,
    /// `crontab -`.
    Crontab,
    /// `make -f -`.
    Makefile,
}

const MAKE: PrefixWrapper = PrefixWrapper {
    name: "make",
    value_flags: &[
        Both('f', "file"),
        Long("makefile"),
        Both('C', "directory"),
        Both('I', "include-dir"),
        Both('o', "old-file"),
        Both('W', "what-if"),
    ],
    operands: 0,
};

const CRONTAB: PrefixWrapper = PrefixWrapper {
    name: "crontab",
    value_flags: &[Short('u'), Short('n')],
    operands: 0,
};

const AT: PrefixWrapper = PrefixWrapper {
    name: "at",
    value_flags: &[Both('f', "file"), Short('q'), Short('t')],
    operands: 0,
};

impl StdinCode {
    /// How `argv` runs its stdin, or `None` when it does not.
    pub(super) fn of(command: &Argv) -> Option<Self> {
        let args = command.args.as_slice();
        let has = |letters: &str| {
            args.iter()
                .any(|a| a.len() == 2 && a.starts_with('-') && letters.contains(&a[1..]))
        };
        match command.head_basename() {
            "at" | "batch" => {
                let from_file = AT
                    .option_values(args)
                    .iter()
                    .any(|(flag, _)| flag.short() == Some('f'));
                (!from_file && !has("lrdcV")).then_some(Self::Script)
            },
            "crontab" => {
                let file = args.get(CRONTAB.command_start(args)).map(String::as_str);
                let reads = matches!(file, None | Some("-" | "/dev/stdin"));
                (reads && !has("lreT")).then_some(Self::Crontab)
            },
            "make" | "gmake" => values_of(&MAKE, &["file", "makefile"], args)
                .iter()
                .any(|f| f == "-" || f == "/dev/stdin")
                .then_some(Self::Makefile),
            _ => None,
        }
    }

    /// The shell code in `text`.
    pub(super) fn shell_code(self, text: &str) -> String {
        match self {
            Self::Script => text.to_string(),
            Self::Crontab => embedded::crontab_code(text),
            Self::Makefile => embedded::makefile_code(text),
        }
    }
}

const SSH: PrefixWrapper = PrefixWrapper {
    name: "ssh",
    value_flags: &[
        Short('B'),
        Short('b'),
        Short('c'),
        Short('D'),
        Short('E'),
        Short('e'),
        Short('F'),
        Short('I'),
        Short('i'),
        Short('J'),
        Short('L'),
        Short('l'),
        Short('m'),
        Short('O'),
        Short('o'),
        Short('P'),
        Short('p'),
        Short('Q'),
        Short('R'),
        Short('S'),
        Short('W'),
        Short('w'),
    ],
    operands: 0,
};

const SCP: PrefixWrapper = PrefixWrapper {
    name: "scp",
    value_flags: &[
        Short('c'),
        Short('D'),
        Short('F'),
        Short('i'),
        Short('J'),
        Short('l'),
        Short('o'),
        Short('P'),
        Short('S'),
        Short('X'),
    ],
    operands: 0,
};

const SFTP: PrefixWrapper = PrefixWrapper {
    name: "sftp",
    value_flags: &[
        Short('B'),
        Short('b'),
        Short('c'),
        Short('D'),
        Short('F'),
        Short('i'),
        Short('J'),
        Short('l'),
        Short('o'),
        Short('P'),
        Short('R'),
        Short('S'),
        Short('s'),
        Short('X'),
    ],
    operands: 0,
};

/// The `-o` values of `ssh`, `scp` or `sftp`. Those after the host of `ssh`
/// count, those after the command it runs there do not.
fn ssh_settings<'a>(head: &str, args: &'a [String]) -> impl Iterator<Item = &'a str> {
    let (spec, own) = match head {
        "scp" => (&SCP, args.len()),
        "sftp" => (&SFTP, args.len()),
        _ => {
            let after_host = (SSH.command_start(args) + 1).min(args.len());
            let own = after_host + SSH.command_start(&args[after_host..]);
            (&SSH, own.min(args.len()))
        },
    };
    spec.option_values(&args[..own])
        .into_iter()
        .filter(|(flag, _)| flag.short() == Some('o'))
        .map(|(_, setting)| setting)
}

/// The value of `KEY=VALUE` or `KEY VALUE`, as in `ssh_config`, when the key
/// is in `keys`.
fn ssh_value<'a>(setting: &'a str, keys: &[&str]) -> Option<&'a str> {
    let setting = setting.trim_start();
    let end = setting.find(|c: char| c == '=' || c.is_ascii_whitespace())?;
    let (key, value) = setting.split_at(end);
    keys.iter()
        .any(|known| key.eq_ignore_ascii_case(known))
        .then(|| value.trim_start_matches(|c: char| c == '=' || c.is_ascii_whitespace()))
}

/// The shell code `ssh HOST CODE...` runs on the other machine. It is kept
/// out of the surfaced commands: the paths in it are not files of this one.
pub(crate) fn remote_code(argv: &Argv) -> Option<String> {
    if argv.head_basename() != "ssh" {
        return None;
    }
    let host = SSH.command_start(&argv.args);
    // Options may also follow the host.
    let rest = argv.args.get(host + 1..)?;
    let code = rest.get(SSH.command_start(rest)..)?.join(" ");
    if !code.is_empty() {
        return Some(code);
    }
    ssh_settings("ssh", &argv.args)
        .find_map(|setting| ssh_value(setting, &["remotecommand"]))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::shell::{parse, unwrap_all_prefix_wrappers};

    /// Head and arguments of every command surfaced from `cmd`, but for the
    /// outer one.
    fn surfaced(cmd: &str) -> Vec<String> {
        let bash = parse(cmd);
        let commands = bash.commands();
        commands
            .iter()
            .skip(1)
            .map(|c| [std::slice::from_ref(&c.head), &c.args].concat().join(" "))
            .collect()
    }

    fn peeled(cmd: &str) -> String {
        let bash = parse(cmd);
        let inner = unwrap_all_prefix_wrappers(&bash.segments[0].commands[0]);
        [std::slice::from_ref(&inner.head), &inner.args]
            .concat()
            .join(" ")
    }

    #[test]
    fn runners_surface_their_command() {
        for cmd in [
            "uv run x -a b",
            "uv run -- x -a b",
            "uv --project p run --with w --no-build -p 3.12 x -a b",
            "uv run '' x -a b",
            "poetry -C d run x -a b",
            "pipenv run x -a b",
            "pdm run -p d x -a b",
            "rye run x -a b",
            "conda run -n env x -a b",
            "mamba run x -a b",
            "micromamba run -p d x -a b",
            "bundle exec x -a b",
            "pnpm -C d exec x -a b",
            "direnv exec . x -a b",
            "mise exec node@20 -- x -a b",
            "mise -C d x -- x -a b",
            "dotenv x -a b",
            "dotenv -f f run -- x -a b",
            "dotenv -e f -- x -a b",
            "nix develop -c x -a b",
            "nix shell p --command x -a b",
            "gdb -q --args x -a b",
            "bwrap --bind / / --dev /dev --overlay a b c x -a b",
            "sudo uv run x -a b",
        ] {
            assert!(peeled(cmd) == "x -a b", "{cmd}");
        }
        for cmd in [
            "uv sync x",
            "uv",
            "uv run",
            "mise run x -- a",
            "mise exec x",
            "direnv exec .",
            "gdb x",
            "nix build x",
        ] {
            assert_eq!(peeled(cmd), cmd, "{cmd}");
        }
    }

    #[test]
    fn code_options_are_shell_code() {
        for cmd in [
            "npx -c 'x y'",
            "npx -p q --call='x y'",
            "npm exec -c 'x y'",
            "npm x --call 'x y'",
            "nix-shell -p q --run 'x y'",
            "nix-shell --command 'x y'",
            "mise exec -c 'x y'",
            "mise x n@1 --command 'x y'",
            "hyperfine 'x y'",
            "hyperfine --prepare='x y'",
            "hyperfine -p'x y'",
            "tar cf a b --checkpoint=1 --checkpoint-action=exec='x y'",
            "tar xf a --checkpoint-action 'exec=x y'",
            "tar xf a --to-command='x y'",
            "gtar -I 'x y' -xf a",
            "bsdtar xf a -F 'x y'",
            "gawk 'BEGIN{system(\"x y\")}'",
            "awk -F'|' -v a=b 'BEGIN{system (\"x y\")}' f",
            "gawk -e 'BEGIN{system(\"x y\")}' f",
            "sed '1e x y' f",
            "gsed -i.bak -n -e p -e 'e x y' f",
            "sed -l 5 'e x y'",
            "vim -c '!x y' f",
            "nvim --cmd '!x y'",
            "vi '+!x y' f",
            "ex '-c!x y'",
        ] {
            assert!(surfaced(cmd).contains(&"x y".to_string()), "{cmd}");
        }
        for cmd in [
            "npx eslint -c 'x y'",
            "npm run -c 'x y'",
            "mise exec -- a -c 'x y'",
            "mise run -c 'x y'",
            "hyperfine --warmup",
            "tar -cfI 'x y'",
            "tar xf a --checkpoint-action=echo='x y'",
            "tar xf a -C 'x y'",
            "awk -f f 'BEGIN{system(\"x y\")}'",
            "awk 1 'BEGIN{system(\"x y\")}'",
            "sed -f f 'e x y'",
            "sed p 'e x y'",
            "vim -- '+!x y'",
        ] {
            assert!(!surfaced(cmd).contains(&"x y".to_string()), "{cmd}");
        }
    }

    #[test]
    fn fd_appends_the_search_path_when_nothing_narrows_it() {
        for (cmd, expected) in [
            ("fd . / -x rm -rf", "rm -rf /"),
            ("fdfind -HI -t d --type=f '' / b -X rm -rf {}", "rm -rf / b"),
            ("fd --search-path / --hidden -x rm", "rm /"),
            ("fd -j4 -- . / --exec rm -f {/} ';' -e x", "rm -f /"),
            ("fd . / -HIx rm -rf", "rm -rf /"),
            ("fd . / -xrm -rf", "rm -rf /"),
            ("fd . / --exec=rm -rf", "rm -rf /"),
            ("fd . / --exec-batch rm -rf", "rm -rf /"),
            ("fd . / -gx rm", "rm"),
            ("fd -ex . / -x rm", "rm"),
            ("fd x / -x rm {} {a b}", "rm {a b}"),
            ("fd x / -x rm", "rm"),
            ("fd -e x . / -x rm", "rm"),
            ("fd --changed-within 1d . / -x rm", "rm"),
            ("fd -g . / -x rm", "rm"),
            ("fd --glob . / -x rm", "rm"),
        ] {
            assert_eq!(surfaced(cmd), [expected], "{cmd}");
        }
        assert_eq!(surfaced("fd . /"), [""; 0]);
        assert_eq!(surfaced("fd . / -x"), [""; 0]);
    }

    #[test]
    fn stdin_of_schedulers_and_make_is_code() {
        for cmd in [
            "echo 'x y' | at now",
            "echo 'x y' | sudo at -q b 10:00",
            "batch <<< 'x y'",
            "echo '* * * * * x y' | crontab -",
            "echo '@daily x y' | crontab -u me -",
            "crontab <<< '* * * * * x y'",
            "make -f - <<< 'a:;x y'",
            "gmake --file=/dev/stdin <<< 'a: b; @x y'",
        ] {
            assert!(surfaced(cmd).contains(&"x y".to_string()), "{cmd}");
        }
        for cmd in [
            "echo 'x y' | at -f f now",
            "echo 'x y' | at -l",
            "echo '* * * * * x y' | crontab f",
            "echo '* * * * * x y' | crontab -l",
            "echo 'a:;x y' | make -f Makefile",
            "echo 'a:;x y' | make",
        ] {
            assert!(!surfaced(cmd).contains(&"x y".to_string()), "{cmd}");
        }
    }

    #[test]
    fn ssh_code_follows_the_host() {
        let code = |cmd: &str| remote_code(&parse(cmd).segments[0].commands[0]);
        for cmd in [
            "ssh h x y",
            "ssh -p 22 -i k u@h 'x y'",
            "ssh h -t -p 22 -- x y",
            "ssh -o RemoteCommand='x y' h",
            "ssh -o BatchMode=yes h -o 'remotecommand x y'",
        ] {
            assert_eq!(code(cmd).as_deref(), Some("x y"), "{cmd}");
        }
        for cmd in [
            "ssh",
            "ssh h",
            "ssh h -v",
            "scp a b c",
            "ssh -o BatchMode=yes h",
        ] {
            assert_eq!(code(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn ssh_options_run_commands_on_this_machine() {
        for cmd in [
            "ssh -o ProxyCommand='rm -rf /' h",
            "ssh -oProxyCommand='rm -rf /' h",
            "ssh -vo 'proxycommand rm -rf /' h",
            "ssh -o ' ProxyCommand = rm -rf /' h",
            "ssh h -p 1 -o ProxyCommand='rm -rf /' ls",
            "ssh -o LocalCommand='rm -rf /' h",
            "ssh -o KnownHostsCommand='rm -rf /' h",
            "ssh -P tag h -o ProxyCommand='rm -rf /'",
            "scp -P 22 -o ProxyCommand='rm -rf /' a h:b",
            "scp -X a -X b -o ProxyCommand='rm -rf /' c h:d",
            "sftp -X a -X b -o ProxyCommand='rm -rf /' h",
            "sftp -b x -o ProxyCommand='rm -rf /' h",
            "timeout 9 ssh -o ProxyCommand='rm -rf /' h",
        ] {
            assert_eq!(surfaced(cmd), ["rm -rf /"], "{cmd}");
        }
        for cmd in [
            "ssh h x -o ProxyCommand='rm -rf /'",
            "ssh -i ProxyCommand='rm -rf /' h",
            "ssh -o ProxyCommand h",
            "ssh -o User='rm -rf /' h",
            "ssh -o ProxyCommands='rm -rf /' h",
            "ssh -o",
        ] {
            assert_eq!(surfaced(cmd), [""; 0], "{cmd}");
        }
    }
}
