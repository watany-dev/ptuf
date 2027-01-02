//! GNU `parallel` command construction: which commands
//! `parallel TEMPLATE ::: VALUES` runs.
//!
//! `parallel` joins the template words with spaces, substitutes the input
//! values (shell-quoted) into it and hands every result to a shell, so the
//! results are returned as shell code for the caller to re-parse. Input
//! that the command line does not spell out (`:::: FILE`, `-a FILE`, an
//! unknown stdin) leaves the placeholder in place, as for `xargs`.
//!
//! `parallel` has well over a hundred options, and many change how jobs
//! are built. Only the ones listed in [`Opt::parse`] are understood; any
//! other one adds an [`OPAQUE_JOB`], so the call is asked about.

use std::cell::Cell;

use super::shell::{STDIN_SCRIPT_SHELLS, head_basename};
use super::windows_shell::is_windows_shell;

/// Emitted in place of commands that are run but cannot be spelled out
/// (over the expansion allowance, or built in a way that is not modelled).
/// Its name is decided at run time, so `core.engine.dynamic-eval` asks.
const OPAQUE_JOB: &str = "$PARALLEL_JOB";

/// Longest placeholder looked for (`{-123/.}`), so that a template of bare
/// `{` is scanned in linear time.
const MAX_PLACEHOLDER: usize = 16;

/// Charged per job on top of its bytes, so that empty jobs run out too.
const JOB_OVERHEAD: usize = 16;

pub(super) fn is_parallel(head: &str) -> bool {
    matches!(head, "parallel" | "env_parallel" | "sem")
}

/// True when lines of stdin are run as code: they name the command
/// (`cat jobs.txt | parallel`), or `--pipe` feeds them to a shell.
pub(super) fn runs_stdin(args: &[String]) -> bool {
    let call = Call::new(args);
    if call.pipe {
        return call.pipes_to_shell();
    }
    call.sources.is_empty() && call.values_are_code()
}

/// Shell code of the jobs the call runs. With `stdin` lines, only the
/// jobs that stdin adds: none when the values come from elsewhere.
///
/// Every job is charged to `expansion`, which drops to zero when it does
/// not cover them all.
pub(super) fn job_codes(args: &[String], stdin: &[String], expansion: &Cell<usize>) -> Vec<String> {
    let mut call = Call::new(args);
    if !stdin.is_empty() {
        if call.pipe || !call.sources.is_empty() {
            return Vec::new();
        }
        let lines = stdin.iter().flat_map(|s| s.lines()).map(Some).collect();
        call.sources.push(lines);
    }
    call.jobs(expansion)
}

/// What an option means for the jobs. Spellings and arity are those of
/// GNU `parallel` 20231122.
enum Opt {
    /// No effect on the commands, no value.
    Switch,
    /// No effect on the commands, takes a value.
    Value,
    /// `-n` / `-N` / `-L`: values per job.
    PerJob,
    /// `-X` / `-m`: as many values per job as fit.
    Pack,
    /// `-I`: the text that stands for `{}`.
    Placeholder,
    /// `-a`: a file of values.
    InputFile,
    Quote,
    Pipe,
}

impl Opt {
    /// `name` is a short flag, or a long one without its dashes:
    /// `parallel` accepts `--max-args` and `--maxargs` alike.
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "k" | "keeporder" | "u" | "ungroup" | "group" | "lb" | "linebuffer" | "bar" | "eta"
            | "progress" | "t" | "v" | "verbose" | "r" | "norunifempty" | "willcite"
            | "nonotice" | "citation" | "tag" | "link" | "xapply" | "fg" | "bg" | "wait"
            | "semaphore" | "resume" | "resumefailed" | "retryfailed" | "shuf" | "silent"
            | "color" | "plain" | "p" | "interactive" | "dryrun" | "version" | "V" | "help"
            | "h" => Self::Switch,
            "j" | "jobs" | "P" | "maxprocs" | "joblog" | "results" | "delay" | "timeout"
            | "retries" | "halt" | "tmpdir" | "load" | "memfree" | "nice" | "tagstring" | "id"
            | "semaphoretimeout" | "env" | "workdir" | "wd" | "S" | "sshlogin" | "sshloginfile" => {
                Self::Value
            },
            "n" | "maxargs" | "N" | "maxreplaceargs" | "L" => Self::PerJob,
            "X" | "m" | "xargs" => Self::Pack,
            "I" | "i" | "replace" => Self::Placeholder,
            "a" | "argfile" => Self::InputFile,
            "q" | "quote" => Self::Quote,
            "pipe" | "spreadstdin" => Self::Pipe,
            _ => return None,
        })
    }

    const fn takes_value(&self) -> bool {
        matches!(
            self,
            Self::Value | Self::PerJob | Self::Placeholder | Self::InputFile
        )
    }
}

/// One value of an input source; `None` when the command line does not
/// show it.
type Value<'a> = Option<&'a str>;

#[derive(Default)]
struct Call<'a> {
    template: String,
    sources: Vec<Vec<Value<'a>>>,
    /// `-n` / `-N` / `-L`, or `usize::MAX` for `-X`.
    values_per_job: Option<usize>,
    placeholder: Option<&'a str>,
    quote: bool,
    /// An input file is stdin itself (`:::: -`).
    reads_stdin: bool,
    pipe: bool,
    /// The jobs are not fully modelled.
    opaque: bool,
}

impl<'a> Call<'a> {
    fn new(args: &'a [String]) -> Self {
        let mut call = Self::default();
        let rest = call.take_options(args);
        let inputs = rest
            .iter()
            .position(|w| w.starts_with(":::"))
            .unwrap_or(rest.len());
        let (words, inputs) = rest.split_at(inputs);
        call.template = if call.quote {
            words.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" ")
        } else {
            words.join(" ")
        };
        if let Some(placeholder) = call.placeholder {
            call.template = call.template.replace(placeholder, "{}");
        }
        let mut from_files = false;
        for word in inputs {
            match word.as_str() {
                ":::" | ":::+" => {
                    from_files = false;
                    call.sources.push(Vec::new());
                },
                "::::" | "::::+" => from_files = true,
                file if from_files => call.add_file(file),
                value => {
                    if let Some(source) = call.sources.last_mut() {
                        source.push(Some(value));
                    }
                },
            }
        }
        call.sources.retain(|source| !source.is_empty());
        // `:::: -` alone is the same as reading stdin; next to other
        // sources its position is not tracked.
        call.opaque |= call.reads_stdin && !call.sources.is_empty();
        call.opaque |= call.template.contains("{=") || (call.pipe && call.pipes_to_shell());
        call
    }

    /// Read the options and return the words after them.
    fn take_options(&mut self, args: &'a [String]) -> &'a [String] {
        let mut rest = args;
        while let [arg, after @ ..] = rest {
            if arg == "--" {
                return after;
            }
            let Some(option) = arg.strip_prefix('-').filter(|o| !o.is_empty()) else {
                break;
            };
            rest = after;
            let Some(long) = option.strip_prefix('-') else {
                let mut cluster = option;
                while let Some(flag) = cluster.chars().next() {
                    let (name, inline) = cluster.split_at(flag.len_utf8());
                    let inline = (!inline.is_empty()).then_some(inline);
                    if self.take_option(name, inline, &mut rest) {
                        break;
                    }
                    cluster = inline.unwrap_or_default();
                }
                continue;
            };
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            self.take_option(&name.replace('-', ""), inline, &mut rest);
        }
        rest
    }

    /// Apply one option; true when it takes a value, which is `inline` or
    /// else the next word of `rest`.
    fn take_option(
        &mut self,
        name: &str,
        inline: Option<&'a str>,
        rest: &mut &'a [String],
    ) -> bool {
        let Some(option) = Opt::parse(name) else {
            self.opaque = true;
            return false;
        };
        let value = if option.takes_value() && inline.is_none() {
            let next = rest.first().map(String::as_str);
            *rest = rest.get(1..).unwrap_or_default();
            next
        } else {
            inline
        }
        .unwrap_or_default();
        match option {
            Opt::Switch | Opt::Value => {},
            Opt::Quote => self.quote = true,
            Opt::Pipe => self.pipe = true,
            Opt::Placeholder => self.placeholder = Some(value).filter(|v| !v.is_empty()),
            Opt::InputFile => self.add_file(value),
            Opt::PerJob | Opt::Pack => {
                let count = match option {
                    Opt::Pack => Some(usize::MAX),
                    _ => value.parse().ok(),
                };
                // Which of several counts applies is not modelled.
                self.opaque |= count.is_none() || self.values_per_job.is_some();
                self.values_per_job = count;
            },
        }
        option.takes_value()
    }

    fn add_file(&mut self, file: &str) {
        if matches!(file, "-" | "/dev/stdin") {
            self.reads_stdin = true;
        } else {
            self.sources.push(vec![None]);
        }
    }

    /// Whether the values name the command. They are not quoted then
    /// (`parallel {} ::: 'rm -rf /'` runs `rm`).
    fn values_are_code(&self) -> bool {
        self.template.is_empty() || self.template.starts_with('{')
    }

    fn pipes_to_shell(&self) -> bool {
        self.template
            .split_whitespace()
            .map(head_basename)
            .any(|head| STDIN_SCRIPT_SHELLS.contains(&&*head) || is_windows_shell(&head))
    }

    fn jobs(&self, expansion: &Cell<usize>) -> Vec<String> {
        let mut codes = Vec::new();
        let mut opaque = self.opaque;
        if self.sources.iter().flatten().any(Option::is_some) {
            for job in self.value_sets() {
                let budget = expansion.get().saturating_sub(JOB_OVERHEAD);
                let Some(code) = render(&self.template, &job, !self.values_are_code(), budget)
                else {
                    expansion.set(0);
                    opaque = true;
                    break;
                };
                expansion.set(budget - code.len());
                codes.push(code);
            }
        } else if !self.template.is_empty() {
            // Same as `xargs` with unknown input: the bare command.
            codes.push(self.template.clone());
        }
        if opaque {
            codes.push(OPAQUE_JOB.to_string());
        }
        codes
    }

    /// The values each job gets: chunks of a single source, or every
    /// combination of several (a superset of what `--link` / `:::+` runs).
    fn value_sets(&self) -> Box<dyn Iterator<Item = Vec<Value<'a>>> + '_> {
        if let [source] = self.sources.as_slice() {
            let per_job = self.values_per_job.unwrap_or(1).max(1);
            let packed = source.chunks(per_job);
            // `-X` spreads the values over the job slots, so each may also
            // run alone.
            let alone = source.chunks(1).take(if per_job == usize::MAX {
                source.len()
            } else {
                0
            });
            return Box::new(packed.chain(alone).map(<[_]>::to_vec));
        }
        let total = self
            .sources
            .iter()
            .fold(1, |n: usize, source| n.saturating_mul(source.len()));
        Box::new((0..total).map(move |mut n| {
            self.sources
                .iter()
                .map(|source| {
                    let value = source[n % source.len()];
                    n /= source.len();
                    value
                })
                .collect()
        }))
    }
}

/// One job: `template` with its placeholders filled in, or the values
/// appended when it has none. `None` when it does not fit in less than
/// `budget` bytes, so that a job that fits never uses up the allowance.
fn render(template: &str, job: &[Value<'_>], quoted: bool, budget: usize) -> Option<String> {
    let word = |value: &str| {
        if quoted {
            quote(value)
        } else {
            value.to_string()
        }
    };
    let mut code = String::new();
    let mut filled = false;
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        code.push_str(&rest[..open]);
        rest = &rest[open..];
        let placeholder = rest
            .bytes()
            .take(MAX_PLACEHOLDER)
            .position(|b| b == b'}')
            .and_then(|close| Some((close + 1, substitute(&rest[1..close], job, word)?)));
        let taken = if let Some((len, text)) = placeholder {
            filled = true;
            // An unknown value leaves the placeholder as written.
            code.push_str(text.as_deref().unwrap_or(&rest[..len]));
            len
        } else {
            code.push('{');
            1
        };
        rest = &rest[taken..];
        if code.len() >= budget {
            return None;
        }
    }
    code.push_str(rest);
    if !filled {
        for value in job.iter().flatten() {
            if !code.is_empty() {
                code.push(' ');
            }
            code.push_str(&word(value));
        }
    }
    (code.len() < budget).then_some(code)
}

/// Text for the placeholder `{body}`: `{}`, `{.}`, `{/}`, `{//}`, `{/.}`
/// and their positional forms (`{2}`, `{-1/}`). The outer `None` means it
/// is not a value placeholder, the inner one that a value is unknown.
fn substitute(
    body: &str,
    job: &[Value<'_>],
    word: impl Fn(&str) -> String,
) -> Option<Option<String>> {
    let transform = body.trim_start_matches(|c: char| c == '-' || c.is_ascii_digit());
    let (position, transform) = body.split_at(body.len() - transform.len());
    if !matches!(transform, "" | "." | "/" | "//" | "/.") {
        return None;
    }
    let values = if position.is_empty() {
        job
    } else {
        let from_end = position.strip_prefix('-');
        let nth = from_end.unwrap_or(position).parse::<usize>().ok()?;
        let index = if from_end.is_some() {
            job.len().wrapping_sub(nth)
        } else {
            nth.checked_sub(1)?
        };
        // A position without a value is replaced by nothing.
        job.get(index..=index).unwrap_or_default()
    };
    let words: Option<Vec<String>> = values
        .iter()
        .map(|value| value.map(|v| word(transformed(v, transform))))
        .collect();
    Some(words.map(|w| w.join(" ")))
}

fn transformed<'v>(value: &'v str, transform: &str) -> &'v str {
    let base = value.rfind('/').map_or(0, |slash| slash + 1);
    let stem = value[base..]
        .rfind('.')
        .map_or(value.len(), |dot| base + dot);
    match transform {
        "." => &value[..stem],
        "/" => &value[base..],
        "/." => &value[base..stem],
        "//" => match value.trim_end_matches('/').rfind('/') {
            Some(0) => "/",
            Some(slash) => &value[..slash],
            None if value.starts_with('/') => "/",
            None => ".",
        },
        _ => value,
    }
}

pub(crate) fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jobs(args: &[&str], stdin: &[&str]) -> Vec<String> {
        let own = |words: &[&str]| words.iter().map(ToString::to_string).collect::<Vec<_>>();
        job_codes(&own(args), &own(stdin), &Cell::new(1 << 16))
    }

    /// Expected values are what `parallel --dry-run` (20231122) prints,
    /// with every substituted value quoted.
    #[test]
    fn jobs_match_gnu_parallel() {
        let cases: &[(&[&str], &[&str])] = &[
            (
                &["rm", "-rf", ":::", "/", "a b"],
                &["rm -rf '/'", "rm -rf 'a b'"],
            ),
            (&["rm {}; ls", ":::", "/"], &["rm '/'; ls"]),
            (&["--", "rm", ":::", "a"], &["rm 'a'"]),
            (&[":::", "rm -rf /", "ls"], &["rm -rf /", "ls"]),
            (
                &["-q", "sh", "-c", "rm {}", ":::", "/"],
                &["'sh' '-c' 'rm '/''"],
            ),
            (
                &["rm", "{1}{2}", ":::", "/", "b", ":::", "etc", "x"],
                &["rm '/''etc'", "rm 'b''etc'", "rm '/''x'", "rm 'b''x'"],
            ),
            (&["rm", ":::", "a", ":::+", "c"], &["rm 'a' 'c'"]),
            (
                &["rm", "{} {.} {/} {//} {/.}", ":::", "/a/b.c"],
                &["rm '/a/b.c' '/a/b' 'b.c' '/a' 'b'"],
            ),
            (
                &["rm", "{//}", ":::", "/", "/x", "a", "a/", "/a/b/"],
                &["rm '/'", "rm '/'", "rm '.'", "rm '.'", "rm '/a'"],
            ),
            (
                &["rm", "{.}", ":::", "/", ".env", "a.b/c"],
                &["rm '/'", "rm ''", "rm 'a.b/c'"],
            ),
            (
                &["rm", "{-1}", "{2/.}", ":::", "a", ":::", "/b/c.d"],
                &["rm '/b/c.d' 'c'"],
            ),
            (&["rm", "{2}{-3}", ":::", "a"], &["rm "]),
            // Not value placeholders: the value is appended.
            (&["rm", "{x}", ":::", "a"], &["rm {x} 'a'"]),
            (&["rm", "{0}", ":::", "a"], &["rm {0} 'a'"]),
            (&["rm", "{-0}", ":::", "a"], &["rm "]),
            (&["rm", "{", ":::", "a"], &["rm { 'a'"]),
            (&["-I", "XX", "rm", "XX;ls", ":::", "/"], &["rm '/';ls"]),
            (
                &["-I", "X", "-I", "Y", "rm", "Y;ls", ":::", "/"],
                &["rm '/';ls"],
            ),
            (&["-iXX", "rm", "XX;ls", ":::", "/"], &["rm '/';ls"]),
            (
                &["--replace", "XX", "rm", "XX;ls", ":::", "/"],
                &["rm '/';ls"],
            ),
            // Options with and without a value.
            (&["-kj", "2", "rm", ":::", "a"], &["rm 'a'"]),
            (
                &[
                    "--halt",
                    "now,fail=1",
                    "--keep-order",
                    "--jobs=4",
                    "rm",
                    ":::",
                    "a",
                ],
                &["rm 'a'"],
            ),
            // Several values per job.
            (
                &["-N2", "rm", "{1} {2}", ":::", "a", "b", "c", "d"],
                &["rm 'a' 'b'", "rm 'c' 'd'"],
            ),
            (
                &["-n", "2", "rm", ":::", "a", "b", "c"],
                &["rm 'a' 'b'", "rm 'c'"],
            ),
            (&["-L", "2", "rm", ":::", "a", "b"], &["rm 'a' 'b'"]),
            (&["-N0", "rm", ":::", "a"], &["rm 'a'"]),
            (
                &["-X", "rm", ":::", "-rf", "/"],
                &["rm '-rf' '/'", "rm '-rf'", "rm '/'"],
            ),
            (&["-IX", ":::", "ls", "rm x"], &["ls", "rm x"]),
            // A value that names the command is not quoted.
            (&["{}", ":::", "rm x"], &["rm x"]),
            (&["{1} {2}", ":::", "rm x", ":::", "b"], &["rm x b"]),
            (&["-q", "{}", ":::", "rm x"], &["''rm x''"]),
            // No input source, or one with no values.
            (&["rm", "-rf", "/"], &["rm -rf /"]),
            (&["rm", "-rf", "/", ":::"], &["rm -rf /"]),
            (&["-j4"], &[]),
        ];
        for &(args, expected) in cases {
            assert_eq!(jobs(args, &[]), expected, "{args:?}");
        }
    }

    #[test]
    fn unknown_values_leave_the_placeholder() {
        for (args, expected) in [
            (&["rm", "/{}", "::::", "f"][..], &["rm /{}"][..]),
            (
                &["-a", "f", "rm", "{1}", "{2}", ":::", "/"],
                &["rm {1} '/'"],
            ),
            (
                &["--argfile", "f", "rm", "{1}", "{2}", ":::", "/"],
                &["rm {1} '/'"],
            ),
            (
                &["rm", "{3}", ":::", "a", "::::", "f", "g", ":::", "/"],
                &["rm {3}"],
            ),
            (
                &["rm", "{4}", ":::", "a", "::::+", "f", "g", ":::", "/"],
                &["rm '/'"],
            ),
            (&["rm", ":::", "/", "::::", "f"], &["rm '/'"]),
            (&["::::", "f"], &[]),
        ] {
            assert_eq!(jobs(args, &[]), expected, "{args:?}");
        }
    }

    #[test]
    fn stdin_lines_are_values_unless_the_call_names_a_source() {
        for args in [&["rm"][..], &["rm", "::::", "-"], &["-a", "-", "rm"]] {
            assert_eq!(
                jobs(args, &["a\n/", "b"]),
                ["rm 'a'", "rm '/'", "rm 'b'"],
                "{args:?}"
            );
        }
        for args in [
            &["rm", ":::", "a"][..],
            &["-a", "f", "rm"],
            &["--pipe", "wc"],
        ] {
            assert_eq!(jobs(args, &["/"]), [""; 0], "{args:?}");
        }
    }

    #[test]
    fn stdin_is_code_when_it_names_the_command_or_feeds_a_shell() {
        let runs =
            |args: &[&str]| runs_stdin(&args.iter().map(ToString::to_string).collect::<Vec<_>>());
        for args in [
            &[][..],
            &["-j", "4"],
            &["{}"],
            &["::::", "-"],
            &["-a", "/dev/stdin"],
            &["--pipe", "bash"],
            &["--spreadstdin", "sudo /bin/sh"],
        ] {
            assert!(runs(args), "{args:?}");
        }
        for args in [
            &["echo"][..],
            &["echo", "{}"],
            &[":::", "ls"],
            &["-a", "jobs.txt"],
            &["--pipe", "wc"],
            &["--pipe"],
        ] {
            assert!(!runs(args), "{args:?}");
        }
    }

    #[test]
    fn unmodelled_calls_add_an_opaque_job() {
        for args in [
            &["rm", "{= $_='/' =}", ":::", "a"][..],
            &["rm", "{= $_='/' =}"],
            &["--colsep", ",", "rm", "{2}", ":::", "a,/"],
            &["-C,", "rm", "{2}", ":::", "a,/"],
            &["-kC,", "rm", "{2}", ":::", "a,/"],
            &["-0", "rm"],
            &["--plus", "rm", "{:0:1}", ":::", "/x"],
            &["--header", ":", "rm", "{d}", ":::", "d", "/"],
            &["--jobl", "f", "rm", ":::", "/"],
            &["-n5", "-n1", ":::", "ls"],
            &["-X", "-n1", ":::", "ls"],
            &["-n", "x", "ls", ":::", "a"],
            &["rm", ":::", "a", "::::", "-"],
            &["--pipe", "bash"],
        ] {
            let jobs = jobs(args, &[]);
            assert_eq!(
                jobs.last().map(String::as_str),
                Some(OPAQUE_JOB),
                "{args:?}"
            );
        }
    }

    /// Every modelled option, with the arity GNU `parallel` gives it.
    #[test]
    fn modelled_options_are_not_opaque() {
        for option in [
            "-k",
            "--keep-order",
            "-u",
            "--ungroup",
            "--group",
            "--lb",
            "--line-buffer",
            "--bar",
            "--eta",
            "--progress",
            "-t",
            "-v",
            "--verbose",
            "-r",
            "--no-run-if-empty",
            "--will-cite",
            "--no-notice",
            "--citation",
            "--tag",
            "--link",
            "--xapply",
            "--fg",
            "--bg",
            "--wait",
            "--semaphore",
            "--resume",
            "--resume-failed",
            "--retry-failed",
            "--shuf",
            "--silent",
            "--color",
            "--plain",
            "-p",
            "--interactive",
            "--dry-run",
            "--dryrun",
            "--version",
            "-V",
            "--help",
            "-h",
        ] {
            assert_eq!(
                jobs(&[option, "ls", ":::", "a"], &[]),
                ["ls 'a'"],
                "{option}"
            );
        }
        for option in [
            "-j",
            "--jobs",
            "-P",
            "--max-procs",
            "--joblog",
            "--results",
            "--delay",
            "--timeout",
            "--retries",
            "--halt",
            "--tmpdir",
            "--load",
            "--memfree",
            "--nice",
            "--tagstring",
            "--tag-string",
            "--id",
            "--semaphore-timeout",
            "--env",
            "--workdir",
            "--wd",
            "-S",
            "--sshlogin",
            "--sshloginfile",
            "-n",
            "--max-args",
            "-N",
            "--max-replace-args",
            "-L",
        ] {
            assert_eq!(
                jobs(&[option, "1", "ls", ":::", "a"], &[]),
                ["ls 'a'"],
                "{option}"
            );
        }
    }

    #[test]
    fn expansion_is_bounded_and_the_overflow_is_reported() {
        let run = |args: &[&str], allowance: usize| {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            let expansion = Cell::new(allowance);
            (job_codes(&args, &[], &expansion), expansion.get())
        };
        // `ls 'a'` is 6 bytes, plus the overhead of each job.
        let two = 2 * (6 + JOB_OVERHEAD);
        let args = ["ls", ":::", "a", "a"];
        assert_eq!(run(&args, two + 1).0, ["ls 'a'", "ls 'a'"]);
        assert_eq!(run(&args, two + 1).1, 1);
        assert_eq!(run(&args, two).0, ["ls 'a'", OPAQUE_JOB]);
        assert_eq!(run(&args, two).1, 0);
        assert_eq!(run(&args, 0).0, [OPAQUE_JOB]);
        // One job that outgrows the allowance: in a placeholder, in the
        // text after the last one, and without a template.
        assert_eq!(run(&["x{}{}", ":::", "aaaa"], 16 + 14).0.len(), 1);
        assert_ne!(run(&["x{}{}", ":::", "aaaa"], 16 + 14).0, [OPAQUE_JOB]);
        assert_eq!(run(&["x{}{}", ":::", "aaaa"], 16 + 13).0, [OPAQUE_JOB]);
        assert_eq!(run(&["x{}bbbbb", ":::", "aaaa"], 16 + 12).0, [OPAQUE_JOB]);
        assert_eq!(run(&[":::", "aaaa"], 16 + 5).0, ["aaaa"]);
        assert_eq!(run(&[":::", "aaaa"], 16 + 4).0, [OPAQUE_JOB]);
        // A call that multiplies nothing is not charged.
        assert_eq!(run(&["rm", "-rf", "/"], 0).0, ["rm -rf /"]);
    }

    #[test]
    fn placeholder_length_limit_covers_every_real_placeholder() {
        assert_eq!(jobs(&["rm", "{-000000000001/.}", ":::", "a"], &[]).len(), 1);
        assert_eq!(
            jobs(&["rm {-00000000001/.}", ":::", "/b/a.c"], &[]),
            ["rm 'a'"]
        );
    }
}
