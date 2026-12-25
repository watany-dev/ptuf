//! GNU `parallel` command construction: which commands
//! `parallel TEMPLATE ::: VALUES` runs.
//!
//! `parallel` joins the template words with spaces, substitutes the input
//! values (shell-quoted) into it and hands every result to a shell, so the
//! results are returned as shell code for the caller to re-parse. Input
//! that the command line does not spell out (`:::: FILE`, `-a FILE`, an
//! unknown stdin) leaves the placeholder in place, as for `xargs`.

use std::cell::Cell;

use super::shell::{PrefixWrapper, ValueFlag, short_flag_cluster_contains};
use ValueFlag::{Both, Long, Short};

/// Value-taking options of GNU `parallel` 20231122, every alias included.
/// `-l` / `--max-lines` is absent: it takes the next token only when that is
/// a number, which [`Call::new`] handles.
const PARALLEL: PrefixWrapper = PrefixWrapper {
    name: "parallel",
    value_flags: &[
        Short('E'),
        Short('I'),
        Short('L'),
        Both('C', "col-sep"),
        Both('D', "debug"),
        Both('J', "profile"),
        Both('N', "max-replace-args"),
        Both('P', "max-procs"),
        Both('S', "sshlogin"),
        Both('a', "arg-file"),
        Both('d', "delimiter"),
        Both('e', "eof"),
        Both('i', "replace"),
        Both('j', "maxprocs"),
        Both('n', "max-args"),
        Both('s', "max-chars"),
        Long("arg-file-sep"),
        Long("arg-sep"),
        Long("argfile"),
        Long("argfilesep"),
        Long("argsep"),
        Long("basefile"),
        Long("basenameextensionreplace"),
        Long("basenamereplace"),
        Long("bf"),
        Long("bin"),
        Long("block"),
        Long("block-size"),
        Long("block-timeout"),
        Long("blocksize"),
        Long("blocktimeout"),
        Long("bner"),
        Long("bnr"),
        Long("bt"),
        Long("colsep"),
        Long("compressprogram"),
        Long("ctag-string"),
        Long("ctagstring"),
        Long("decompressprogram"),
        Long("delay"),
        Long("dirnamereplace"),
        Long("dnr"),
        Long("env"),
        Long("er"),
        Long("extensionreplace"),
        Long("filter"),
        Long("group-by"),
        Long("groupby"),
        Long("halt"),
        Long("halt-on-error"),
        Long("haltonerror"),
        Long("header"),
        Long("id"),
        Long("jl"),
        Long("joblog"),
        Long("jobs"),
        Long("limit"),
        Long("linkinputsource"),
        Long("load"),
        Long("maxargs"),
        Long("maxchars"),
        Long("maxreplaceargs"),
        Long("memfree"),
        Long("memsuspend"),
        Long("min-version"),
        Long("minversion"),
        Long("nice"),
        Long("parens"),
        Long("process-slot-var"),
        Long("processslotvar"),
        Long("recend"),
        Long("recstart"),
        Long("res"),
        Long("result"),
        Long("results"),
        Long("retries"),
        Long("return"),
        Long("rpl"),
        Long("rsync-opts"),
        Long("rsyncopts"),
        Long("semaphore-name"),
        Long("semaphore-timeout"),
        Long("semaphorename"),
        Long("semaphoretimeout"),
        Long("seqreplace"),
        Long("shard"),
        Long("shell-completion"),
        Long("shellcompletion"),
        Long("slf"),
        Long("slotreplace"),
        Long("sql"),
        Long("sql-and-worker"),
        Long("sql-master"),
        Long("sql-worker"),
        Long("sqlandworker"),
        Long("sqlmaster"),
        Long("sqlworker"),
        Long("ssh"),
        Long("ssh-delay"),
        Long("sshdelay"),
        Long("sshloginfile"),
        Long("st"),
        Long("tag-string"),
        Long("tagstring"),
        Long("tempdir"),
        Long("template"),
        Long("term-seq"),
        Long("termseq"),
        Long("tf"),
        Long("timeout"),
        Long("tmpdir"),
        Long("tmpl"),
        Long("total"),
        Long("total-jobs"),
        Long("totaljobs"),
        Long("transfer-file"),
        Long("transfer-files"),
        Long("transferfile"),
        Long("transferfiles"),
        Long("trc"),
        Long("trim"),
        Long("usecompressprogram"),
        Long("usedecompressprogram"),
        Long("wd"),
        Long("work-dir"),
        Long("workdir"),
        Long("xapplyinputsource"),
    ],
    operands: 0,
};

/// Emitted in place of commands that are run but cannot be spelled out
/// (over the expansion allowance, or built by a Perl expression). Its name is decided at
/// run time, so `core.engine.dynamic-eval` asks.
const OPAQUE_JOB: &str = "$PARALLEL_JOB";

/// Longest placeholder looked for (`{-123/.}`), so that a template of bare
/// `{` is scanned in linear time.
const MAX_PLACEHOLDER: usize = 16;

/// Charged per job on top of its bytes, so that empty jobs run out too.
const JOB_OVERHEAD: usize = 16;

pub(super) fn is_parallel(head: &str) -> bool {
    matches!(head, "parallel" | "env_parallel" | "sem")
}

/// True when the call names no command and no input source, so every line
/// of stdin is run as a command (`cat jobs.txt | parallel`).
pub(super) fn runs_stdin_lines(args: &[String]) -> bool {
    let call = Call::new(args);
    call.template.is_empty() && call.sources.is_empty()
}

/// Shell code of the jobs the call runs. With `stdin` lines, only the
/// jobs that stdin adds: none when the values come from elsewhere.
///
/// Every job is charged to `expansion`, which drops to zero when it does
/// not cover them all.
pub(super) fn job_codes(args: &[String], stdin: &[String], expansion: &Cell<usize>) -> Vec<String> {
    let mut call = Call::new(args);
    if !stdin.is_empty() {
        if !call.sources.is_empty() {
            return Vec::new();
        }
        if call.has_switch("pipe", None) {
            return vec![format!(
                "{} <<< {}",
                call.template,
                quote(&stdin.join("\n"))
            )];
        }
        let lines = stdin.iter().flat_map(|s| s.lines()).map(Some).collect();
        call.sources.push(lines);
    }
    call.jobs(expansion)
}

/// One value of an input source; `None` when the command line does not
/// show it.
type Value<'a> = Option<&'a str>;

struct Call<'a> {
    options: &'a [String],
    template: String,
    sources: Vec<Vec<Value<'a>>>,
}

impl<'a> Call<'a> {
    fn new(args: &'a [String]) -> Self {
        let (options, rest) = args.split_at(PARALLEL.command_start(args).min(args.len()));
        let inputs = rest
            .iter()
            .position(|w| w.starts_with(":::"))
            .unwrap_or(rest.len());
        let (mut words, inputs) = rest.split_at(inputs);
        // `-l 2 CMD`: the optional number of `-l`.
        if let [count, command @ ..] = words
            && count.parse::<usize>().is_ok()
        {
            words = command;
        }
        let mut call = Self {
            options,
            template: String::new(),
            sources: Vec::new(),
        };
        call.template = if call.has_switch("quote", Some('q')) {
            words.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" ")
        } else {
            words.join(" ")
        };
        let mut replacement = "{}";
        for (flag, value) in PARALLEL.option_values(options) {
            match (flag.short(), flag.long()) {
                (Some('I'), _) | (_, Some("replace")) if !value.is_empty() => replacement = value,
                (Some('a'), _) | (_, Some("argfile")) => call.sources.push(vec![None]),
                _ => {},
            }
        }
        call.template = call.template.replace(replacement, "{}");
        let mut from_files = false;
        for word in inputs {
            match word.as_str() {
                ":::" | ":::+" => {
                    from_files = false;
                    call.sources.push(Vec::new());
                },
                "::::" | "::::+" => from_files = true,
                _ if from_files => call.sources.push(vec![None]),
                value => {
                    if let Some(source) = call.sources.last_mut() {
                        source.push(Some(value));
                    }
                },
            }
        }
        call.sources.retain(|source| !source.is_empty());
        call
    }

    fn has_switch(&self, long: &str, short: Option<char>) -> bool {
        self.options.iter().any(|a| {
            a.strip_prefix("--") == Some(long)
                || short.is_some_and(|c| short_flag_cluster_contains(a, c))
        })
    }

    /// How many values one job takes from a single source (`-N`, `-n`,
    /// `-L`); `-X` / `-m` / `--xargs` pack as many as fit.
    fn values_per_job(&self) -> usize {
        if self.has_switch("xargs", Some('X')) || self.has_switch("xargs", Some('m')) {
            return usize::MAX;
        }
        PARALLEL
            .option_values(self.options)
            .into_iter()
            .filter(|(flag, _)| matches!(flag.short(), Some('N' | 'n' | 'L')))
            .filter_map(|(_, count)| count.parse().ok())
            .fold(1, usize::max)
    }

    /// Whether jobs are built in a way this module does not model: a Perl
    /// expression, a user-defined placeholder, or values split in columns.
    fn rewrites_values(&self) -> bool {
        self.template.contains("{=")
            || PARALLEL
                .option_values(self.options)
                .iter()
                .any(|(flag, _)| {
                    flag.long().is_some_and(|name| {
                        matches!(name, "rpl" | "parens" | "col-sep" | "colsep")
                            || (name.ends_with("replace") && name != "replace")
                            || matches!(name, "er" | "bnr" | "dnr" | "bner")
                    })
                })
    }

    fn jobs(&self, expansion: &Cell<usize>) -> Vec<String> {
        let known = self.sources.iter().flatten().any(Option::is_some);
        if !known {
            // Same as `xargs` with unknown input: the bare command.
            return Some(self.template.clone())
                .filter(|t| !t.is_empty())
                .into_iter()
                .collect();
        }
        let total = self
            .sources
            .iter()
            .fold(1, |n: usize, source| n.saturating_mul(source.len()));
        let jobs: Box<dyn Iterator<Item = Vec<Value<'a>>> + '_> = match self.sources.as_slice() {
            [source] => Box::new(source.chunks(self.values_per_job()).map(<[_]>::to_vec)),
            sources => Box::new((0..total).map(move |mut n| {
                sources
                    .iter()
                    .map(|source| {
                        let value = source[n % source.len()];
                        n /= source.len();
                        value
                    })
                    .collect()
            })),
        };
        let mut codes = Vec::new();
        let mut opaque = self.rewrites_values();
        for job in jobs {
            let budget = expansion.get().saturating_sub(JOB_OVERHEAD);
            let Some(code) = render(&self.template, &job, budget) else {
                expansion.set(0);
                opaque = true;
                break;
            };
            expansion.set(budget - code.len());
            codes.push(code);
        }
        if opaque {
            codes.push(OPAQUE_JOB.to_string());
        }
        codes
    }
}

/// One job: `template` with its placeholders filled in, or the values
/// appended when it has none. `None` when it does not fit in less than `budget` bytes,
/// so that a job that fits never uses up the allowance.
fn render(template: &str, job: &[Value<'_>], budget: usize) -> Option<String> {
    if template.is_empty() {
        // The values are the command itself, so they are not quoted.
        let words: Vec<&str> = job.iter().copied().flatten().collect();
        return Some(words.join(" ")).filter(|code| code.len() < budget);
    }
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
            .and_then(|close| Some((close + 1, substitute(&rest[1..close], job)?)));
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
            code.push(' ');
            code.push_str(&quote(value));
        }
    }
    (code.len() < budget).then_some(code)
}

/// Text for the placeholder `{body}`: `{}`, `{.}`, `{/}`, `{//}`, `{/.}`
/// and their positional forms (`{2}`, `{-1/}`). The outer `None` means it
/// is not a value placeholder, the inner one that a value is unknown.
fn substitute(body: &str, job: &[Value<'_>]) -> Option<Option<String>> {
    let digits = body.trim_start_matches(|c: char| c == '-' || c.is_ascii_digit());
    let (position, transform) = body.split_at(body.len() - digits.len());
    if !matches!(transform, "" | "." | "/" | "//" | "/.") {
        return None;
    }
    let values = if position.is_empty() {
        job
    } else {
        let position: isize = position.parse().ok().filter(|&p| p != 0)?;
        let index = if position > 0 {
            position.unsigned_abs() - 1
        } else {
            job.len().wrapping_sub(position.unsigned_abs())
        };
        // A position without a value is replaced by nothing.
        job.get(index..=index).unwrap_or_default()
    };
    let words: Option<Vec<String>> = values
        .iter()
        .map(|value| value.map(|v| quote(transformed(v, transform))))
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

fn quote(text: &str) -> String {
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
                &["--halt", "now,fail=1", "--bar", "rm", ":::", "a"],
                &["rm 'a'"],
            ),
            (&["-l", "2", "rm", ":::", "a"], &["rm 'a'"]),
            (&["-l", "rm", ":::", "a"], &["rm 'a'"]),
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
            (&["-X", "rm", ":::", "-rf", "/"], &["rm '-rf' '/'"]),
            (&["-m", "rm", ":::", "-rf", "/"], &["rm '-rf' '/'"]),
            (&["--xargs", "rm", ":::", "-rf", "/"], &["rm '-rf' '/'"]),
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
        assert_eq!(
            jobs(&["rm"], &["a\n/", "b"]),
            ["rm 'a'", "rm '/'", "rm 'b'"]
        );
        assert_eq!(jobs(&["rm", ":::", "a"], &["/"]), [""; 0]);
        assert_eq!(jobs(&["-a", "f", "rm"], &["/"]), [""; 0]);
        assert_eq!(
            jobs(&["--pipe", "sh"], &["it's", "x"]),
            ["sh <<< 'it'\\''s\nx'"]
        );
    }

    #[test]
    fn stdin_is_run_only_without_template_and_source() {
        let runs = |args: &[&str]| {
            runs_stdin_lines(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert!(runs(&[]));
        assert!(runs(&["-j", "4"]));
        assert!(!runs(&["echo"]));
        assert!(!runs(&[":::", "ls"]));
        assert!(!runs(&["-a", "jobs.txt"]));
    }

    #[test]
    fn unmodelled_rewrites_add_an_opaque_job() {
        for args in [
            &["rm", "{= $_='/' =}", ":::", "a"][..],
            &["--rpl", "{y} s/a//", "rm", "{y}", ":::", "/a"],
            &["--parens", ",,,,", "rm", ":::", "a"],
            &["--colsep", ",", "rm", "{2}", ":::", "a,/"],
            &["-C", ",", "rm", "{2}", ":::", "a,/"],
            &["--dirnamereplace", "D", "rm", "D", ":::", "/a"],
            &["--dnr", "D", "rm", "D", ":::", "/a"],
        ] {
            let jobs = jobs(args, &[]);
            assert_eq!(
                jobs.last().map(String::as_str),
                Some(OPAQUE_JOB),
                "{args:?}"
            );
            assert_eq!(jobs.len(), 2, "{args:?}");
        }
        for args in [
            &["--colsep", ",", "rm", "{2}", "::::", "f"][..],
            &["-I", "X", "rm", "X", ":::", "a"],
            &["--replace", "X", "rm", "X", ":::", "a"],
        ] {
            assert!(
                !jobs(args, &[]).contains(&OPAQUE_JOB.to_string()),
                "{args:?}"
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
        assert_eq!(run(&["{}{}", ":::", "aaaa"], 16 + 13).0.len(), 1);
        assert_ne!(run(&["{}{}", ":::", "aaaa"], 16 + 13).0, [OPAQUE_JOB]);
        assert_eq!(run(&["{}{}", ":::", "aaaa"], 16 + 12).0, [OPAQUE_JOB]);
        assert_eq!(run(&["{}bbbbbb", ":::", "aaaa"], 16 + 12).0, [OPAQUE_JOB]);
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
