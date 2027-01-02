//! `ptuf uninstall [<agent>]` — arguments and output. The removal itself is
//! [`crate::init::uninstall`].
//!
//! It never loads `.ptuf.yaml`: a broken policy must not keep the user from
//! taking the hooks out.

use std::io::Write;
use std::path::PathBuf;

use crate::config::repo;
use crate::config::scope::{EnvLookup, SystemEnv};
use crate::init::opencode::opencode_config_dir;
use crate::init::uninstall::{self, Places, Report};

use super::parse::{SharedScope, parse_agent, parse_shared_scope, value_flag};
use super::{Command, GlobalFlags, HookAgent, ParseError};

/// One variant per registration. Both OpenCode generations share a file.
const ALL_AGENTS: &[HookAgent] = &[
    HookAgent::ClaudeCode,
    HookAgent::Codex,
    HookAgent::Copilot,
    HookAgent::KiroV2,
    HookAgent::KiroV3,
    HookAgent::Cline,
    HookAgent::Cursor,
    HookAgent::Pi,
    HookAgent::OpencodeV2,
    HookAgent::Antigravity,
];

/// Parsed `ptuf uninstall [<agent>] [--dry-run] [--scope …] [--root …]
/// [--hooks …] [--extension …]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallOptions {
    /// Empty means every agent.
    pub agents: Vec<HookAgent>,
    pub home: bool,
    pub repo: bool,
    pub root: Option<PathBuf>,
    /// Look at this file only (`--hooks` / `--extension`).
    pub file: Option<PathBuf>,
    pub dry_run: bool,
}

pub(super) fn parse<'a, I>(iter: &mut I) -> Result<Command, ParseError>
where
    I: Iterator<Item = &'a String>,
{
    let mut agents = Vec::new();
    let mut scope: Option<SharedScope> = None;
    let mut root = None;
    let mut hooks = None;
    let mut extension = None;
    let mut dry_run = false;
    while let Some(arg) = iter.next() {
        let arg = arg.as_str();
        let new_scope = if let Some(value) = value_flag(arg, "--scope", iter)? {
            parse_shared_scope(&value)?
        } else if let Some(value) = value_flag(arg, "--root", iter)? {
            root = Some(PathBuf::from(value));
            continue;
        } else if let Some(value) = value_flag(arg, "--hooks", iter)? {
            hooks = Some(PathBuf::from(value));
            continue;
        } else if let Some(value) = value_flag(arg, "--extension", iter)? {
            extension = Some(PathBuf::from(value));
            continue;
        } else {
            match arg {
                "--workspace-only" => SharedScope::Local,
                "--global" => SharedScope::Global,
                "--dry-run" => {
                    dry_run = true;
                    continue;
                },
                flag if flag.starts_with('-') => {
                    return Err(ParseError::UnexpectedArgument(flag.to_string()));
                },
                extra if !agents.is_empty() => {
                    return Err(ParseError::UnexpectedArgument(extra.to_string()));
                },
                // Unlike `init`, which installs the newest one, take out both.
                "kiro" => {
                    agents = vec![HookAgent::KiroV2, HookAgent::KiroV3];
                    continue;
                },
                agent => {
                    agents = vec![parse_agent(agent)?];
                    continue;
                },
            }
        };
        if scope.is_some_and(|old| old != new_scope) {
            return Err(ParseError::ConflictingFlags("local vs global scope"));
        }
        scope = Some(new_scope);
    }
    if hooks.is_some() && !matches!(*agents, [HookAgent::Cursor | HookAgent::Antigravity]) {
        return Err(ParseError::ConflictingFlags(
            "`--hooks` requires `cursor` or `antigravity` agent",
        ));
    }
    if extension.is_some() && agents != [HookAgent::Pi] {
        return Err(ParseError::ConflictingFlags(
            "Pi-only flag requires `pi` agent",
        ));
    }
    Ok(Command::Uninstall(UninstallOptions {
        agents,
        home: scope != Some(SharedScope::Local),
        repo: scope != Some(SharedScope::Global),
        root,
        file: hooks.or(extension),
        dry_run,
    }))
}

pub(super) fn run<W1: Write, W2: Write>(
    globals: GlobalFlags,
    options: &UninstallOptions,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let cwd = std::env::current_dir().ok();
    match places(options, cwd, &SystemEnv) {
        Ok(places) => run_in(globals, options, &places, stdout, stderr),
        Err(problem) => {
            let _ = writeln!(stderr, "ptuf uninstall: {problem}");
            1
        },
    }
}

fn run_in<W1: Write, W2: Write>(
    globals: GlobalFlags,
    options: &UninstallOptions,
    places: &Places,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let agents = if options.agents.is_empty() {
        ALL_AGENTS
    } else {
        &options.agents
    };
    let reports: Vec<(&str, Report)> = agents
        .iter()
        .map(|agent| {
            let file = options.file.as_deref();
            let report = uninstall::run(*agent, places, file, options.dry_run);
            (agent_label(*agent), report)
        })
        .collect();

    if globals.json {
        render_json(&reports, options.dry_run, stdout);
    } else {
        render_text(&reports, options, places, stdout, stderr);
    }
    u8::from(reports.iter().any(|(_, report)| !report.errors.is_empty()))
}

/// Resolve where to look. A place the user asked for by name must exist;
/// by default one of the two is enough.
fn places(
    options: &UninstallOptions,
    cwd: Option<PathBuf>,
    env: &dyn EnvLookup,
) -> Result<Places, &'static str> {
    if options.file.is_some() {
        return Ok(Places::default());
    }
    let mut places = Places::default();
    if options.home {
        places.home = env.var_os("HOME").map(PathBuf::from);
        places.opencode_home = opencode_config_dir(env).ok();
    }
    if options.repo {
        let start = options.root.clone().or(cwd);
        places.repo = start.as_deref().and_then(repo::discover);
    }
    if places.repo.is_none() && options.repo && (!options.home || options.root.is_some()) {
        return Err("could not discover a repository root; run it inside a git working tree");
    }
    if places.home.is_none() && options.home && (!options.repo || places.repo.is_none()) {
        return Err("$HOME is not set");
    }
    Ok(places)
}

/// The audit name, except that the two Kiro generations stay apart: each
/// has its own registration.
fn agent_label(agent: HookAgent) -> &'static str {
    match agent {
        HookAgent::KiroV2 => "kiro-v2",
        HookAgent::KiroV3 => "kiro-v3",
        other => other.audit_name(),
    }
}

fn render_json(reports: &[(&str, Report)], dry_run: bool, stdout: &mut impl Write) {
    let results: Vec<serde_json::Value> = reports
        .iter()
        .map(|(agent, report)| {
            let paths: Vec<String> = report
                .removed
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            serde_json::json!({
                "agent": agent,
                "dryRun": dry_run,
                "removed": !dry_run && !paths.is_empty(),
                "paths": paths,
                "warnings": report.warnings,
                "error": (!report.errors.is_empty()).then(|| report.errors.join("; ")),
            })
        })
        .collect();
    let _ = writeln!(stdout, "{:#}", serde_json::Value::Array(results));
}

fn render_text(
    reports: &[(&str, Report)],
    options: &UninstallOptions,
    places: &Places,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) {
    let found = reports.iter().any(|(_, report)| !report.removed.is_empty());
    let clean = reports
        .iter()
        .all(|(_, report)| report.errors.is_empty() && report.warnings.is_empty());
    let heading = match (found, options.dry_run) {
        (false, _) => "no ptuf registration found",
        (true, true) => "would remove the ptuf registration from",
        (true, false) => "removed the ptuf registration from",
    };
    let _ = writeln!(stdout, "ptuf uninstall: {heading}");
    for (agent, report) in reports {
        for path in &report.removed {
            let _ = writeln!(stdout, "  {agent}: {}", path.display());
        }
    }
    for (agent, report) in reports {
        for warning in &report.warnings {
            let _ = writeln!(stdout, "  warning: {agent}: {warning}");
        }
        for error in &report.errors {
            let _ = writeln!(stderr, "ptuf uninstall {agent}: {error}");
        }
    }
    if options.file.is_none() {
        let looked_in: Vec<String> = [&places.home, &places.repo]
            .into_iter()
            .flatten()
            .map(|dir| dir.display().to_string())
            .collect();
        let _ = writeln!(
            stdout,
            "Looked in {}. Other repositories are not searched; run it again inside each one that uses ptuf.",
            looked_in.join(" and "),
        );
    }
    if found && !options.dry_run {
        let _ = writeln!(
            stdout,
            "Restart any running agent: it may still hold the old hook."
        );
        if options.agents.is_empty() && options.home && options.repo && clean {
            let _ = writeln!(
                stdout,
                "Then remove the ptuf binary the way you installed it."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::test_support::s;
    use super::super::{Command, GlobalFlags, HookAgent, ParseError, parse};
    use super::*;
    use crate::config::scope::MapEnv;

    fn options(args: &[&str]) -> UninstallOptions {
        let args = [&["uninstall"], args].concat();
        match parse(&s(&args)) {
            Ok((_, Command::Uninstall(options))) => options,
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[test]
    fn no_argument_means_every_agent_in_both_places() {
        let expected = UninstallOptions {
            agents: Vec::new(),
            home: true,
            repo: true,
            root: None,
            file: None,
            dry_run: false,
        };
        assert_eq!(options(&[]), expected);
    }

    #[test]
    fn agents_and_flags_are_parsed() {
        assert_eq!(
            options(&["kiro"]).agents,
            [HookAgent::KiroV2, HookAgent::KiroV3]
        );
        assert_eq!(options(&["kiro-v2"]).agents, [HookAgent::KiroV2]);
        assert!(options(&["--dry-run"]).dry_run);
        for (flag, home, repo) in [
            ("--scope=local", false, true),
            ("--workspace-only", false, true),
            ("--scope=global", true, false),
            ("--global", true, false),
        ] {
            let options = options(&[flag]);
            assert_eq!((options.home, options.repo), (home, repo), "{flag}");
        }
        assert_eq!(options(&["--root", "/r"]).root, Some(PathBuf::from("/r")));
        for args in [
            ["cursor", "--hooks", "/f"],
            ["antigravity", "--hooks", "/f"],
            ["pi", "--extension", "/f"],
        ] {
            assert_eq!(options(&args).file, Some(PathBuf::from("/f")), "{args:?}");
        }
    }

    #[test]
    fn bad_arguments_are_rejected() {
        for args in [
            &["cursor", "pi"][..],
            &["--no-verify"],
            &["--new-agent"],
            &["nope"],
            &["--scope", "nope"],
            &["--scope"],
            &["--scope", "local", "--global"],
            &["--hooks", "/f"],
            &["pi", "--hooks", "/f"],
            &["cursor", "--extension", "/f"],
        ] {
            let args = [&["uninstall"], args].concat();
            let parsed: Result<(GlobalFlags, Command), ParseError> = parse(&s(&args));
            assert!(parsed.is_err(), "{args:?}");
        }
    }

    #[test]
    fn a_place_asked_for_by_name_must_exist() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("repo/.git")).unwrap();
        let repo = tmp.path().join("repo");
        let outside = Some(tmp.path().to_path_buf());
        let home = MapEnv::with_home("/h");
        let none = MapEnv::empty();
        let look = |args: &[&str], cwd: Option<PathBuf>, env| places(&options(args), cwd, env);

        let both = look(&[], Some(repo.join("sub")), &home).unwrap();
        assert_eq!(both.home, Some(PathBuf::from("/h")));
        assert_eq!(
            both.opencode_home,
            Some(PathBuf::from("/h/.config/opencode"))
        );
        assert_eq!(both.repo, Some(repo.clone()));

        assert_eq!(look(&[], outside.clone(), &home).unwrap().repo, None);
        assert_eq!(look(&[], Some(repo.clone()), &none).unwrap().home, None);
        let global = look(&["--global"], Some(repo.clone()), &home).unwrap();
        assert_eq!(global.repo, None);
        let local = look(&["--scope=local"], Some(repo.clone()), &home).unwrap();
        assert!(local.home.is_none() && local.opencode_home.is_none());
        let root = repo.to_str().unwrap();
        let rooted = look(&["--root", root], outside.clone(), &home).unwrap();
        assert_eq!(rooted.repo, Some(repo.clone()));
        let file = look(&["cursor", "--hooks=x"], outside.clone(), &none).unwrap();
        assert!(file.home.is_none() && file.repo.is_none());

        let missing = tmp.path().to_str().unwrap();
        look(&["--scope=local"], outside.clone(), &home).unwrap_err();
        look(&["--root", missing], Some(repo.clone()), &home).unwrap_err();
        look(&["--global"], Some(repo), &none).unwrap_err();
        look(&[], outside, &none).unwrap_err();
    }

    fn run_args(args: &[&str], json: bool, places: &Places) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let globals = GlobalFlags { json };
        let code = run_in(globals, &options(args), places, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn cursor_repo() -> (tempfile::TempDir, Places) {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join(".cursor")).unwrap();
        fs::write(
            tmp.path().join(".cursor/hooks.json"),
            r#"{"hooks":{"preToolUse":[{"command":"ptuf hook cursor"}]}}"#,
        )
        .unwrap();
        let places = Places {
            repo: Some(tmp.path().to_path_buf()),
            ..Places::default()
        };
        (tmp, places)
    }

    #[test]
    fn text_output_names_files_and_next_steps() {
        let (_tmp, places) = cursor_repo();
        let (code, out, err) = run_args(&["--dry-run"], false, &places);
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.contains("would remove the ptuf registration from\n  cursor: "));
        assert!(out.contains("Other repositories are not searched"));
        assert!(!out.contains("Restart"));

        let (_, out, _) = run_args(&[], false, &places);
        assert!(out.contains("removed the ptuf registration from\n  cursor: "));
        assert!(out.contains("Restart") && out.contains("remove the ptuf binary"));

        let (code, out, _) = run_args(&[], false, &places);
        assert_eq!(code, 0);
        assert!(out.contains("no ptuf registration found"));
        assert!(!out.contains("Restart"));
    }

    #[test]
    fn the_binary_is_only_called_removable_when_all_hooks_are_gone() {
        let (_tmp, places) = cursor_repo();
        let (_, out, _) = run_args(&["cursor"], false, &places);
        assert!(out.contains("Restart") && !out.contains("remove the ptuf binary"));

        for scope in ["--scope=local", "--scope=global"] {
            let (_tmp, places) = cursor_repo();
            let (_, out, _) = run_args(&[scope], false, &places);
            assert!(out.contains("Restart") && !out.contains("remove the ptuf binary"));
        }

        let (tmp, places) = cursor_repo();
        fs::create_dir_all(tmp.path().join(".clinerules/hooks")).unwrap();
        fs::write(tmp.path().join(".clinerules/hooks/PreToolUse"), "ptuf").unwrap();
        let (code, out, _) = run_args(&[], false, &places);
        assert_eq!(code, 0);
        assert!(out.contains("warning: cline: ") && !out.contains("remove the ptuf binary"));
    }

    #[test]
    fn a_failure_exits_one_in_text_and_json() {
        let (tmp, places) = cursor_repo();
        fs::create_dir_all(tmp.path().join(".codex")).unwrap();
        fs::write(tmp.path().join(".codex/hooks.json"), "{").unwrap();
        let (code, out, err) = run_args(&["--dry-run"], false, &places);
        assert_eq!(code, 1);
        assert!(out.contains("cursor: "));
        assert!(err.contains("ptuf uninstall codex: invalid JSON"));

        let (code, out, _) = run_args(&[], true, &places);
        assert_eq!(code, 1);
        let results: serde_json::Value = serde_json::from_str(&out).unwrap();
        let of = |agent: &str| {
            let results = results.as_array().unwrap();
            results
                .iter()
                .find(|r| r["agent"] == agent)
                .unwrap()
                .clone()
        };
        assert_eq!(results.as_array().unwrap().len(), ALL_AGENTS.len());
        assert_eq!(of("cursor")["removed"], true);
        assert!(of("cursor")["error"].is_null());
        assert_eq!(of("codex")["removed"], false);
        assert!(of("codex")["error"].is_string());
        assert_eq!(of("kiro-v2")["paths"], serde_json::json!([]));
        assert_eq!(of("kiro-v3")["dryRun"], false);
    }

    #[test]
    fn a_json_dry_run_does_not_claim_removal() {
        let (_tmp, places) = cursor_repo();
        let (_, out, _) = run_args(&["cursor", "--dry-run"], true, &places);
        let results: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(results[0]["removed"], false);
        assert_eq!(results[0]["paths"].as_array().unwrap().len(), 1);
    }
}
