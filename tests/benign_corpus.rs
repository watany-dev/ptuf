//! Corpus of commands that must not be stopped.
//!
//! `tests/bypass/corpus.jsonl` keeps the engine from getting weaker. Nothing
//! there fails when a new rule also stops everyday work, so
//! `tests/benign/corpus.jsonl` keeps the other side; its header describes the
//! fields and the two expectations.

use ptuf::config::{Config, PackOverride};
use ptuf::decision::DecisionKind;
use ptuf::{Engine, HookInput};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    hook_input: HookInput,
    #[serde(default)]
    workspace: bool,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    kind: ExpectKind,
    decision: DecisionKind,
    issue: Option<u32>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ExpectKind {
    MustAllow,
    KnownFalsePositive,
}

/// An engine for a repository at `root`, with the default policy and, for the
/// cases that ask for it, `core.workspace`.
fn engine(root: &std::path::Path, workspace: bool) -> Engine {
    let mut config = Config::default();
    if workspace {
        config.pack_overrides.insert(
            "core.workspace".into(),
            PackOverride {
                enabled: Some(true),
            },
        );
    }
    Engine::builder()
        .config(config)
        .repo_root(root)
        .agent("benign-corpus")
        .build()
        .expect("engine builds")
}

#[test]
fn benign_corpus_holds() {
    let repo = tempfile::tempdir().expect("temp dir");
    std::fs::create_dir(repo.path().join(".git")).expect("fake checkout");
    // Some rules read the files a command names. This is the only test in the
    // binary, so no other one sees the move.
    std::env::set_current_dir(repo.path()).expect("enter the checkout");
    let default = engine(repo.path(), false);
    let with_workspace = engine(repo.path(), true);

    let mut cases = 0_usize;
    let mut failures: Vec<String> = Vec::new();
    for (idx, line) in include_str!("benign/corpus.jsonl").lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = idx + 1;
        let case: Case =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("corpus.jsonl:{at}: {e}"));
        cases += 1;

        let judge = if case.workspace {
            &with_workspace
        } else {
            &default
        };
        let decision = judge.decide(&case.hook_input).decision;
        let got = decision.kind();
        let known = case.expect.kind == ExpectKind::KnownFalsePositive;
        let wrong = if known != case.expect.issue.is_some() {
            "`issue` goes with known_false_positive, and only there"
        } else if got > case.expect.decision {
            "stopped more than before: fix the rule, or record the cost in the corpus"
        } else if known && got < case.expect.decision {
            "a known false positive was fixed or eased: update the corpus"
        } else {
            continue;
        };
        failures.push(format!(
            "corpus.jsonl:{at}: {wrong}\n  {}\n  expected {:?}, got {got:?} ({})",
            case.hook_input.tool_input,
            case.expect,
            decision.rule_id().unwrap_or("-"),
        ));
    }

    assert!(cases > 0, "corpus.jsonl yielded no cases");
    assert!(
        failures.is_empty(),
        "{} of {cases} benign corpus case(s) failed:\n{}",
        failures.len(),
        failures.join("\n"),
    );
}
