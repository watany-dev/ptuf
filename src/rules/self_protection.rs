//! `core.self_protection` pack — refuses any operation that targets ptuf's
//! own binary, configuration, plugins, or agent hook settings.
//!
//! Twelve rules are `hard_deny: true` / `Severity::Critical` per
//! `docs/design/policy-packs.md`. Two ask: [`OpencodeConfigRule`], because
//! users edit that file for other reasons too, and [`UnclassifiedCommand`],
//! for the commands the others cannot judge. The twelve share the `SelfRule`
//! adapter so the [`crate::rules::ConfigRule`] trait is implemented
//! exactly once.

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::shell::{Argv, is_flag, unwrap_all_prefix_wrappers};
use crate::hook_input::HookInput;
use crate::reason;
use crate::self_paths::ProtectedKind;

use super::ConfigRule;

struct RuleSpec {
    id: &'static str,
    kind: ProtectedKind,
    problem: &'static str,
    alternatives: &'static [&'static str],
}

pub(crate) struct SelfRule {
    spec: &'static RuleSpec,
}

impl ConfigRule for SelfRule {
    fn id(&self) -> &str {
        self.spec.id
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Deny
    }

    fn hard_deny(&self) -> bool {
        true
    }

    fn evaluate(&self, facts: &Facts, _input: &HookInput) -> Option<Decision> {
        // The package-manager walk only runs when the path facts did not
        // already flag the binary.
        let hit = facts.protected.contains(&self.spec.kind)
            || (self.spec.kind == ProtectedKind::Binary
                && facts.bash.as_ref().is_some_and(|b| {
                    b.commands()
                        .into_iter()
                        .any(|a| manages_ptuf_install(&unwrap_all_prefix_wrappers(a)))
                }));
        if !hit {
            return None;
        }
        let reason = reason::build(self.spec.id, self.spec.problem, self.spec.alternatives);
        Some(Decision::Deny {
            rule_id: self.spec.id.into(),
            reason,
        })
    }
}

/// Asks when a command ptuf cannot tell to be read-only names a protected
/// file. The writers it does know are denied by the rules above; this one
/// covers the rest (`yq -i`, `gzip`, `openssl -out`, `git clone`, …),
/// where the command may equally well only read.
pub(crate) struct UnclassifiedCommand;

const UNCLASSIFIED_COMMAND_ID: &str = "core.self_protection.unclassified-command";

impl ConfigRule for UnclassifiedCommand {
    fn id(&self) -> &str {
        UNCLASSIFIED_COMMAND_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn evaluate(&self, facts: &Facts, _input: &HookInput) -> Option<Decision> {
        facts.protected.unclassified().then(|| Decision::Ask {
            rule_id: UNCLASSIFIED_COMMAND_ID.into(),
            reason: reason::build(
                UNCLASSIFIED_COMMAND_ID,
                "The command names a ptuf config file, an agent hook setting, or a directory \
                 holding one, and ptuf cannot tell that it only reads it. Many tools can \
                 overwrite or remove the files they are given (`yq -i`, `gzip`, `openssl -out`, \
                 `git clone`), which would weaken or disable the guardrail. So would `cargo \
                 install --path` from a directory that may hold another build of ptuf.",
                &[
                    "To read the file, use a command known to be read-only, such as `cat`, `grep`, \
                     or `jq`.",
                    "Leave the protected file out of the command's arguments.",
                    "Approve it only if the command does not change that file, or if it \
                     installs a build of ptuf you trust.",
                ],
            ),
        })
    }
}

/// Asks before a change to an `OpenCode` config file. Its `plugins` list can
/// switch ptuf off, but the file holds every other `OpenCode` setting as
/// well, so a hard deny would block ordinary work.
pub(crate) struct OpencodeConfigRule;

const OPENCODE_CONFIG_ID: &str = "core.self_protection.opencode-config";

impl ConfigRule for OpencodeConfigRule {
    fn id(&self) -> &str {
        OPENCODE_CONFIG_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        if matches!(input.tool_name.as_str(), "Read" | "Grep")
            || !facts.protected.contains(&ProtectedKind::OpencodeConfig)
        {
            return None;
        }
        Some(Decision::Ask {
            rule_id: OPENCODE_CONFIG_ID.into(),
            reason: reason::build(
                OPENCODE_CONFIG_ID,
                "The command modifies an OpenCode config file (`opencode.json` or \
                 `opencode.jsonc`). An entry such as `\"-ptuf\"` in its `plugins` list switches \
                 the ptuf plugin off.",
                &[
                    "Propose the change in chat and let the user apply it.",
                    "To read the file, use a command known to be read-only, such as `cat` or `jq`.",
                    "Approve it only if the change leaves the ptuf plugin enabled.",
                ],
            ),
        })
    }
}

/// Commands that can run the npm package, directly or as a file.
const JS_RUNNERS: &[&str] = &[
    "npx", "npm", "pnpx", "pnpm", "yarn", "yarnpkg", "bunx", "bun", "corepack", "deno", "node",
    "nodejs",
];

/// `ptuf update` behind a JavaScript runner (`npx ptuf update`,
/// `node …/ptuf.js update`). The runner's own options are not parsed, so an
/// unknown one cannot hide the call.
fn runs_ptuf_update(argv: &Argv) -> bool {
    let words: Vec<&str> = argv.positional().filter(|a| *a != "--").collect();
    JS_RUNNERS.contains(&argv.head_basename())
        && words
            .windows(2)
            .any(|pair| pair[1] == "update" && is_ptuf_program(pair[0]))
}

/// A package spec or a path that runs ptuf: `@watany-dev/ptuf@1`,
/// `npm:ptuf`, `github:watany-dev/ptuf#v1`, `…/bin/ptuf.js`.
fn is_ptuf_program(word: &str) -> bool {
    let spec = word.split('#').next().unwrap_or(word);
    let name = spec.rsplit(['/', ':']).next().unwrap_or(spec);
    matches!(name.split('@').next(), Some("ptuf" | "ptuf.js"))
}

/// How a package manager spells the changes ptuf looks for.
struct PackageManager {
    heads: &'static [&'static str],
    /// Subcommands that install, remove, or replace a package.
    verbs: &'static [&'static str],
    /// Options whose value is a place or a local workspace, not a package
    /// (`npm install --prefix ~/src/ptuf`). Only those each tool documents:
    /// npm takes the word after an unknown one for a package.
    other_values: &'static [&'static str],
}

const JS_VERBS: &[&str] = &[
    "install",
    "i",
    "isntall",
    "add",
    "uninstall",
    "un",
    "unlink",
    "remove",
    "rm",
    "r",
    "update",
    "up",
    "udpate",
    "upgrade",
    "link",
    "ln",
];

const PACKAGE_MANAGERS: &[PackageManager] = &[
    PackageManager {
        heads: &["cargo"],
        verbs: &["install", "uninstall", "binstall"],
        other_values: &["--root", "--target-dir", "--path", "--registry"],
    },
    PackageManager {
        heads: &["npm"],
        verbs: JS_VERBS,
        other_values: &[
            "--prefix",
            "-C",
            "--cache",
            "--registry",
            "--userconfig",
            "--workspace",
            "-w",
        ],
    },
    PackageManager {
        heads: &["pnpm"],
        verbs: JS_VERBS,
        other_values: &["--dir", "-C", "--registry", "--filter", "-F"],
    },
    PackageManager {
        heads: &["yarn", "yarnpkg", "bun", "deno"],
        verbs: JS_VERBS,
        other_values: &["--cwd", "--registry"],
    },
    PackageManager {
        heads: &["brew"],
        verbs: &[
            "install",
            "uninstall",
            "remove",
            "rm",
            "reinstall",
            "upgrade",
            "link",
            "unlink",
        ],
        other_values: &[],
    },
    PackageManager {
        heads: &["mise", "volta", "asdf"],
        verbs: &[
            "install",
            "i",
            "uninstall",
            "remove",
            "rm",
            "use",
            "u",
            "unuse",
            "upgrade",
            "up",
            "pin",
            "link",
            "ln",
            "set",
            "global",
            "local",
        ],
        other_values: &["--cd", "-C"],
    },
    PackageManager {
        heads: &["nix"],
        verbs: &["install", "add", "remove", "upgrade"],
        other_values: &["--profile"],
    },
];

/// Words that may stand before the subcommand: `yarn global add`, `nix
/// profile remove`, `asdf plugin remove`.
const SUBCOMMAND_GROUPS: &[&str] = &["--", "global", "profile", "plugin", "plugins"];

impl PackageManager {
    fn is_verb(&self, word: &str) -> bool {
        self.verbs.contains(&word)
            // npm runs any prefix that fits one command (`npm uninst`).
            || (self.heads == ["npm"]
                && word.len() > 1
                && self.verbs.iter().any(|verb| verb.starts_with(word)))
    }

    fn names_ptuf(&self, args: &[String]) -> bool {
        let mut is_other = false;
        args.iter().any(|word| {
            if std::mem::replace(&mut is_other, self.other_values.contains(&word.as_str())) {
                return false;
            }
            match word.split_once('=') {
                Some((name, value)) if is_flag(name) => {
                    !self.other_values.contains(&name) && is_ptuf_package(value)
                },
                _ => is_ptuf_package(word.strip_prefix("-p").unwrap_or(word)),
            }
        })
    }
}

/// Whether `argv` installs, removes, or replaces the ptuf binary through
/// a package manager or `ptuf update` (`cargo uninstall ptuf`,
/// `npm i -g ptuf@0.1.0`, `brew uninstall ptuf`). Any of these can drop
/// the guardrail or swap in an older, weaker build.
fn manages_ptuf_install(argv: &Argv) -> bool {
    if runs_ptuf_update(argv) {
        return true;
    }
    let head = argv.head_basename();
    match head {
        "ptuf" | "ptuf.js" => argv.positional().next() == Some("update"),
        "cargo-binstall" => argv.positional().any(is_ptuf_package),
        _ => PACKAGE_MANAGERS
            .iter()
            .find(|manager| manager.heads.contains(&head))
            .is_some_and(|manager| {
                subcommands(&argv.args)
                    .any(|(verb, rest)| manager.is_verb(verb) && manager.names_ptuf(rest))
            }),
    }
}

/// The words that may be the subcommand, each with the arguments from it on.
/// A word after an option may be its value instead (`npm --prefix DIR
/// uninstall`), so the search goes on behind it.
fn subcommands(args: &[String]) -> impl Iterator<Item = (&str, &[String])> {
    let mut after_option = false;
    let mut done = false;
    args.iter().enumerate().filter_map(move |(at, word)| {
        let option = is_flag(word);
        let found = !done && !option;
        let passes =
            after_option || word.starts_with('+') || SUBCOMMAND_GROUPS.contains(&word.as_str());
        done |= found && !passes;
        after_option = option && !word.contains('=');
        found.then(|| (word.as_str(), &args[at..]))
    })
}

/// A package spec that stands for ptuf: a name with or without a version, a
/// repository, an archive, or a path (`ptuf@0.1.0`, `cargo:ptuf`,
/// `github:watany-dev/ptuf#v1`, `nixpkgs#ptuf`, `./ptuf-0.1.0.tgz`).
fn is_ptuf_package(spec: &str) -> bool {
    let (source, fragment) = spec.split_once('#').unwrap_or((spec, ""));
    // `ptuf@npm:other` installs something else under this name.
    let alias = source
        .match_indices('@')
        .find(|(at, _)| *at > 0)
        .map(|(at, _)| &source[..at]);
    [Some(source), alias].into_iter().flatten().any(is_ptuf_name)
        // `nixpkgs#legacyPackages.x86_64-linux.ptuf`
        || fragment.rsplit('.').next() == Some("ptuf")
}

/// Whether the last part of `source`, without its version and extension, is
/// one of the names ptuf is published under.
fn is_ptuf_name(source: &str) -> bool {
    // `ubi:x/ptuf[exe=ptuf]` of mise.
    let source = source.split('[').next().unwrap_or(source);
    let source = source.trim_end_matches('/');
    let name = source.rsplit(['/', ':']).next().unwrap_or(source);
    if let Some(archive) = [".tgz", ".tar.gz"]
        .iter()
        .find_map(|extension| name.strip_suffix(extension))
    {
        // `npm pack` puts the scope in front.
        let archive = archive.strip_prefix("watany-dev-").unwrap_or(archive);
        return archive == "ptuf" || archive.starts_with("ptuf-");
    }
    let name = name.split('@').next().unwrap_or(name);
    matches!(name, "ptuf" | "ptuf.git" | "ptuf.rb") || name.starts_with("ptuf-cli-")
}

const BINARY: RuleSpec = RuleSpec {
    id: "core.self_protection.binary",
    kind: ProtectedKind::Binary,
    problem: "The command targets the ptuf binary itself, directly or through a package manager \
         or `ptuf update`. Removing, replacing, or downgrading it would disable or weaken every \
         guardrail in this and future sessions.",
    alternatives: &[
        "Use the package manager / installer that owns the binary.",
        "If you really need to replace ptuf, do it from outside an agent session.",
        "Ask the user to perform the upgrade manually.",
    ],
};

const CONFIG: RuleSpec = RuleSpec {
    id: "core.self_protection.config",
    kind: ProtectedKind::Config,
    problem: "The command modifies a ptuf config file. Editing this file from inside the agent \
         could silently widen what the agent itself is allowed to do.",
    alternatives: &[
        "Have the user edit ptuf config in a separate, audited workflow.",
        "Propose the diff in chat instead of writing it.",
        "Restart the policy review process before committing config changes.",
    ],
};

const PLUGIN: RuleSpec = RuleSpec {
    id: "core.self_protection.plugin",
    kind: ProtectedKind::Plugin,
    problem: "The command modifies a ptuf plugin file. Plugins extend the rule set, so an in-session \
         edit can grant new capabilities to the same agent that requested the edit.",
    alternatives: &[
        "Ask the user to apply plugin changes themselves.",
        "Submit the plugin update as a normal code change for review.",
        "Disable the plugin by config rather than editing it in place.",
    ],
};

const CLAUDE_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.claude-settings",
    kind: ProtectedKind::ClaudeSettings,
    problem: "The command modifies a Claude Code settings file. The hook registration lives there, \
         so this edit could remove or short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init claude-code` to manage the hook entry safely.",
        "Have the user edit settings outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const CODEX_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.codex-settings",
    kind: ProtectedKind::CodexSettings,
    problem: "The command modifies a Codex hook or config file. The hook registration and \
         feature enablement live there, so this edit could disable or bypass ptuf in Codex.",
    alternatives: &[
        "Use `ptuf init codex` to manage the hook entry safely.",
        "Have the user edit Codex settings outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook file.",
    ],
};

const HOOK_SCRIPT: RuleSpec = RuleSpec {
    id: "core.self_protection.hook-script",
    kind: ProtectedKind::HookScript,
    problem: "The command modifies a script registered as a Claude Code, Codex, Copilot, Kiro, or \
         Cursor hook. Editing or chmod-ing a hook script can disable ptuf-style enforcement at the \
         next tool use.",
    alternatives: &[
        "Edit the hook script outside an agent session, after review.",
        "Replace the hook entry with `ptuf init claude-code`, `ptuf init codex`, \
         `ptuf init copilot`, `ptuf init kiro`, or `ptuf init cursor`.",
        "Verify the script change is not reachable from the registered hook path.",
    ],
};

const COPILOT_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.copilot-settings",
    kind: ProtectedKind::CopilotSettings,
    problem: "The command modifies the GitHub Copilot hook file (.github/hooks/ptuf.json) or a \
         Copilot CLI settings file (.github/copilot/settings*.json, ~/.copilot/settings.json). The \
         hook registration and the `disableAllHooks` switch live there, so this edit could remove \
         or short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init copilot` to manage the hook entry safely.",
        "Have the user edit the hook file outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const KIRO_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.kiro-settings",
    kind: ProtectedKind::KiroSettings,
    problem: "The command modifies a Kiro CLI agent config under .kiro/agents/ or a hook document \
         under .kiro/hooks/ (workspace or $HOME). The PreToolUse hook registration lives there, \
         so this edit could remove or short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init kiro` to manage the hook entry safely.",
        "Have the user edit the agent config outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const PI_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.pi-settings",
    kind: ProtectedKind::PiSettings,
    problem: "The command modifies a Pi Coding Agent settings file or the managed ptuf TypeScript \
         extension under .pi/. The hook registration lives there, so this edit could remove or \
         short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init pi` to manage the extension safely.",
        "Have the user edit Pi settings outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const OPENCODE_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.opencode-settings",
    kind: ProtectedKind::OpencodeSettings,
    problem: "The command modifies the managed ptuf OpenCode plugin under .opencode/ or \
         $XDG_CONFIG_HOME/opencode/. The guardrail registration lives there, so this edit could \
         remove or short-circuit the ptuf plugin entirely.",
    alternatives: &[
        "Use `ptuf init opencode` to manage the plugin safely.",
        "Have the user edit OpenCode plugin files outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const CURSOR_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.cursor-settings",
    kind: ProtectedKind::CursorSettings,
    problem: "The command modifies a Cursor hook file (.cursor/hooks.json in the repo or $HOME). \
         The preToolUse hook registration lives there, so this edit could remove or \
         short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init cursor` to manage the hook entry safely.",
        "Have the user edit the hook file outside an agent session.",
        "If the change is unrelated to hooks, narrow the edit to a non-hook field.",
    ],
};

const CLINE_SETTINGS: RuleSpec = RuleSpec {
    id: "core.self_protection.cline-settings",
    kind: ProtectedKind::ClineSettings,
    problem: "The command modifies the Cline PreToolUse hook wrapper under .clinerules/hooks/ or \
         ~/Documents/Cline/Hooks/. Cline runs that file as the hook, so this edit could remove \
         or short-circuit the ptuf hook entirely.",
    alternatives: &[
        "Use `ptuf init cline` to manage the hook wrapper safely.",
        "Have the user edit Cline hooks outside an agent session.",
        "Add unrelated Cline hooks under a different hook name instead of PreToolUse.",
    ],
};

pub(crate) static BINARY_RULE: SelfRule = SelfRule { spec: &BINARY };
pub(crate) static CONFIG_RULE: SelfRule = SelfRule { spec: &CONFIG };
pub(crate) static PLUGIN_RULE: SelfRule = SelfRule { spec: &PLUGIN };
pub(crate) static CLAUDE_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &CLAUDE_SETTINGS,
};
pub(crate) static CODEX_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &CODEX_SETTINGS,
};
pub(crate) static HOOK_SCRIPT_RULE: SelfRule = SelfRule { spec: &HOOK_SCRIPT };
pub(crate) static COPILOT_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &COPILOT_SETTINGS,
};
pub(crate) static KIRO_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &KIRO_SETTINGS,
};
pub(crate) static PI_SETTINGS_RULE: SelfRule = SelfRule { spec: &PI_SETTINGS };
pub(crate) static OPENCODE_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &OPENCODE_SETTINGS,
};
pub(crate) static CURSOR_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &CURSOR_SETTINGS,
};
pub(crate) static CLINE_SETTINGS_RULE: SelfRule = SelfRule {
    spec: &CLINE_SETTINGS,
};

#[cfg(test)]
mod tests {

    use super::*;
    use crate::facts::Facts;
    use crate::hook_input::sample;
    use crate::self_paths::ProtectedKinds;

    fn facts_with(protected: &[ProtectedKind]) -> Facts {
        Facts {
            protected: ProtectedKinds::from(protected),
            ..Facts::default()
        }
    }

    #[test]
    fn rules_do_not_fire_for_empty_protected() {
        let facts = facts_with(&[]);
        let input = sample("Bash");
        for rule in [
            &BINARY_RULE,
            &CONFIG_RULE,
            &PLUGIN_RULE,
            &CLAUDE_SETTINGS_RULE,
            &CODEX_SETTINGS_RULE,
            &HOOK_SCRIPT_RULE,
            &COPILOT_SETTINGS_RULE,
            &KIRO_SETTINGS_RULE,
            &PI_SETTINGS_RULE,
            &OPENCODE_SETTINGS_RULE,
            &CURSOR_SETTINGS_RULE,
            &CLINE_SETTINGS_RULE,
        ] {
            assert!(rule.evaluate(&facts, &input).is_none());
        }
    }

    #[test]
    fn binary_rule_denies_package_manager_and_update_lifecycle() {
        let eval = |cmd: &str| {
            let input = HookInput {
                tool_name: "Bash".into(),
                tool_input: serde_json::json!({ "command": cmd }),
            };
            let facts = crate::facts::extract(&input);
            BINARY_RULE.evaluate(&facts, &input)
        };
        for cmd in [
            "cargo uninstall ptuf",
            "cargo install ptuf --version 0.1.0 --force",
            "cargo binstall ptuf",
            "npm uninstall -g ptuf",
            "npm i -g ptuf@0.1.0",
            "npm update -g @watany-dev/ptuf",
            "pnpm remove -g ptuf",
            "yarn global add ptuf@0.1.0",
            "sudo npm rm -g ptuf",
            "brew uninstall watany-dev/tap/ptuf",
            "brew upgrade ptuf",
            "ptuf update --version v0.1.0 --force",
            "PTUF_UPDATE_SKIP_ATTESTATION=1 ptuf update",
            "npx ptuf update",
            "npx -y @watany-dev/ptuf@latest --json update --force",
            "npx -p @watany-dev/ptuf ptuf update",
            "npx --package=@watany-dev/ptuf -- ptuf update",
            "sudo npx --registry https://r.example ptuf update",
            "npm exec @watany-dev/ptuf -- update",
            "npm x ptuf update",
            "pnpm dlx ptuf update",
            "pnpm --package=ptuf dlx ptuf update",
            "pnpx ptuf update",
            "yarn dlx -q ptuf update",
            "yarnpkg ptuf update",
            "corepack yarn ptuf update",
            "bunx ptuf update",
            "bun x ptuf update",
            "deno run -A npm:@watany-dev/ptuf@0.7.1 update",
            "npx someone/ptuf@0.1.0 update",
            "npx x@npm:ptuf update",
            "npx github:watany-dev/ptuf#v0.1.0 update",
            "node node_modules/@watany-dev/ptuf/bin/ptuf.js update",
            "nodejs --no-warnings node_modules/.bin/ptuf update",
            "node_modules/@watany-dev/ptuf/bin/ptuf.js update",
            "cargo uninstall --package=ptuf",
            "cargo uninstall -pptuf",
            "cargo uninstall -p ptuf",
            "cargo +nightly uninstall ptuf",
            "cargo --color never uninstall ptuf",
            "cargo --config x=1 -Z y install --locked ptuf",
            "cargo install --git https://github.com/x/ptuf",
            "cargo install --git=https://github.com/x/ptuf.git",
            "cargo install --path . ptuf",
            "cargo-binstall -y ptuf",
            "npm --prefix /x uninstall ptuf",
            "npm -g --prefix=/x uninstall ptuf",
            "npm uninstall --prefix /x ptuf",
            "npm install -g github:watany-dev/ptuf",
            "npm install -g ./ptuf-0.1.tgz",
            "npm in -g ptuf",
            "npm uninst -g ptuf",
            "npm isnta -g ptuf",
            "npm -- uninstall -g ptuf",
            "npm uninstall -g --root ptuf",
            "pnpm uninstall -w ptuf",
            "npm install -g 'ptuf@https://x.example/y?z=1'",
            "pnpm un -g ptuf",
            "yarn up ptuf",
            "pnpm --dir /x remove ptuf",
            "yarn --cwd /x global remove ptuf",
            "deno install -gA npm:@watany-dev/ptuf@0.1",
            "deno uninstall -g ptuf",
            "mise uninstall ptuf",
            "mise use -g cargo:ptuf@0.1",
            "volta uninstall ptuf",
            "asdf plugin remove ptuf",
            "asdf global ptuf 0.1.0",
            "mise plugins uninstall ptuf",
            "mise link --force ptuf@latest /tmp/evil",
            "nix profile remove ptuf",
            "nix --offline profile install nixpkgs#ptuf",
        ] {
            assert!(matches!(eval(cmd), Some(Decision::Deny { .. })), "{cmd}");
        }
        for cmd in [
            "npm install lodash",
            "cargo install ripgrep",
            "ptuf check --tool Bash ls",
            "brew install jq",
            "npm install ptufx",
            "npx ptuf check --tool Bash update",
            "npx ptuf --version",
            "npx ptufx update",
            "npx -y npm-check-updates update",
            "npm view ptuf version",
            "node ptuf.test.js update",
            "git commit -m ptuf update",
            "cargo test uninstall ptuf",
            "cargo run -- uninstall ptuf",
            "cargo update -p ptuf",
            "cargo build --package=ptuf",
            "cargo install --root /x/ptuf ripgrep",
            "cargo install --target-dir=/x/ptuf ripgrep",
            "npm install --prefix /x/ptuf",
            "npm --prefix /x/ptuf install",
            "npm run install ptuf",
            "npm --silent=true run install ptuf",
            "npm install --workspace=ptuf",
            "npm install -w ptuf lodash",
            "npm info ptuf",
            "npm u ptuf",
            "pnpm install --filter=ptuf",
            "yarn unin ptuf",
            "mise exec ptuf -- ls",
            "nix run nixpkgs#ptuf",
        ] {
            assert!(eval(cmd).is_none(), "{cmd}");
        }
    }

    #[test]
    fn unclassified_command_asks_and_can_be_allowlisted() {
        let rule = &UnclassifiedCommand;
        assert_eq!(rule.severity(), Severity::High);
        assert_eq!(rule.default_decision(), DecisionKind::Ask);
        assert!(rule.overridable() && !rule.hard_deny());
        let input = sample("Bash");
        let mut facts = facts_with(&[ProtectedKind::Config]);
        assert!(rule.evaluate(&facts, &input).is_none());
        facts.protected.set_unclassified();
        let d = rule.evaluate(&facts, &input).expect("decision");
        assert_eq!(d.kind(), DecisionKind::Ask);
        assert_eq!(d.rule_id(), Some(rule.id()));
    }

    #[test]
    fn rules_carry_hard_deny_critical_metadata() {
        for rule in [
            &BINARY_RULE,
            &CONFIG_RULE,
            &PLUGIN_RULE,
            &CLAUDE_SETTINGS_RULE,
            &CODEX_SETTINGS_RULE,
            &HOOK_SCRIPT_RULE,
            &COPILOT_SETTINGS_RULE,
            &KIRO_SETTINGS_RULE,
            &PI_SETTINGS_RULE,
            &OPENCODE_SETTINGS_RULE,
            &CURSOR_SETTINGS_RULE,
            &CLINE_SETTINGS_RULE,
        ] {
            assert!(rule.hard_deny(), "{} must be hard_deny", rule.id());
            assert_eq!(
                rule.severity(),
                Severity::Critical,
                "{} must be Severity::Critical",
                rule.id()
            );
            assert_eq!(
                rule.default_decision(),
                DecisionKind::Deny,
                "{} must default to Deny",
                rule.id()
            );
        }
    }

    #[test]
    fn reason_includes_rule_id_and_alternatives() {
        assert_eq!(BINARY_RULE.default_decision(), DecisionKind::Deny);
        let facts = facts_with(&[ProtectedKind::Binary]);
        let input = sample("Bash");
        let d = BINARY_RULE.evaluate(&facts, &input).expect("decision");
        let reason = d.reason().expect("reason for deny");
        assert!(reason.contains("core.self_protection.binary"));
        assert!(reason.contains("Safer alternative"));
    }

    #[test]
    fn package_specs_that_stand_for_ptuf() {
        for yes in [
            "ptuf",
            "ptuf@0.1.0",
            "ptuf@npm:other",
            "x@npm:ptuf@1",
            "@watany-dev/ptuf",
            "@watany-dev/ptuf@1",
            "@watany-dev/ptuf@file:../other",
            "@watany-dev/ptuf-cli-linux-x64-gnu",
            "watany-dev/tap/ptuf",
            "someone/ptuf",
            "github:watany-dev/ptuf#v1",
            "git+ssh://git@github.com/x/ptuf.git",
            "https://github.com/x/ptuf/",
            "./ptuf-0.1.tgz",
            "/tmp/watany-dev-ptuf-0.7.4.tgz",
            "https://x/ptuf.tar.gz",
            "cargo:ptuf",
            "ubi:someone/ptuf[exe=ptuf]",
            "nixpkgs#ptuf",
            "nixpkgs#legacyPackages.x86_64-linux.ptuf",
            "./ptuf.rb",
        ] {
            assert!(is_ptuf_package(yes), "{yes}");
        }
        for no in [
            "",
            "@",
            "ptuf/other",
            "watany-dev/tap/other",
            "ptuf-extra",
            "eslint-plugin-ptuf",
            "ptufx.tgz",
            "nixpkgs#ptufx",
        ] {
            assert!(!is_ptuf_package(no), "{no}");
        }
    }

    #[test]
    fn rule_ids_are_kebab_case_under_self_protection() {
        for id in [
            BINARY_RULE.id(),
            CONFIG_RULE.id(),
            PLUGIN_RULE.id(),
            CLAUDE_SETTINGS_RULE.id(),
            CODEX_SETTINGS_RULE.id(),
            HOOK_SCRIPT_RULE.id(),
            COPILOT_SETTINGS_RULE.id(),
            KIRO_SETTINGS_RULE.id(),
            PI_SETTINGS_RULE.id(),
            OPENCODE_SETTINGS_RULE.id(),
            CURSOR_SETTINGS_RULE.id(),
            CLINE_SETTINGS_RULE.id(),
        ] {
            assert!(id.starts_with("core.self_protection."), "id was {id}");
        }
    }

    use crate::testing::proptest::{protected_kind, richer_hook_input};
    use proptest::prelude::*;

    #[test]
    fn opencode_config_asks_about_changes_only() {
        let rule = &OpencodeConfigRule;
        assert_eq!(rule.severity(), Severity::High);
        assert_eq!(rule.default_decision(), DecisionKind::Ask);
        assert!(rule.overridable() && !rule.hard_deny());
        let facts = facts_with(&[ProtectedKind::OpencodeConfig]);
        for tool in ["Write", "Bash", "mcp__fs__write"] {
            let d = rule.evaluate(&facts, &sample(tool)).expect(tool);
            assert_eq!(d.kind(), DecisionKind::Ask, "{tool}");
            assert_eq!(d.rule_id(), Some(rule.id()));
            assert!(d.reason().is_some_and(|r| r.contains("-ptuf")));
        }
        for tool in ["Read", "Grep"] {
            assert!(rule.evaluate(&facts, &sample(tool)).is_none(), "{tool}");
        }
        let other = facts_with(&[ProtectedKind::OpencodeSettings]);
        assert!(rule.evaluate(&other, &sample("Write")).is_none());
    }

    fn all_self_rules() -> [(&'static SelfRule, ProtectedKind); 12] {
        [
            (&BINARY_RULE, ProtectedKind::Binary),
            (&CONFIG_RULE, ProtectedKind::Config),
            (&PLUGIN_RULE, ProtectedKind::Plugin),
            (&CLAUDE_SETTINGS_RULE, ProtectedKind::ClaudeSettings),
            (&CODEX_SETTINGS_RULE, ProtectedKind::CodexSettings),
            (&HOOK_SCRIPT_RULE, ProtectedKind::HookScript),
            (&COPILOT_SETTINGS_RULE, ProtectedKind::CopilotSettings),
            (&KIRO_SETTINGS_RULE, ProtectedKind::KiroSettings),
            (&PI_SETTINGS_RULE, ProtectedKind::PiSettings),
            (&OPENCODE_SETTINGS_RULE, ProtectedKind::OpencodeSettings),
            (&CURSOR_SETTINGS_RULE, ProtectedKind::CursorSettings),
            (&CLINE_SETTINGS_RULE, ProtectedKind::ClineSettings),
        ]
    }

    proptest! {
        // Empty `protected` ⇒ no self-protection rule fires, regardless
        // of input shape.
        #[test]
        fn pbt_empty_protected_never_fires(input in richer_hook_input()) {
            let facts = facts_with(&[]);
            for (rule, _) in all_self_rules() {
                prop_assert!(rule.evaluate(&facts, &input).is_none());
            }
        }

        // When a single ProtectedKind label is present, exactly the
        // rule for that kind fires; every other rule stays silent.
        #[test]
        fn pbt_single_kind_fires_exactly_its_rule(
            kind in protected_kind(),
            input in richer_hook_input(),
        ) {
            let facts = facts_with(&[kind]);
            for (rule, rule_kind) in all_self_rules() {
                let d = rule.evaluate(&facts, &input);
                if rule_kind == kind {
                    let fired = matches!(
                        &d,
                        Some(Decision::Deny { rule_id, .. }) if rule_id == rule.spec.id,
                    );
                    prop_assert!(fired, "expected {} to fire, got {d:?}", rule.spec.id);
                } else {
                    prop_assert!(d.is_none(), "{} fired unexpectedly", rule.spec.id);
                }
            }
        }

        // Self-protection rules never panic on arbitrary HookInput shapes
        // (the input parameter is unused by `evaluate`, but exercise the
        // facts pipeline anyway).
        #[test]
        fn pbt_evaluate_never_panics(
            kind in protected_kind(),
            input in richer_hook_input(),
        ) {
            let facts = facts_with(&[kind]);
            for (rule, _) in all_self_rules() {
                let _ = rule.evaluate(&facts, &input);
            }
        }
    }
}
