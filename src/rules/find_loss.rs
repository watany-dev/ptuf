//! Protected directories that the conditions of a `find` select.
//!
//! `find / -path '/usr/*' -delete` empties `/usr` as `find /usr -delete`
//! does. The start path alone does not tell, so the expression is read once
//! more for each directory that it may have picked.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::config::scope::SystemEnv;
use crate::facts::path::resolve_with_env;
use crate::facts::shell::{
    FIND_EXEC_PRIMARIES, FindEntries, find_action_command, find_actions, find_path_patterns,
};
use crate::self_paths::fnmatch;

use super::destructive_rm::{
    EXACT_ROOTS, SYSTEM_ROOTS, is_catch_all, removes_found_entry, removes_found_tree,
};

/// Parts of a system root that the system does not work without. They are
/// looked for by name as well (`-name lib`, `-path '/usr/l*'`), unlike the
/// rest of a root, where a `find` with conditions is routine
/// (`find /usr -name __pycache__ -exec rm -rf {} +`).
const SYSTEM_PARTS: &[&str] = &[
    "/usr/bin",
    "/usr/include",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local",
    "/usr/sbin",
    "/usr/share",
    "/var/lib",
];

/// Steps spent per `find` on all directories together. Once they are spent,
/// every directory counts as selected.
const BUDGET: usize = 1 << 21;

/// Whether an action from [`find_actions`] loses the entries that reach it.
pub(super) fn removes_entries(action: &[&str]) -> bool {
    matches!(action[0], "-delete" | "-rm")
        || find_action_command(action).is_some_and(|c| removes_found_entry(&c))
}

/// The directories among and below `starts`, the start paths of the `find`
/// with this `expression`, that its conditions select for deletion, out of
/// those that `matter`.
pub(super) fn selected_trees(
    expression: &[String],
    starts: &[&str],
    matter: impl Fn(&str) -> bool,
) -> Vec<String> {
    // Most calls only look for something.
    let acts = |word: &String| {
        matches!(word.as_str(), "-delete" | "-rm") || FIND_EXEC_PRIMARIES.contains(&word.as_str())
    };
    if !expression.iter().any(acts) {
        return Vec::new();
    }
    let starts: Vec<Start<'_>> = starts.iter().map(|start| Start::new(start)).collect();
    let patterns = find_path_patterns(expression);
    let named = patterns.iter().filter_map(|pattern| {
        let dir = without_catch_alls(pattern);
        let all = (dir != pattern).then_some(pattern.as_ref());
        (!dir.contains(['*', '?', '['])).then_some((dir, all))
    });
    let known = [SYSTEM_ROOTS, SYSTEM_PARTS, EXACT_ROOTS];
    let mut seen = HashSet::new();
    let mut budget = BUDGET;
    starts
        .iter()
        .map(|start| (start.raw, None))
        .chain(known.into_iter().flatten().map(|dir| (*dir, None)))
        .chain(named)
        .filter(|candidate| seen.insert(*candidate))
        .filter(|(dir, _)| matter(dir))
        .filter(|(dir, all)| {
            let mut levels = starts.iter().filter_map(|start| start.level_of(dir));
            let first = levels.next();
            // Two start paths may reach it at different depths.
            let level = first.filter(|first| levels.all(|level| level == *first));
            // A start path ptuf cannot read may be above what a pattern names.
            let may_lead_there = all.is_some() && starts.iter().any(Start::is_unknown);
            (first.is_some() || may_lead_there) && {
                // Every reading goes over the whole expression.
                budget = budget.saturating_sub(expression.len());
                let below = FindEntries::Below {
                    dir,
                    level,
                    all: *all,
                };
                budget == 0
                    || find_actions(expression, below, &mut budget)
                        .iter()
                        .any(|action| removes_entries(action))
                    || find_actions(expression, FindEntries::Itself(dir, level), &mut budget)
                        .iter()
                        .any(|action| {
                            find_action_command(action).is_some_and(|c| removes_found_tree(&c))
                        })
            }
        })
        .map(|(dir, _)| dir.to_owned())
        .collect()
}

/// `pattern` up to the directory whose every entry it matches, or all of it.
fn without_catch_alls(pattern: &str) -> &str {
    let mut dir = pattern;
    while let Some((parent, last)) = dir.rsplit_once('/') {
        if !is_catch_all(last) {
            break;
        }
        dir = parent;
    }
    if dir.is_empty() { "/" } else { dir }
}

struct Start<'a> {
    raw: &'a str,
    path: Cow<'a, str>,
}

impl<'a> Start<'a> {
    fn new(raw: &'a str) -> Self {
        let below_home = ["~", "$HOME", "${HOME}"].into_iter().find_map(|home| {
            let rest = raw.strip_prefix(home)?;
            (rest.is_empty() || rest.starts_with('/')).then_some(rest)
        });
        let path = below_home.map_or(Cow::Borrowed(raw), |rest| {
            let home = resolve_with_env("~", None, &SystemEnv);
            Cow::Owned(format!("{}{rest}", home.display()))
        });
        Self { raw, path }
    }

    fn is_unknown(&self) -> bool {
        self.path.contains(['$', '`'])
    }

    fn segments(&self) -> impl Iterator<Item = &str> {
        self.path
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
    }

    /// How many levels `dir` is below this path, if it is.
    fn level_of(&self, dir: &str) -> Option<usize> {
        let dir = Start::new(dir);
        if self.path.starts_with('/') != dir.path.starts_with('/') {
            return None;
        }
        let mut below = dir.segments();
        let leads_there = self.segments().all(|pattern| {
            below
                .next()
                .is_some_and(|name| pattern == name || fnmatch(pattern, name))
        });
        leads_there.then(|| below.count())
    }
}

#[cfg(test)]
mod tests {
    use crate::decision::Decision;
    use crate::hook_input::HookInput;
    use crate::rules::ConfigRule;
    use crate::rules::destructive_rm::DestructiveRm;

    fn denies(cmd: &str) -> bool {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        };
        let facts = crate::facts::extract(&input);
        matches!(
            DestructiveRm.evaluate(&facts, &input),
            Some(Decision::Deny { .. })
        )
    }

    #[test]
    fn conditions_that_select_a_system_directory() {
        for cmd in [
            "find / -path '/usr/*' -delete",
            "find / -path '/usr/*' -rm",
            "find / -path '/usr/*' -exec rm {} +",
            "find / -type f -path '/usr/*' -delete",
            "find / -path '/usr/*' -type f -delete",
            "find / -wholename '/etc/*' -delete",
            "find / -ipath '/ETC/*' -delete",
            "find / -path '*/etc/*' -delete",
            "find / -path '/us?/*' -delete",
            "find / -path '/usr*' -delete",
            "find / -path '/usr/[a-z]*' -delete",
            "find / -path '/usr/share/[a-z]*' -delete",
            "find / -path '/usr/share/*' -delete",
            "find / -path '/usr/share/foo/*' -delete",
            "find / -path '/usr/share/foo/*/*' -delete",
            "find /usr -path '/usr/share/foo/*' -delete",
            "find // -path '//usr/*' -delete",
            "find /. -path '/./usr/*' -delete",
            "find /* -path '/usr/*' -delete",
            "find /tmp / -path '/usr/*' -delete",
            "find \"$X\" -path '/usr/*' -delete",
            "find / -regex '/usr/.*' -delete",
            "find / -regex '/\\(usr\\|etc\\)/.*' -delete",
            "find / -regextype posix-extended -regex '/(usr|etc)/.*' -delete",
            "find / -iregex '/(USR|ETC)/.*' -delete",
            "find /usr -regex '/usr/(.*)' -delete",
            "find / \\( -path '/tmp/*' -o -path '/usr/*' \\) -delete",
            "find / -path '/usr/*' ! -path '/usr/share/*' -delete",
            "find / -maxdepth 2 -path '/usr/*' -delete",
            "find / -mindepth 3 -path '/usr/*' -delete",
            "find / -path '/home/alice/*' -delete",
            "find / -path '/mnt/*' -delete",
            "find ~ -path ~/'*' -delete",
            "find ~ -path \"$HOME/*\" -delete",
            "find $HOME -path ~/'*' -delete",
            "cd / && find . -path './usr/*' -delete",
            // The directory itself goes with all that is in it.
            "find / -path /usr -exec rm -rf {} +",
            "find / -path /usr/share/foo -exec rm -rf {} +",
            "find / -name usr -exec rm -rf {} +",
            "find / -iname USR -exec rm -rf {} +",
            "find / -maxdepth 1 -type d -name usr -exec rm -rf {} +",
            "find / -type l -name bin -exec rm -rf {} +",
            "find / -regex '/(usr|etc)' -exec rm -rf {} +",
            "find / -iregex '/(USR|ETC)' -exec rm -rf {} +",
            "find / -regex '/usr/share/foo/.*' -delete",
            "find / -name 'us?' -exec rm -rf {} +",
            "find / -maxdepth 1 -executable -exec rm -rf {} +",
            "find / -depth 1 -name usr -exec rm -rf {} +",
            "find /usr -depth 0 -name usr -exec rm -rf {} +",
            "find / -depth +0 -name usr -exec rm -rf {} +",
            "find / -mindepth 1 -name usr -exec rm -rf {} +",
            "find / -size +0 -name usr -exec rm -rf {} +",
            "find / -maxdepth 1 -name usr -exec mv {} /tmp \\;",
            "find /usr -name usr -exec rm -rf {} +",
            "find /usr/ -name usr -exec rm -rf {} +",
            "find /usr / -mindepth 1 -name usr -exec rm -rf {} +",
            "find / -name / -exec rm -rf {} +",
            "find /usr -name lib -exec rm -rf {} +",
            "find / -path '/usr/l*' -exec rm -rf {} +",
            "find /usr -path '*/lib/*' -delete",
            // Another command gets the entries.
            "find / -path '/usr/*' | xargs rm -rf",
            "find / -path '/usr/*' -print0 | sort -z | xargs -0 rm",
            "find / -path '/usr/*' -print -name x | xargs -I% rm -rf %",
            "find / -name x -o -path '/usr/*' | xargs rm -rf",
            "find / -exec true {} + -path '/usr/*' -ls | xargs rm -rf",
            "find -- / -path '/usr/*' -name '*' | sudo xargs rm -rf",
        ] {
            assert!(denies(cmd), "expected deny for {cmd:?}");
        }
    }

    #[test]
    fn conditions_that_select_something_else() {
        for cmd in [
            "find / -path '/usr/share/foo/*.tmp' -delete",
            "find / -path '/usr/*/__pycache__/*' -delete",
            "find / -path '*/node_modules/*' -delete",
            "find / -path '/*/node_modules/*' -delete",
            "find / -path '/tmp/*' -delete",
            "find / -path '/home/alice/.cache/*' -delete",
            "find / -path '/usr/*' -name '*.pyc' -delete",
            "find / -path '/usr/[a-z]*' -path '*.tmp' -delete",
            "find / -path '/var/log/*' -name '*.gz' -mtime +30 -delete",
            "find / -path '/usr/*' -print",
            "find / -path '/usr/*' | xargs grep x",
            "find / -path '/usr/*' -name '*.pyc' | xargs rm -f",
            "find . -name '*.pyc' | xargs rm -rf",
            "find / -path '/usr/*' -prune -o -name x -delete",
            "find / \\( -path /proc -o -path /sys \\) -prune -o -name x -exec rm -rf {} +",
            "find . -path '*/build/*' -delete",
            "find . -path './build/*' -delete",
            "find /tmp/w -path '/usr/*' -delete",
            "find \"$X\" -path \"$X/build/*\" -delete",
            "find \"$X\" -path '*/usr/*' -delete",
            "find \"$X\" -name usr -exec rm -rf {} +",
            "find / -maxdepth 1 -path '/usr/*' -delete",
            "find / -regex '.*\\.\\(pyc\\|pyo\\)' -delete",
            "find / -regex '/usr/(' -delete",
            "find / -regex '/(USR|ETC)' -exec rm -rf {} +",
            // `-delete` and `rm` leave a directory that is not empty.
            "find / -path /usr -delete",
            "find / -name usr -exec rm {} +",
            "find / -name usr -exec shred {} +",
            "find / -type f -name usr -exec rm -rf {} +",
            "find / -type l -name x -exec rm -rf {} +",
            "find /usr -mindepth 1 -name usr -exec rm -rf {} +",
            "find /usr -depth 1 -name usr -exec rm -rf {} +",
            "find / -maxdepth 0 -name usr -exec rm -rf {} +",
            "find / -name usr -exec mv /tmp/x {} \\;",
            "find /usr -name __pycache__ -exec rm -rf {} +",
            "find /usr/local -type d -name tests -exec rm -rf {} +",
            "find . -name usr -exec rm -rf {} +",
        ] {
            assert!(!denies(cmd), "expected no deny for {cmd:?}");
        }
    }

    #[test]
    fn start_paths_anywhere_in_the_expression() {
        for cmd in [
            "find -depth / -delete",
            "find -xdev / -exec rm -rf {} +",
            "find -delete /",
            "find -delete /tmp /usr",
            "find -delete -f /usr",
            "find -delete -f/usr",
            "find -depth $HOME -delete",
            "find -depth ${HOME} -delete",
            "find -type f ~ -delete",
            "find / -- -delete",
            "find / -x -delete",
            "find / -L -delete",
            "find / -O3 -j2 -S dfs -D tree -delete",
            "find / -color -delete",
            "find / -limit 99999 -delete",
            "find / -nohidden -delete",
            "find / -exclude -name x -delete",
            "find / -since 1970-01-01 -delete",
            "find -name x -o / -delete",
            "find -depth 1 /usr -exec rm -rf {} +",
            "find / ! -- -name x -delete",
        ] {
            assert!(denies(cmd), "expected deny for {cmd:?}");
        }
        for cmd in [
            "find -name / -delete",
            "find /tmp -name x -o -fprint /usr -delete",
            "find /tmp -exec ls / \\; -delete",
            "find / ! -x -delete",
            "find / -since yesterday -delete",
            "find / ! -since yesterday -delete",
            "find /var/log -type f $FILTER -delete",
            "find -depth 1 -delete",
            "find -exit / -name x -delete",
        ] {
            assert!(!denies(cmd), "expected no deny for {cmd:?}");
        }
    }

    #[test]
    fn long_expressions_are_denied_not_read() {
        let many = "-path /usr/share/x/a -o ".repeat(20_000);
        assert!(denies(&format!("find / {many} -path '/usr/*' -delete")));
        // A long list of names is still a list of names.
        let names = "-name a -o ".repeat(5_000);
        assert!(!denies(&format!("find / {names} -name b -delete")));
    }
}
