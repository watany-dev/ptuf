//! Can a shell glob open a credentials file?
//!
//! [`crate::facts::sensitive`] looks for a secret's name in the text of a
//! word, so `cat .e*` shows it nothing. Here the question is turned
//! around: the word is the pattern, and the known names are matched
//! against it. The disk is never read, so the answer is "can", not "does".

use std::sync::LazyLock;

use regex::Regex;

use crate::facts::sensitive::fold_sensitive_homoglyphs;
use crate::self_paths::fnmatch;

/// Directories whose whole content is secret. Lowercase, like the words
/// they are compared with.
const SECRET_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".config/gcloud",
    ".gnupg",
    ".azure",
    ".password-store",
];

/// Secret files. `.env.NAME` and the key extensions have no fixed name:
/// see [`names_dotenv_variant`] and [`names_key_file`].
const SECRET_FILES: &[&str] = &[
    ".env",
    ".envrc",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    ".env.test",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".kube/config",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".config/git/credentials",
    ".config/gh/hosts.yml",
    ".config/gh/hosts.yaml",
    ".vault-token",
    ".credentials.json",
    ".codex/auth.json",
    ".pgpass",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".terraform.d/credentials.tfrc.json",
    ".config/op/config",
    ".op/config",
    ".config/helm/registry/config.json",
    "library/preferences/helm/registry/config.json",
    ".config/netlify/config.json",
    "library/preferences/netlify/config.json",
    ".config/stripe/config.toml",
    ".fly/config.yml",
    ".fly/config.yaml",
    ".doppler/.doppler.yml",
    ".doppler/.doppler.yaml",
    "com.vercel.cli/auth.json",
];

/// Extensions that make any file name a secret.
const SECRET_EXTENSIONS: &[&str] = &["key", "p12", "pem", "pfx", "tfstate"];

/// A secret a glob can open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Opened {
    /// The file of this name.
    File(String),
    /// Anything in this directory.
    Dir(String),
    /// A file whose name only the glob knows, and one it could have.
    Like(String),
}

/// True when `word` holds a glob that can expand to a known secret.
///
/// A bare `*` says nothing about which file is meant, so the pattern must
/// spell part of the name: a leading `.`, or two characters of it.
pub(super) fn can_expand_to_secret(word: &str) -> bool {
    opened_by(&glob_parts(word)).next().is_some()
}

/// The known secrets `word` can expand to. Empty if it holds no glob.
pub(super) fn secrets_opened_by(word: &str) -> Vec<Opened> {
    opened_by(&glob_parts(word)).collect()
}

/// The components of a word with a glob, ready for [`fnmatch`].
fn glob_parts(word: &str) -> Vec<String> {
    if !word.contains(['*', '?', '[']) {
        return Vec::new();
    }
    fold_sensitive_homoglyphs(word)
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .map(simplify_brackets)
        .collect()
}

fn opened_by(parts: &[String]) -> impl Iterator<Item = Opened> {
    let last = || parts.iter().next_back();
    let files = SECRET_FILES
        .iter()
        .filter(|name| ends_with_name(parts, name))
        .map(|name| Opened::File((*name).to_owned()));
    let dirs = SECRET_DIRS
        .iter()
        .filter(|name| (1..=parts.len()).any(|end| ends_with_name(&parts[..end], name)))
        .map(|name| Opened::Dir((*name).to_owned()));
    let dotenv = last()
        .filter(|part| names_dotenv_variant(part))
        .map(|_| Opened::Like(".env.x".to_owned()));
    let key = last()
        .filter(|part| names_key_file(part))
        .map(|_| Opened::Like("x.key".to_owned()));
    dotenv.into_iter().chain(key).chain(files).chain(dirs)
}

/// Lowercase one path component and drop the bracket forms [`fnmatch`]
/// does not read: `[e]` is `e`, and a set with a class such as
/// `[[:alpha:]]` becomes `?`, which matches at least as much. So does a
/// set with a capital: in lowercase, `[!A-Z]` would leave out `e`.
fn simplify_brackets(part: &str) -> String {
    #[expect(
        clippy::expect_used,
        reason = "static pattern literals validated by tests"
    )]
    static BRACKETS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
        [
            r"\[(?:[^\]]*\[[:.=][^\]]*\])+[^\]]*\]",
            r"\[[!^]?\]?[^\]]*[A-Z][^\]]*\]",
            r"\[([^!^\]])\]",
        ]
        .map(|pattern| Regex::new(pattern).expect("bracket regex"))
    });
    let [class, capital, single] = &*BRACKETS;
    let part = class.replace_all(part, "?");
    let part = capital.replace_all(&part, "?").to_ascii_lowercase();
    single.replace_all(&part, "$1").into_owned()
}

/// True when the last components of `parts` can spell `name`.
fn ends_with_name(parts: &[String], name: &str) -> bool {
    let names: Vec<&str> = name.split('/').collect();
    let Some(start) = parts.len().checked_sub(names.len()) else {
        return false;
    };
    let tail = &parts[start..];
    (tail[0].starts_with('.') || literal_len(&tail[0]) >= 2)
        && tail
            .iter()
            .zip(names)
            .all(|(part, name)| fnmatch(part, name))
}

/// `.e*.foo`: the part before the second dot can be `.env`.
fn names_dotenv_variant(part: &str) -> bool {
    part.rmatch_indices('.')
        .any(|(dot, _)| fnmatch(&part[..dot], ".env"))
}

/// `*.k*` / `server.ke?` by extension, `*key` by the text after the last
/// wildcard. `*.*` and `server*` do not count: they fit every file.
fn names_key_file(part: &str) -> bool {
    if let Some((stem, extension)) = part.rsplit_once('.') {
        return !stem.is_empty()
            && literal_len(extension) >= 1
            && SECRET_EXTENSIONS
                .iter()
                .any(|known| fnmatch(extension, known));
    }
    part.rsplit_once(['*', '?']).is_some_and(|(_, suffix)| {
        literal_len(suffix) >= 3
            && SECRET_EXTENSIONS
                .iter()
                .any(|known| known.ends_with(suffix))
    })
}

/// How many characters of a name the pattern spells out, not counting
/// dots, wildcards and bracket sets.
fn literal_len(part: &str) -> usize {
    let mut in_set = false;
    part.chars()
        .filter(|c| {
            match c {
                '[' => in_set = true,
                ']' => in_set = false,
                _ => {},
            }
            !in_set && !matches!(c, ']' | '*' | '?' | '.')
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::sensitive;
    use proptest::prelude::*;

    #[test]
    fn globs_that_can_open_a_secret() {
        for word in [
            // Issue #470.
            ".e*",
            ".en?",
            ".[e]nv",
            ".e[n]v",
            ".*",
            "~/.a*/cred*",
            "~/.aw?/credentials",
            "~/.ss[h]/id_rs?",
            "~/.s*/id*",
            "~/.netr*",
            "~/.kube/c*",
            "~/.docker/*",
            "~/.config/gh/*",
            "~/*/.*",
            // Other spellings of the same names.
            "./app/.e*",
            ".e*.local",
            ".?nv.anything",
            ".e*production",
            ".[[:alpha:]]nv",
            ".[[:alpha:][:digit:]_]nv",
            ".[!x]nv",
            ".[!A-Z]*",
            ".[^]A]nv",
            ".[E]nv",
            ".[a-f]nv",
            ".E*",
            ".\u{0435}*",
            "~/.config//g*/./hosts.yml",
            "~/.conf*/gcl*/creds.db",
            // `grep -r` walks into the gcloud directory.
            "~/.config/*",
            "~/Library/Pref*/netlify/*.json",
            "id_*",
            "id*",
            "i[d]_rsa*",
            "[a-z]d_*",
            "keys/*_rsa",
            "_net*",
            "*.k*",
            "server.ke?",
            "certs/*.p1?",
            "*.pf*",
            "*.tfs*",
            "server*key",
            "server?key",
        ] {
            assert!(can_expand_to_secret(word), "missed {word:?}");
        }
    }

    #[test]
    fn globs_that_say_nothing_about_a_secret() {
        for word in [
            "",
            "/",
            ".env",
            "*",
            "**",
            "*.*",
            "*/*",
            "src/*",
            "src/**/*.rs",
            "src/*.[ch]",
            "*.py*",
            "*.json",
            "*.md",
            "i*",
            "index*",
            "server*",
            "server.*",
            "*key*",
            "*ey",
            "*monkey",
            "*/config",
            "*/auth.json",
            "config*",
            "*.ke",
            "~/.bash*",
            ".gitig*",
            ".github/*/*.yml",
            ".eslintrc.*",
            ".config/*.toml",
            ".kube/*/x",
            "a?",
            "[a-z]*",
            "${files[0]}",
        ] {
            assert!(!can_expand_to_secret(word), "false positive on {word:?}");
        }
    }

    /// The tables here and the classifier's patterns must name the same
    /// files, or a secret is guarded by name and open by glob.
    #[test]
    fn tables_agree_with_the_classifier() {
        let extensions = SECRET_EXTENSIONS.iter().map(|e| format!("x.{e}"));
        let mut kinds: Vec<_> = SECRET_DIRS
            .iter()
            .chain(SECRET_FILES)
            .map(|name| (*name).to_string())
            .chain(extensions)
            .flat_map(|name| {
                let found = sensitive::classify(&name);
                assert!(!found.is_empty(), "{name} is not a classified secret");
                found
            })
            .map(|found| found.kind.as_str())
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        let mut expected: Vec<_> = sensitive::probe_kinds()
            .map(sensitive::SensitiveKind::as_str)
            // Text inside a file, not a path.
            .filter(|kind| *kind != "pem_blob")
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(kinds, expected);
    }

    proptest! {
        #[test]
        fn pbt_never_panics(word in "\\PC{0,24}") {
            let _ = can_expand_to_secret(&word);
        }

        // Replacing one character of a secret's last component with `?`
        // still opens it, unless that is the leading dot.
        #[test]
        fn pbt_one_wildcard_still_names_the_file(
            name in proptest::sample::select(SECRET_FILES),
            pick in any::<prop::sample::Index>(),
        ) {
            let start = name.rfind('/').map_or(0, |slash| slash + 1) + 1;
            let at = start + pick.index(name.len() - start);
            let word = format!("~/{}?{}", &name[..at], &name[at + 1..]);
            prop_assert!(can_expand_to_secret(&word), "missed {word:?}");
        }
    }
}
