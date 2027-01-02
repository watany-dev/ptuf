//! Classify a string against the protected-credentials shapes defined in
//! `docs/design/policy-packs.md` §`core.secrets`.
//!
//! This is the single classifier for the whole crate. Bash-side rules
//! (`sensitive-path-to-network`, `sensitive-bash-read`) reach it through
//! [`matches()`]; file-tool and MCP surfaces use [`classify`] /
//! [`classify_into`] for the typed [`SensitiveKind`] view; the audit
//! redactor shares this module's PEM header fragment. Keeping one
//! implementation is what stops the two surfaces from drifting — a
//! divergence means one of them lets a secret shape through.

use regex::Regex;
use std::borrow::Cow;
use std::sync::OnceLock;

/// Distinct kinds of sensitive token that `classify` recognises.
///
/// String tags (`as_str`) are stable and double as the value space for
/// the future `sensitive.pathKindAny:` plugin DSL leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveKind {
    SshDir,
    AwsDir,
    GcloudDir,
    KubeConfig,
    DockerConfig,
    PrivateKeyFile,
    Dotenv,
    Npmrc,
    Pypirc,
    Tfstate,
    PemBlob,
    Netrc,
    GitCredentials,
    GnupgDir,
    GhHosts,
    AzureDir,
    VaultToken,
    KeyFile,
    P12File,
    PfxFile,
    PemFile,
    PasswordStore,
    /// A tool's own login file (`~/.codex/auth.json`, `~/.pgpass`, …).
    /// One kind for all of them: no rule tells them apart.
    ToolCredentials,
}

impl SensitiveKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SshDir => "ssh_dir",
            Self::AwsDir => "aws_dir",
            Self::GcloudDir => "gcloud_dir",
            Self::KubeConfig => "kube_config",
            Self::DockerConfig => "docker_config",
            Self::PrivateKeyFile => "private_key_file",
            Self::Dotenv => "dotenv",
            Self::Npmrc => "npmrc",
            Self::Pypirc => "pypirc",
            Self::Tfstate => "tfstate",
            Self::PemBlob => "pem_blob",
            Self::Netrc => "netrc",
            Self::GitCredentials => "git_credentials",
            Self::GnupgDir => "gnupg_dir",
            Self::GhHosts => "gh_hosts",
            Self::AzureDir => "azure_dir",
            Self::VaultToken => "vault_token",
            Self::KeyFile => "key_file",
            Self::P12File => "p12_file",
            Self::PfxFile => "pfx_file",
            Self::PemFile => "pem_file",
            Self::PasswordStore => "password_store",
            Self::ToolCredentials => "tool_credentials",
        }
    }

    /// True when a match of this kind found inside a *written body*
    /// (`Write` content / `Edit` `new_string` / MCP `content`) is itself
    /// secret data. Path-mention kinds (`.aws`, `.env`, `*.tfstate`,
    /// `id_rsa` filenames, …) are prose-safe — a setup guide may name
    /// them — and must not fire on content.
    ///
    /// Exhaustive (no wildcard arm) on purpose: adding a new
    /// [`SensitiveKind`] variant must force a deliberate choice here
    /// rather than silently defaulting to "not content-eligible".
    pub const fn applies_to_content(self) -> bool {
        match self {
            Self::PemBlob => true,
            Self::SshDir
            | Self::AwsDir
            | Self::GcloudDir
            | Self::KubeConfig
            | Self::DockerConfig
            | Self::PrivateKeyFile
            | Self::Dotenv
            | Self::Npmrc
            | Self::Pypirc
            | Self::Tfstate
            | Self::Netrc
            | Self::GitCredentials
            | Self::GnupgDir
            | Self::GhHosts
            | Self::AzureDir
            | Self::VaultToken
            | Self::KeyFile
            | Self::P12File
            | Self::PfxFile
            | Self::PemFile
            | Self::PasswordStore
            | Self::ToolCredentials => false,
        }
    }

    /// Parse a tag back into a [`SensitiveKind`]. Used by the plugin
    /// DSL when matching `sensitive.pathKindAny:`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ssh_dir" => Self::SshDir,
            "aws_dir" => Self::AwsDir,
            "gcloud_dir" => Self::GcloudDir,
            "kube_config" => Self::KubeConfig,
            "docker_config" => Self::DockerConfig,
            "private_key_file" => Self::PrivateKeyFile,
            "dotenv" => Self::Dotenv,
            "npmrc" => Self::Npmrc,
            "pypirc" => Self::Pypirc,
            "tfstate" => Self::Tfstate,
            "pem_blob" => Self::PemBlob,
            "netrc" => Self::Netrc,
            "git_credentials" => Self::GitCredentials,
            "gnupg_dir" => Self::GnupgDir,
            "gh_hosts" => Self::GhHosts,
            "azure_dir" => Self::AzureDir,
            "vault_token" => Self::VaultToken,
            "key_file" => Self::KeyFile,
            "p12_file" => Self::P12File,
            "pfx_file" => Self::PfxFile,
            "pem_file" => Self::PemFile,
            "password_store" => Self::PasswordStore,
            "tool_credentials" => Self::ToolCredentials,
            _ => return None,
        })
    }
}

/// A single match against a sensitive shape. `raw` is the substring as
/// it appeared in the input token; `kind` identifies the category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivePath {
    pub kind: SensitiveKind,
    pub raw: String,
}

#[expect(
    clippy::expect_used,
    reason = "static pattern literal validated by tests"
)]
fn build(pat: &str) -> Regex {
    Regex::new(pat).expect("sensitive variant regex")
}

// `(?i-u:…)` scopes ASCII case-insensitive matching to literal path
// fragments so `.ENV`/`.Ssh` on case-insensitive filesystems (macOS APFS,
// Windows NTFS) still classify. The `-u` selects ASCII case folding so
// the regex compiles without the optional `unicode-case` feature (kept
// disabled per `Cargo.toml [dependencies] regex` to keep the binary
// minimal). Surrounding `\s`/`\b`/`\S` stay Unicode-aware. The PEM blob
// pattern stays case-sensitive because RFC 7468 mandates uppercase header
// labels.
//
// Anchors on the `.env` pattern include glob metacharacters,
// brace-expansion punctuation, and `=` so `cat *.env`, `cat {a,b}.env`,
// `cp ?.env`, `rm [abc].env`, and `dd if=.env` / `--env-file=.env` style
// flag values are caught at the token boundary. `@` / `<` cover curl's
// file references (`-d @.env`, `-F f=<.env`) and `:` covers scp-style
// `host:.env`; `.npmrc` / `.pypirc` share those three plus `=`.
//
// `PROBES` is the single source of truth: declaration order is the order
// `classify` reports matches in. Each entry pairs the variant's pattern
// with the lowercase literal fragment every one of its matches must
// contain. The needle gates the regex behind a cheap substring scan —
// ptuf runs as one short-lived process per hook call, so an ungated
// probe would pay regex *compilation* on every invocation even for
// `ls`-grade input. Keep each needle in sync with its pattern literal;
// the `pbt_classify_matches_ungated_probes` property test pins the
// equivalence.
/// Canonical PEM private-key header / footer patterns. The audit
/// redactor (`crate::audit::redaction`) builds its blob regex from the
/// same two fragments, so "what counts as a private key block" has one
/// definition. `(?:[A-Z]+\s+)*` makes the type label optional, so bare
/// PKCS#8 (`-----BEGIN PRIVATE KEY-----`) classifies alongside the
/// labelled RSA / EC / OPENSSH forms.
pub(crate) const PEM_PRIVATE_KEY_BEGIN: &str = r"-----BEGIN\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----";
pub(crate) const PEM_PRIVATE_KEY_END: &str = r"-----END\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----";

/// Pattern for a credentials file or directory under `$HOME`: the name
/// must start a path component, follow a `=` / `@` / `<` / `:` value
/// boundary, or sit right under `~`, `$HOME` or `${HOME}`. `$tail` is
/// what has to follow the name; without it, the name may have a suffix
/// (`.netrc.bak`, `.netrc_old`, `.netrc2`) but not go on as another word.
macro_rules! home_dotfile {
    ($name:literal) => {
        home_dotfile!($name, r"(?:\b|[_0-9])")
    };
    ($name:literal, $tail:literal) => {
        concat!(
            r"(?:^|/|\s|[=@<:]|(?:~|\$HOME|\$\{HOME\})/)(?i-u:",
            $name,
            ")",
            $tail
        )
    };
}

const PROBES: &[(SensitiveKind, &str, &str)] = &[
    (
        SensitiveKind::SshDir,
        ".ssh",
        r"(?:^|/|\s|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.ssh)(?:/|$|\b)",
    ),
    (
        SensitiveKind::AwsDir,
        ".aws",
        r"(?:^|/|\s|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.aws)(?:/|$|\b)",
    ),
    (
        SensitiveKind::GcloudDir,
        "gcloud",
        r"(?:^|/|\s|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.config/gcloud)(?:/|$|\b)",
    ),
    (
        SensitiveKind::KubeConfig,
        ".kube",
        r"(?:^|/|\s|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.kube/config)(?:\b|[_0-9])",
    ),
    (
        SensitiveKind::DockerConfig,
        ".docker",
        r"(?:^|/|\s|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.docker/config\.json)(?:\b|[_0-9])",
    ),
    (
        SensitiveKind::PrivateKeyFile,
        "id_",
        // `deploy_id_rsa` and `id_rsa_work` are keys, `id_rsa_parser.py` is not.
        concat!(
            r"\b(?i-u:id_(?:rsa|dsa|ecdsa|ed25519))\b",
            r"|(?:\b|_)(?i-u:id_(?:rsa|dsa|ecdsa|ed25519))(?:[_0-9-][\w-]*)?(?:$|[^.\w-])",
        ),
    ),
    (
        SensitiveKind::Dotenv,
        ".env",
        r"(?:^|/|\s|[*?\[\]={},@<:])(?i-u:\.env)(?:(?i-u:rc)|\.[A-Za-z0-9_-]+)?(?:\b|[_0-9])",
    ),
    (
        SensitiveKind::Npmrc,
        ".npmrc",
        r"(?:^|/|\s|[=@<:]|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.npmrc)(?:\b|[_0-9])",
    ),
    (
        SensitiveKind::Pypirc,
        ".pypirc",
        r"(?:^|/|\s|[=@<:]|(?:~|\$HOME|\$\{HOME\})/)(?i-u:\.pypirc)(?:\b|[_0-9])",
    ),
    (SensitiveKind::Tfstate, ".tfstate", r"\S+(?i-u:\.tfstate)\b"),
    (SensitiveKind::PemBlob, "-----begin", PEM_PRIVATE_KEY_BEGIN),
    (SensitiveKind::Netrc, ".netrc", home_dotfile!(r"\.netrc")),
    (
        SensitiveKind::GitCredentials,
        ".git-credentials",
        home_dotfile!(r"\.git-credentials"),
    ),
    (
        SensitiveKind::GnupgDir,
        ".gnupg",
        home_dotfile!(r"\.gnupg", r"(?:/|$|\b)"),
    ),
    (
        SensitiveKind::GhHosts,
        ".config/gh",
        home_dotfile!(r"\.config/gh/hosts\.ya?ml"),
    ),
    (
        SensitiveKind::AzureDir,
        ".azure",
        home_dotfile!(r"\.azure", r"(?:/|$|\b)"),
    ),
    (
        SensitiveKind::VaultToken,
        ".vault-token",
        home_dotfile!(r"\.vault-token"),
    ),
    (
        SensitiveKind::KeyFile,
        ".key",
        r"[^\s/.]\S*?(?i-u:\.key)(?:$|[^.\w])",
    ),
    (SensitiveKind::P12File, ".p12", r"\S+(?i-u:\.p12)\b"),
    (SensitiveKind::PfxFile, ".pfx", r"\S+(?i-u:\.pfx)\b"),
    (
        SensitiveKind::Netrc,
        "_netrc",
        // Not `\b`: a module named `_netrc.py` is not the login file.
        home_dotfile!(r"_netrc", r"(?:$|[^.\w-])"),
    ),
    (
        SensitiveKind::GitCredentials,
        ".config/git",
        home_dotfile!(r"\.config/git/credentials"),
    ),
    (
        SensitiveKind::PasswordStore,
        ".password-store",
        home_dotfile!(r"\.password-store", r"(?:/|$|\b)"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".credentials.json",
        home_dotfile!(r"\.credentials\.json"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".codex",
        home_dotfile!(r"\.codex/auth\.json"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".pgpass",
        home_dotfile!(r"\.pgpass"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".cargo",
        home_dotfile!(r"\.cargo/credentials"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".terraform.d",
        home_dotfile!(r"\.terraform\.d/credentials\.tfrc\.json"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".config/op",
        home_dotfile!(r"\.config/op/config"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".op/config",
        home_dotfile!(r"\.op/config"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".config/helm",
        home_dotfile!(r"\.config/helm/registry/config\.json"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".config/netlify",
        home_dotfile!(r"\.config/netlify/config\.json"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".config/stripe",
        home_dotfile!(r"\.config/stripe/config\.toml"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".fly",
        home_dotfile!(r"\.fly/config\.ya?ml"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".doppler",
        home_dotfile!(r"\.doppler/\.doppler\.ya?ml"),
    ),
    (
        SensitiveKind::ToolCredentials,
        ".vercel.cli",
        home_dotfile!(r"com\.vercel\.cli/auth\.json"),
    ),
    // Where helm and netlify keep the same files on macOS. The needle
    // skips the `L` because `i` is already a trigger byte.
    (
        SensitiveKind::ToolCredentials,
        "ibrary/preferences",
        home_dotfile!(r"Library/Preferences/(?:helm/registry|netlify)/config\.json"),
    ),
    // Certificates too: the name does not say whether a key is inside.
    (SensitiveKind::PemFile, ".pem", r"\S*(?i-u:\.pem)\b"),
];

/// Per-variant regexes, indexed parallel to [`PROBES`]. Each slot
/// compiles on first use and only for variants whose needle actually
/// appeared in a token, so no-secret invocations never build any of
/// them.
static SENSITIVE_REGEXES: [OnceLock<Regex>; PROBES.len()] =
    [const { OnceLock::new() }; PROBES.len()];

/// Fold needle lookalikes (Cyrillic / Greek) to ASCII, and drop the
/// characters HFS+ ignores.
///
/// ASCII-only tokens return [`Cow::Borrowed`] (zero cost). Non-ASCII
/// outside the fold table is left unchanged (fail-closed; no FP on
/// legitimate non-ASCII filenames). See ADR 0007 / issue #163.
pub(crate) fn fold_sensitive_homoglyphs(token: &str) -> Cow<'_, str> {
    if token.is_ascii() {
        return Cow::Borrowed(token);
    }
    let named = crate::facts::path::without_hfs_ignored(token);
    Cow::Owned(named.chars().map(fold_char).collect())
}

fn fold_char(c: char) -> char {
    // Needle alphabet lookalikes only (Cyrillic + Greek). Caps included;
    // downstream ASCII case-fold handles case. ponytail: bounded table,
    // full confusables if a new needle letter needs coverage.
    match c {
        '\u{0430}' | '\u{0410}' | '\u{03B1}' | '\u{0391}' => 'a',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0435}' | '\u{0415}' | '\u{03B5}' | '\u{0395}' => 'e',
        '\u{0456}' | '\u{0406}' | '\u{03B9}' | '\u{0399}' => 'i',
        '\u{043A}' | '\u{041A}' | '\u{03BA}' | '\u{039A}' => 'k',
        '\u{043E}' | '\u{041E}' | '\u{03BF}' | '\u{039F}' => 'o',
        '\u{0440}' | '\u{0420}' | '\u{03C1}' | '\u{03A1}' => 'p',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{03C4}' | '\u{03A4}' => 't',
        '\u{03C5}' | '\u{03A5}' => 'u',
        '\u{03BD}' | '\u{039D}' => 'v',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{03B7}' | '\u{0397}' => 'h',
        _ => c,
    }
}

/// True when `token` matches any sensitive shape. Short-circuits on the
/// first hit and allocates nothing, so rules that only need the yes/no
/// answer (`sensitive-path-to-network`, `sensitive-bash-read`) do not
/// pay for the [`classify`] result vector.
pub(crate) fn matches(token: &str) -> bool {
    let folded = fold_sensitive_homoglyphs(token);
    let spelled = crate::facts::path::fold_redundant_separators(&folded);
    spelling_matches(&spelled)
        || other_spellings(token, &spelled)
            .iter()
            .any(|other| spelling_matches(other))
}

fn spelling_matches(token: &str) -> bool {
    let mask = needle_mask(token.as_bytes());
    if mask == 0 {
        return false;
    }
    PROBES.iter().enumerate().any(|(idx, (_, _, pat))| {
        mask & (1_u64 << idx) != 0
            && SENSITIVE_REGEXES[idx]
                .get_or_init(|| build(pat))
                .is_match(token)
    })
}

/// What else `token` can name once the `..` and `%XX` in it are resolved:
/// `~/.kube/x/../config` and `file:///h/%2eenv`. `spelled` is `token` after
/// the folding every token gets. Each result stands next to `spelled`, not
/// for it: `x` may be a symlink, and a file name may hold a real `%`.
fn other_spellings(token: &str, spelled: &str) -> Vec<String> {
    use crate::facts::path::{drop_parent_dirs, fold_redundant_separators};
    let decoded = percent_decoded(token)
        .map(|d| fold_redundant_separators(&fold_sensitive_homoglyphs(&d)).into_owned());
    let mut out: Vec<String> = std::iter::once(spelled)
        .chain(decoded.as_deref())
        .flat_map(|s| [false, true].map(|split| drop_parent_dirs(s, split)))
        .flatten()
        .collect();
    out.extend(decoded);
    out
}

/// `token` with every `%XX` replaced by its byte, `None` if it has none.
fn percent_decoded(token: &str) -> Option<String> {
    let hex = |b: Option<&u8>| char::from(*b?).to_digit(16);
    let mut rest = token.as_bytes();
    let mut out = Vec::new();
    while let Some(at) = memchr::memchr(b'%', rest) {
        let (before, tail) = rest.split_at(at);
        out.extend_from_slice(before);
        let byte = hex(tail.get(1))
            .zip(hex(tail.get(2)))
            .and_then(|(high, low)| u8::try_from(high * 16 + low).ok());
        out.push(byte.unwrap_or(b'%'));
        rest = &tail[if byte.is_some() { 3 } else { 1 }..];
    }
    if out.is_empty() {
        return None;
    }
    out.extend_from_slice(rest);
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// True when `token` holds secret data itself, not just the name of a file
/// that does.
pub(crate) fn contains_secret_data(token: &str) -> bool {
    let mut found = Vec::new();
    classify_content_into(token, &mut found);
    !found.is_empty()
}

/// Inspect a single string token and return every sensitive shape it
/// matches. The slice preserves variant declaration order for
/// determinism.
///
/// Test-only: production sweeps append into a caller-owned buffer via
/// [`classify_into`] instead of allocating a `Vec` per token.
#[cfg(test)]
pub(crate) fn classify(token: &str) -> Vec<SensitivePath> {
    let mut out = Vec::new();
    classify_into(token, &mut out);
    out
}

/// Every kind the classifier can report, for tests that keep another
/// table in step with it.
#[cfg(test)]
pub(crate) fn probe_kinds() -> impl Iterator<Item = SensitiveKind> {
    PROBES.iter().map(|(kind, _, _)| *kind)
}

/// [`classify`] variant that appends into a caller-owned buffer, so
/// per-token sweeps over large payloads skip the intermediate `Vec`.
pub(crate) fn classify_into(token: &str, out: &mut Vec<SensitivePath>) {
    classify_into_filtered(token, out, false);
}

/// [`classify_into`] variant for written bodies (`Write` content /
/// `Edit` `new_string` / MCP `content`): only kinds whose match is
/// secret data itself ([`SensitiveKind::applies_to_content`]) fire, so
/// prose merely mentioning credential paths stays clean.
pub(crate) fn classify_content_into(token: &str, out: &mut Vec<SensitivePath>) {
    classify_into_filtered(token, out, true);
}

/// Shared sweep behind [`classify_into`] / [`classify_content_into`].
/// `content_only` is checked before the regex `get_or_init`, so a lane
/// that drops a variant never even compiles its pattern.
fn classify_into_filtered(token: &str, out: &mut Vec<SensitivePath>, content_only: bool) {
    let folded = fold_sensitive_homoglyphs(token);
    // `~/.config//gh/./hosts.yml` is `~/.config/gh/hosts.yml` to the kernel.
    let spelled = crate::facts::path::fold_redundant_separators(&folded);
    let start = out.len();
    classify_spelling(&spelled, out, content_only);
    if content_only {
        return;
    }
    for other in other_spellings(token, &spelled) {
        let mut found = Vec::new();
        classify_spelling(&other, &mut found, content_only);
        // The same name in two spellings is one finding.
        found.retain(|new| out[start..].iter().all(|old| old.kind != new.kind));
        out.append(&mut found);
    }
}

fn classify_spelling(token: &str, out: &mut Vec<SensitivePath>, content_only: bool) {
    let mask = needle_mask(token.as_bytes());
    if mask == 0 {
        return;
    }
    for (idx, (kind, _, pat)) in PROBES.iter().enumerate() {
        if mask & (1_u64 << idx) == 0 || (content_only && !kind.applies_to_content()) {
            continue;
        }
        let re = SENSITIVE_REGEXES[idx].get_or_init(|| build(pat));
        for m in re.find_iter(token) {
            out.push(SensitivePath {
                kind: *kind,
                raw: m.as_str().to_string(),
            });
        }
    }
}

/// Byte values that can open a probe needle, in either ASCII case.
/// The `memchr` path splits them across two `memchr3` scans (its arity
/// limit is three) and one `memchr`. Every `PROBES` needle must start
/// with one of these bytes — pinned by the
/// `needle_first_bytes_are_covered_by_mask_triggers` test.
const MASK_TRIGGERS_A: (u8, u8, u8) = (b'.', b'-', b'g');
const MASK_TRIGGERS_B: (u8, u8, u8) = (b'G', b'i', b'I');
const MASK_TRIGGER_C: u8 = b'_';

const fn is_mask_trigger(b: u8) -> bool {
    matches!(b, b'.' | b'-' | b'g' | b'G' | b'i' | b'I' | b'_')
}

/// Single-pass, allocation-free replacement for the former
/// `token.to_ascii_lowercase()` + per-needle `contains` gate: bit `i`
/// is set iff `PROBES[i]`'s needle occurs in `bytes` under ASCII case
/// folding. Short tokens — the common case — take one bytewise pass;
/// long payloads use `memchr` SIMD scans to jump between candidate
/// start bytes, so a megabyte with no needle-opening byte costs three
/// vector sweeps and nothing else.
fn needle_mask(bytes: &[u8]) -> u64 {
    const ALL: u64 = (1_u64 << PROBES.len()) - 1;
    let mut mask = 0_u64;
    if bytes.len() <= 64 {
        for pos in 0..bytes.len() {
            if is_mask_trigger(bytes[pos]) {
                check_needles_at(bytes, pos, &mut mask);
                if mask == ALL {
                    break;
                }
            }
        }
        return mask;
    }
    let (a0, a1, a2) = MASK_TRIGGERS_A;
    for pos in memchr::memchr3_iter(a0, a1, a2, bytes) {
        check_needles_at(bytes, pos, &mut mask);
        if mask == ALL {
            return mask;
        }
    }
    let (b0, b1, b2) = MASK_TRIGGERS_B;
    for pos in memchr::memchr3_iter(b0, b1, b2, bytes) {
        check_needles_at(bytes, pos, &mut mask);
        if mask == ALL {
            return mask;
        }
    }
    for pos in memchr::memchr_iter(MASK_TRIGGER_C, bytes) {
        check_needles_at(bytes, pos, &mut mask);
    }
    mask
}

/// Test whether any needle starts at `bytes[pos]` and record it in
/// `mask`. Dispatches on the first byte — and, for the dot-needles, the
/// second byte, which narrows the candidates to a handful — so each
/// candidate position costs only a few slice comparisons. The
/// hard-coded `PROBES` indices are pinned by the
/// `check_needles_at_detects_each_needle_at_its_index` test.
fn check_needles_at(bytes: &[u8], pos: usize, mask: &mut u64) {
    let candidates: &[usize] = match bytes[pos].to_ascii_lowercase() {
        b'.' => {
            let Some(&second) = bytes.get(pos + 1) else {
                return;
            };
            match second.to_ascii_lowercase() {
                b's' => &[0],     // .ssh
                b'a' => &[1, 15], // .aws, .azure
                b'k' => &[3, 17], // .kube, .key
                b'd' => &[4, 34], // .docker, .doppler
                b'e' => &[6],     // .env
                b'n' => &[7, 11], // .npmrc, .netrc
                // .pypirc, .p12, .pfx, .password-store, .pgpass, .pem
                b'p' => &[8, 18, 19, 22, 25, 37],
                b't' => &[9, 27],  // .tfstate, .terraform.d
                b'g' => &[12, 13], // .git-credentials, .gnupg
                // .config/{gh,git,op,helm,netlify,stripe}, .credentials.json,
                // .codex, .cargo
                b'c' => &[14, 21, 28, 30, 31, 32, 23, 24, 26],
                b'v' => &[16, 35], // .vault-token, .vercel.cli
                b'o' => &[29],     // .op/config
                b'f' => &[33],     // .fly
                _ => return,
            }
        },
        b'g' => &[2],     // gcloud
        b'i' => &[5, 36], // id_, (L)ibrary/Preferences
        b'_' => &[20],    // _netrc
        b'-' => &[10],    // -----begin
        _ => return,
    };
    for &idx in candidates {
        let bit = 1_u64 << idx;
        if *mask & bit != 0 {
            continue;
        }
        let n = PROBES[idx].1.as_bytes();
        if bytes.len() - pos >= n.len() && bytes[pos..pos + n.len()].eq_ignore_ascii_case(n) {
            *mask |= bit;
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn kinds(s: &str) -> Vec<SensitiveKind> {
        classify(s).into_iter().map(|m| m.kind).collect()
    }

    #[test]
    fn classifies_ssh_dir() {
        assert!(kinds("~/.ssh/id_rsa").contains(&SensitiveKind::SshDir));
        assert!(kinds("$HOME/.ssh/").contains(&SensitiveKind::SshDir));
        assert!(kinds("/home/user/.ssh/config").contains(&SensitiveKind::SshDir));
        assert!(kinds("/root/.ssh/id_rsa").contains(&SensitiveKind::SshDir));
    }

    #[test]
    fn redundant_separators_do_not_hide_sensitive_paths() {
        for (token, kind) in [
            ("~/.config//gh/hosts.yml", SensitiveKind::GhHosts),
            ("~/.config/./gh/hosts.yml", SensitiveKind::GhHosts),
            ("~/.config/gcloud//credentials.db", SensitiveKind::GcloudDir),
            ("~/.kube//config", SensitiveKind::KubeConfig),
            ("~/.docker/./config.json", SensitiveKind::DockerConfig),
        ] {
            assert!(kinds(token).contains(&kind), "{token}");
            assert!(matches(token), "{token}");
        }
    }

    /// `matches` and `classify` both find `kind`, once.
    fn assert_one(token: &str, kind: SensitiveKind) {
        let found = kinds(token).into_iter().filter(|k| *k == kind).count();
        assert_eq!(found, 1, "{token}");
        assert!(matches(token), "{token}");
    }

    #[test]
    fn parent_dirs_do_not_hide_sensitive_paths() {
        for (token, kind) in [
            ("~/.kube/x/../config", SensitiveKind::KubeConfig),
            ("~/.kube/x/y/../../config", SensitiveKind::KubeConfig),
            ("~/.kube/x/.//../config", SensitiveKind::KubeConfig),
            ("/h/.kube/my dir/../config", SensitiveKind::KubeConfig),
            ("cat ~/.kube/x/../config a/../b", SensitiveKind::KubeConfig),
            ("/h/u/.docker/x/../config.json", SensitiveKind::DockerConfig),
            ("/h/u/.config/x/../gh/hosts.yml", SensitiveKind::GhHosts),
            ("~/.config/x/../gcloud/a.db", SensitiveKind::GcloudDir),
            // Dropped as text, but `.ssh` may be a symlink.
            ("~/.ssh/../x", SensitiveKind::SshDir),
            ("a/../.env", SensitiveKind::Dotenv),
        ] {
            assert_one(token, kind);
        }
        for token in [
            "~/.kube/x/../cache",
            "~/.kube/../config",
            "../config",
            "a/../b",
        ] {
            assert!(classify(token).is_empty(), "{token}");
            assert!(!matches(token), "{token}");
        }
    }

    #[test]
    fn percent_encoding_does_not_hide_sensitive_paths() {
        for (token, kind) in [
            ("file:///h/%2eenv", SensitiveKind::Dotenv),
            ("file:///h/%2Eenv", SensitiveKind::Dotenv),
            ("file:///h/.%65nv", SensitiveKind::Dotenv),
            ("file:///h/.en%76", SensitiveKind::Dotenv),
            ("file:///100%/%2eenv", SensitiveKind::Dotenv),
            ("file:///h/%FF/%2eenv", SensitiveKind::Dotenv),
            ("file:///h/.kube/x/%2e%2e/config", SensitiveKind::KubeConfig),
            ("file:///h/.kube%2F/config", SensitiveKind::KubeConfig),
            // A file name may really hold a `%`.
            (".env.%61", SensitiveKind::Dotenv),
        ] {
            assert_one(token, kind);
        }
        for token in ["%", "%2", "a%2", "100%env", "%2genv", "%252eenv", "+%H%M"] {
            assert!(classify(token).is_empty(), "{token}");
        }
        assert_eq!(percent_decoded("a%2"), Some("a%2".into()));
        assert_eq!(percent_decoded("%41%4a%zz%"), Some("AJ%zz%".into()));
        assert_eq!(percent_decoded("abc"), None);
    }

    #[test]
    fn characters_hfs_ignores_do_not_hide_sensitive_paths() {
        for (token, kind) in [
            (".e\u{200c}nv", SensitiveKind::Dotenv),
            (".env\u{feff}", SensitiveKind::Dotenv),
            ("~/.s\u{202e}sh/x", SensitiveKind::SshDir),
            ("id_\u{206f}rsa", SensitiveKind::PrivateKeyFile),
            ("file:///h/.e%E2%80%8Cnv", SensitiveKind::Dotenv),
        ] {
            assert_one(token, kind);
        }
        // Persian and emoji names use the same characters.
        for token in [
            "\u{645}\u{6cc}\u{200c}\u{62e}.txt",
            "\u{1f468}\u{200d}\u{1f469}.md",
        ] {
            assert!(classify(token).is_empty(), "{token}");
        }
    }

    #[test]
    fn classifies_names_with_a_suffix() {
        for (name, kind) in [
            (".env", SensitiveKind::Dotenv),
            (".envrc", SensitiveKind::Dotenv),
            (".env.local", SensitiveKind::Dotenv),
            ("id_rsa", SensitiveKind::PrivateKeyFile),
            ("id_ecdsa", SensitiveKind::PrivateKeyFile),
            (".npmrc", SensitiveKind::Npmrc),
            (".pypirc", SensitiveKind::Pypirc),
            (".netrc", SensitiveKind::Netrc),
            (".pgpass", SensitiveKind::ToolCredentials),
            ("~/.kube/config", SensitiveKind::KubeConfig),
            ("~/.docker/config.json", SensitiveKind::DockerConfig),
        ] {
            for suffix in ["", "_old", "2", ".bak", "-old", "~"] {
                assert_one(&format!("{name}{suffix}"), kind);
            }
        }
        for token in [
            "deploy_id_ed25519",
            "deploy_id_rsa_old",
            "deploy-id_rsa-2",
            "k/id_ecdsa_sk h:",
        ] {
            assert_one(token, SensitiveKind::PrivateKeyFile);
        }
        for token in [
            "src/id_ed25519_signer.rs",
            "tests/test_id_rsa_parser.py",
            "load_id_rsa.go",
            ".environment",
            ".npmrcs",
            ".kube/configs",
            "id_rsational",
            "valid_rsa",
            "myid_rsa",
        ] {
            assert!(classify(token).is_empty(), "{token}");
        }
    }

    #[test]
    fn classifies_aws_dir() {
        assert!(kinds("~/.aws/credentials").contains(&SensitiveKind::AwsDir));
        assert!(kinds("/home/user/.aws/credentials").contains(&SensitiveKind::AwsDir));
    }

    #[test]
    fn classifies_gcloud_dir() {
        assert!(
            kinds("~/.config/gcloud/application_default_credentials.json")
                .contains(&SensitiveKind::GcloudDir)
        );
    }

    #[test]
    fn classifies_kube_and_docker_config() {
        assert!(kinds("~/.kube/config").contains(&SensitiveKind::KubeConfig));
        assert!(kinds("~/.docker/config.json").contains(&SensitiveKind::DockerConfig));
        assert!(kinds("/home/alice/.kube/config").contains(&SensitiveKind::KubeConfig));
        assert!(kinds("/var/root/.docker/config.json").contains(&SensitiveKind::DockerConfig));
    }

    #[test]
    fn classifies_private_key_file() {
        // All four standard OpenSSH private-key filenames, including the
        // DSA form (`id_dsa`) that the alternation originally omitted.
        assert!(kinds("id_rsa").contains(&SensitiveKind::PrivateKeyFile));
        assert!(kinds("id_dsa").contains(&SensitiveKind::PrivateKeyFile));
        assert!(kinds("id_ecdsa").contains(&SensitiveKind::PrivateKeyFile));
        assert!(kinds("id_ed25519").contains(&SensitiveKind::PrivateKeyFile));
        assert!(kinds("~/.ssh/id_dsa").contains(&SensitiveKind::PrivateKeyFile));
        // Lookalikes that are not real key names must not classify.
        assert!(!kinds("id_dss").contains(&SensitiveKind::PrivateKeyFile));
        assert!(!kinds("id_rsational").contains(&SensitiveKind::PrivateKeyFile));
    }

    #[test]
    fn classifies_dotenv_variants() {
        assert!(kinds(".env").contains(&SensitiveKind::Dotenv));
        assert!(kinds(".env.production").contains(&SensitiveKind::Dotenv));
        assert!(kinds("/srv/app/.env").contains(&SensitiveKind::Dotenv));
    }

    #[test]
    fn classifies_case_variant_paths() {
        assert!(kinds(".ENV").contains(&SensitiveKind::Dotenv));
        assert!(kinds(".Env.PRODUCTION").contains(&SensitiveKind::Dotenv));
        assert!(kinds("~/.SSH/id_rsa").contains(&SensitiveKind::SshDir));
        assert!(kinds("~/.AWS/credentials").contains(&SensitiveKind::AwsDir));
        assert!(kinds("~/.Kube/config").contains(&SensitiveKind::KubeConfig));
        assert!(kinds(".NPMRC").contains(&SensitiveKind::Npmrc));
        assert!(kinds("ID_RSA").contains(&SensitiveKind::PrivateKeyFile));
    }

    #[test]
    fn classifies_dotenv_through_glob_anchor() {
        assert!(kinds("*.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("?.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("[abc].env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("a*.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("dir/*.env.local").contains(&SensitiveKind::Dotenv));
    }

    #[test]
    fn classifies_dotenv_through_brace_expansion_anchor() {
        assert!(kinds("{a,b}.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("{x,y,z}.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("{.env,.env.local}").contains(&SensitiveKind::Dotenv));
        assert!(kinds("prefix{a,b}.env").contains(&SensitiveKind::Dotenv));
        assert!(kinds("{app,web}.env.production").contains(&SensitiveKind::Dotenv));
    }

    #[test]
    fn classifies_dotenv_behind_curl_and_scp_file_references() {
        for token in [
            "@.env",
            "k@.env",
            "f=@.env",
            "f=<.env",
            "@.env.local",
            "host:.env",
        ] {
            assert!(
                kinds(token).contains(&SensitiveKind::Dotenv),
                "missed {token:?}"
            );
        }
        assert!(kinds("@.npmrc").contains(&SensitiveKind::Npmrc));
        assert!(kinds("--userconfig=.npmrc").contains(&SensitiveKind::Npmrc));
        assert!(kinds("@.pypirc").contains(&SensitiveKind::Pypirc));
        assert!(!kinds("user@example.com").contains(&SensitiveKind::Dotenv));
    }

    #[test]
    fn classifies_plaintext_credential_files() {
        for (token, kind) in [
            ("~/.netrc", SensitiveKind::Netrc),
            ("$HOME/.git-credentials", SensitiveKind::GitCredentials),
            (
                "/home/me/.gnupg/private-keys-v1.d/x.key",
                SensitiveKind::GnupgDir,
            ),
            ("~/.config/gh/hosts.yml", SensitiveKind::GhHosts),
            ("~/.azure/accessTokens.json", SensitiveKind::AzureDir),
            ("~/.vault-token", SensitiveKind::VaultToken),
            ("server.key", SensitiveKind::KeyFile),
            ("certs/cert.p12", SensitiveKind::P12File),
            ("x.PFX", SensitiveKind::PfxFile),
            ("privkey.pem", SensitiveKind::PemFile),
            ("certs/fullchain.PEM", SensitiveKind::PemFile),
            (".pem", SensitiveKind::PemFile),
            ("*.pem", SensitiveKind::PemFile),
            ("{a,b}.pem", SensitiveKind::PemFile),
            ("k@server-key.pem", SensitiveKind::PemFile),
            ("prod.pem.bak", SensitiveKind::PemFile),
            (".envrc", SensitiveKind::Dotenv),
            ("~/_netrc", SensitiveKind::Netrc),
            ("~/.config/git/credentials", SensitiveKind::GitCredentials),
            ("~/.password-store/x.gpg", SensitiveKind::PasswordStore),
        ] {
            assert!(kinds(token).contains(&kind), "{token:?} should be {kind:?}");
        }
    }

    #[test]
    fn classifies_tool_credential_files() {
        for path in [
            ".claude/.credentials.json",
            ".codex/auth.json",
            ".pgpass",
            ".cargo/credentials.toml",
            ".cargo/credentials",
            ".terraform.d/credentials.tfrc.json",
            ".config/op/config",
            ".op/config",
            ".config/helm/registry/config.json",
            "Library/Preferences/helm/registry/config.json",
            ".config/netlify/config.json",
            "Library/Preferences/netlify/config.json",
            ".config/stripe/config.toml",
            ".fly/config.yml",
            ".doppler/.doppler.yaml",
            ".local/share/com.vercel.cli/auth.json",
            "Library/Application Support/com.vercel.cli/auth.json",
        ] {
            for home in ["~", "$HOME", "/home/me"] {
                let token = format!("{home}/{path}");
                assert!(
                    kinds(&token).contains(&SensitiveKind::ToolCredentials),
                    "missed {token:?}"
                );
            }
        }
    }

    #[test]
    fn long_payloads_reach_every_needle() {
        // Past 64 bytes `needle_mask` switches to the `memchr` scans.
        let pad = "x".repeat(80);
        for (idx, (kind, needle, _)) in PROBES.iter().enumerate() {
            assert!(
                needle_mask(format!("{pad} {needle}").as_bytes()) & (1_u64 << idx) != 0,
                "long payload missed {kind:?} needle {needle:?}"
            );
        }
    }

    #[test]
    fn tool_credential_kinds_skip_neighbouring_files() {
        for token in [
            "~/.claude/settings.json",
            "~/.claude/CLAUDE.md",
            "~/.codex/config.toml",
            "~/.cargo/config.toml",
            "~/.cargo/registry/src/x/credentials.rs",
            "~/.terraform.d/plugin-cache/x",
            "~/.config/git/ignore",
            "~/.config/helm/repositories.yaml",
            "~/.config/stripe/other.toml",
            "~/Library/Preferences/com.apple.finder.plist",
            "fly.toml",
            "doppler.yaml",
            "src/auth.json",
            "docs/credentials.json",
            "my_netrc",
            "parse_netrc.py",
            "src/_netrc.py",
            "src/_netrc_parser.rs",
            "foo.op/config",
            "data.pgpass",
        ] {
            assert!(classify(token).is_empty(), "false positive on {token:?}");
        }
    }

    #[test]
    fn credential_file_kinds_skip_lookalikes() {
        for token in [
            "foo.keystore.md",
            "id.key.pub",
            "README.netrc.md.txt-not",
            "docs/azure.md",
            ".environment",
            "src/pem.rs",
            "item.pemmican",
        ] {
            let found = kinds(token);
            assert!(
                !found.iter().any(|k| matches!(
                    k,
                    SensitiveKind::KeyFile
                        | SensitiveKind::PemFile
                        | SensitiveKind::AzureDir
                        | SensitiveKind::Dotenv
                )),
                "false positive on {token:?}: {found:?}"
            );
        }
    }

    #[test]
    fn new_kind_tags_round_trip() {
        for kind in [
            SensitiveKind::Netrc,
            SensitiveKind::GitCredentials,
            SensitiveKind::GnupgDir,
            SensitiveKind::GhHosts,
            SensitiveKind::AzureDir,
            SensitiveKind::VaultToken,
            SensitiveKind::KeyFile,
            SensitiveKind::P12File,
            SensitiveKind::PfxFile,
            SensitiveKind::PemFile,
            SensitiveKind::PasswordStore,
            SensitiveKind::ToolCredentials,
        ] {
            assert_eq!(SensitiveKind::parse(kind.as_str()), Some(kind));
            assert!(!kind.applies_to_content());
        }
    }

    #[test]
    fn does_not_misclassify_dotenv_lookalikes() {
        // No leading anchor character: not a path token.
        assert!(!kinds("envfile").contains(&SensitiveKind::Dotenv));
        assert!(!kinds("data.env").contains(&SensitiveKind::Dotenv));
        assert!(!kinds("benvironment").contains(&SensitiveKind::Dotenv));
    }

    #[test]
    fn pem_blob_remains_case_sensitive() {
        // RFC 7468 requires uppercase headers; lowercase must not match.
        assert!(!kinds("-----begin rsa private key-----").contains(&SensitiveKind::PemBlob));
    }

    #[test]
    fn classifies_npmrc_pypirc_tfstate() {
        // Real credential files live at a path boundary; each of these
        // must classify.
        for token in [".npmrc", "~/.npmrc", "/home/user/.npmrc", "$HOME/.npmrc"] {
            assert!(
                kinds(token).contains(&SensitiveKind::Npmrc),
                "missed {token:?}"
            );
        }
        for token in [".pypirc", "~/.pypirc", "/root/.pypirc", "${HOME}/.pypirc"] {
            assert!(
                kinds(token).contains(&SensitiveKind::Pypirc),
                "missed {token:?}"
            );
        }
        assert!(kinds("infra/main.tfstate").contains(&SensitiveKind::Tfstate));
    }

    #[test]
    fn does_not_misclassify_npmrc_pypirc_lookalikes() {
        // `.` preceded by a word char is not a path boundary, so these
        // lookalikes must not classify (the previous unanchored probe
        // wrongly matched `data.npmrc`).
        assert!(!kinds("data.npmrc").contains(&SensitiveKind::Npmrc));
        assert!(!kinds("xpypirc").contains(&SensitiveKind::Pypirc));
        assert!(!kinds("npmrc").contains(&SensitiveKind::Npmrc));
    }

    #[test]
    fn classifies_pem_blob() {
        // The type label is optional: bare PKCS#8 is the most common
        // modern form and used to slip past the classifier while the
        // audit redactor (which required no label) caught it — the
        // divergence that having two patterns produced.
        for header in [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            assert!(
                kinds(header).contains(&SensitiveKind::PemBlob),
                "PEM header should classify: {header:?}"
            );
        }
    }

    #[test]
    fn classify_returns_empty_for_safe_input() {
        assert_eq!(classify("ls -la").len(), 0);
        assert_eq!(classify("https://example.com/data.json").len(), 0);
    }

    #[test]
    fn needle_first_bytes_are_covered_by_mask_triggers() {
        // `needle_mask` only inspects positions found by the
        // `memchr` trigger scans. A needle whose first byte (in either
        // ASCII case) is missing from the trigger set would silently
        // never gate its probe on.
        let (a0, a1, a2) = MASK_TRIGGERS_A;
        let (b0, b1, b2) = MASK_TRIGGERS_B;
        let triggers = [a0, a1, a2, b0, b1, b2, MASK_TRIGGER_C];
        for (kind, needle, _) in PROBES {
            let first = needle.as_bytes()[0];
            for b in [first.to_ascii_lowercase(), first.to_ascii_uppercase()] {
                assert!(
                    triggers.contains(&b),
                    "trigger set misses {b:?} for {kind:?} needle {needle:?}"
                );
            }
        }
    }

    #[test]
    fn check_needles_at_detects_each_needle_at_its_index() {
        // `check_needles_at` dispatches to hard-coded `PROBES` indices;
        // reordering `PROBES` without updating the dispatch table would
        // silently drop needles. Feed each needle (both ASCII cases) at
        // position 0 and require its own bit to light up.
        for (idx, (kind, needle, _)) in PROBES.iter().enumerate() {
            for cased in [needle.to_ascii_lowercase(), needle.to_ascii_uppercase()] {
                let mut mask = 0_u64;
                check_needles_at(cased.as_bytes(), 0, &mut mask);
                assert_eq!(
                    mask,
                    1_u64 << idx,
                    "dispatch missed {kind:?} needle {cased:?} (idx {idx})"
                );
            }
        }
    }

    #[test]
    fn classify_into_appends_without_clearing() {
        let mut out = classify("~/.ssh/id_rsa");
        let before = out.len();
        assert!(before >= 2);
        classify_into(".env", &mut out);
        assert_eq!(out.len(), before + 1);
        assert_eq!(out[before].kind, SensitiveKind::Dotenv);
    }

    #[test]
    fn match_records_raw_substring() {
        let m = classify("/tmp/.env.production").into_iter().next().unwrap();
        assert_eq!(m.kind, SensitiveKind::Dotenv);
        assert!(m.raw.contains(".env"));
    }

    #[test]
    fn multiple_kinds_can_match_one_token() {
        let ms = classify("~/.ssh/id_rsa");
        assert!(ms.iter().any(|m| m.kind == SensitiveKind::SshDir));
        assert!(ms.iter().any(|m| m.kind == SensitiveKind::PrivateKeyFile));
    }

    #[test]
    fn applies_to_content_is_true_only_for_pem_blob() {
        // Pins the content lane's kind set: adding a PROBES variant
        // forces a deliberate decision about whether it is data-bearing.
        for (kind, _, _) in PROBES {
            assert_eq!(
                kind.applies_to_content(),
                *kind == SensitiveKind::PemBlob,
                "unexpected content applicability for {kind:?}",
            );
        }
    }

    #[test]
    fn classify_content_into_drops_path_mention_kinds() {
        let mut out = Vec::new();
        classify_content_into(
            "Put creds in ~/.aws/credentials, never commit \
             arn:aws:s3:::bucket/terraform.tfstate, .env, or ~/.ssh/id_rsa",
            &mut out,
        );
        assert!(out.is_empty(), "got {out:?}");
    }

    #[test]
    fn classify_content_into_keeps_pem_blob() {
        let mut out = Vec::new();
        classify_content_into(
            "-----BEGIN RSA PRIVATE KEY-----\nX\n-----END RSA PRIVATE KEY-----",
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, SensitiveKind::PemBlob);
    }

    use crate::testing::proptest::sensitive_kind;
    use proptest::prelude::*;

    proptest! {
        // classify never panics on arbitrary printable ASCII.
        #[test]
        // Homoglyph substitution on a needle letter must classify like ASCII.
        #[test]
        fn pbt_homoglyph_needle_classifies_like_ascii(
            (token, needle) in crate::testing::proptest::homoglyph_substituted_needle(),
        ) {
            let ascii_kinds = kinds(&needle);
            let homoglyph_kinds = kinds(&token);
            prop_assert_eq!(homoglyph_kinds, ascii_kinds);
        }

        // Non-table non-ASCII must not invent a credential classification.
        #[test]
        fn pbt_non_table_non_ascii_preserves_classify(
            token in crate::testing::proptest::non_table_non_ascii_token(),
        ) {
            prop_assert!(classify(&token).is_empty(), "false positive on {token:?}");
        }



        fn pbt_classify_never_panics(s in "[ -~]{0,80}") {
            let _ = classify(&s);
        }

        // The needle prefilter must never change behaviour: running the
        // probe regexes without any gating yields exactly the same
        // matches as `classify`. Guards the per-probe needles against
        // drifting out of sync with their regex literals.
        #[test]
        fn pbt_classify_matches_ungated_probes(s in "[ -~]{0,80}") {
            static UNGATED: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
                PROBES.iter().map(|(_, _, pat)| build(pat)).collect()
            });
            let mut reference = Vec::new();
            for ((kind, _, _), re) in PROBES.iter().zip(UNGATED.iter()) {
                for m in re.find_iter(&s) {
                    reference.push(SensitivePath {
                        kind: *kind,
                        raw: m.as_str().to_string(),
                    });
                }
            }
            prop_assert_eq!(classify(&s), reference);
        }

        // The content lane is exactly `classify` filtered down to the
        // data-bearing kinds — same matches, same order, nothing else.
        // Keeps `classify_content_into` honest against the needle gate
        // and kills mutations of `applies_to_content`.
        #[test]
        fn pbt_classify_content_into_equals_filtered_classify(s in "[ -~]{0,80}") {
            let mut content = Vec::new();
            classify_content_into(&s, &mut content);
            let reference: Vec<SensitivePath> = classify(&s)
                .into_iter()
                .filter(|m| m.kind.applies_to_content())
                .collect();
            prop_assert_eq!(content, reference);
        }

        // SensitiveKind::as_str is total and parse round-trips for every
        // variant.
        #[test]
        fn pbt_kind_round_trips(k in sensitive_kind()) {
            prop_assert_eq!(SensitiveKind::parse(k.as_str()), Some(k));
        }

        // For every match the parser produces, the recorded `raw`
        // substring really does appear inside the input string.
        #[test]
        fn pbt_match_raw_is_substring(s in "[ -~]{0,80}") {
            for m in classify(&s) {
                prop_assert!(s.contains(&m.raw), "raw {:?} not substring of {:?}", m.raw, s);
            }
        }

        // Plain alphanumeric tokens (no slashes/dots/tilde) cannot match
        // any sensitive shape.
        #[test]
        fn pbt_plain_alphanumeric_never_classifies(s in "[A-Za-z0-9]{0,40}") {
            prop_assert!(classify(&s).is_empty());
        }

        // Brace-expansion argv tokens must always classify as Dotenv.
        #[test]
        fn pbt_brace_dotenv_tokens_always_classify(token in crate::testing::proptest::dotenv_brace_token()) {
            let kinds: Vec<_> = classify(&token).into_iter().map(|m| m.kind).collect();
            prop_assert!(
                kinds.contains(&SensitiveKind::Dotenv),
                "expected Dotenv for {token:?}, got {kinds:?}",
            );
        }

        // Every B2-anchored dotenv literal is a hit for the yes/no lane
        // too, so Bash-side rules see what the typed view sees.
        #[test]
        fn pbt_anchored_dotenv_literals_match(
            token in crate::testing::proptest::dotenv_anchored_literal_token(),
        ) {
            prop_assert!(matches(&token), "matches missed {token:?}");
        }

        // `matches` is the short-circuiting twin of `classify`; the two
        // lanes share PROBES, and these pin that they stay in step over
        // arbitrary ASCII, credential-shaped tokens, and homoglyph
        // substitutions alike.
        #[test]
        fn pbt_matches_agrees_with_classify(s in "[ -~]{0,80}") {
            prop_assert_eq!(matches(&s), !classify(&s).is_empty(), "diverged on {:?}", s);
        }

        #[test]
        fn pbt_matches_agrees_with_classify_on_secret_shapes(
            s in crate::testing::proptest::sensitive_shaped_token(),
        ) {
            prop_assert_eq!(matches(&s), !classify(&s).is_empty(), "diverged on {:?}", s);
        }

        #[test]
        fn pbt_matches_agrees_with_classify_on_homoglyphs(
            (token, _needle) in crate::testing::proptest::homoglyph_substituted_needle(),
        ) {
            prop_assert_eq!(matches(&token), !classify(&token).is_empty());
        }

        // Negative space: lookalikes without anchors must stay clean.
        #[test]
        fn pbt_dotenv_false_positives_never_classify(
            token in crate::testing::proptest::dotenv_false_positive_token(),
        ) {
            prop_assert!(
                classify(&token).iter().all(|m| m.kind != SensitiveKind::Dotenv),
                "false positive Dotenv for {token:?}: {:?}",
                classify(&token),
            );
        }

        // Every standard OpenSSH private-key filename classifies as
        // PrivateKeyFile under any representative path prefix. Pins the
        // `id_dsa` hole shut across the full key family.
        #[test]
        fn pbt_ssh_key_family_always_classifies(
            key in "id_(rsa|dsa|ecdsa|ed25519)",
            prefix in "(|~/\\.ssh/|\\$HOME/\\.ssh/|/home/user/\\.ssh/|/root/\\.ssh/)",
        ) {
            let s = format!("{prefix}{key}");
            let kinds: Vec<_> = classify(&s).into_iter().map(|m| m.kind).collect();
            prop_assert!(
                kinds.contains(&SensitiveKind::PrivateKeyFile),
                "expected PrivateKeyFile from {s:?}, got {kinds:?}",
            );
        }

                // SSH-dir samples always classify as SshDir.
        #[test]
        fn pbt_ssh_dir_always_classifies(tail in "[a-zA-Z0-9_./-]{0,16}") {
            for prefix in ["~", "$HOME", "${HOME}"] {
                let s = format!("{prefix}/.ssh/{tail}");
                let kinds: Vec<_> = classify(&s).into_iter().map(|m| m.kind).collect();
                prop_assert!(
                    kinds.contains(&SensitiveKind::SshDir),
                    "expected SshDir from {s:?}, got {kinds:?}",
                );
            }
        }
    }
}
