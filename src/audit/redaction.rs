//! Strict redaction for audit log entries.
//!
//! The categories are documented in the "Redaction" section of
//! `docs/design/audit.md`.
//!
//! All replacements emit the literal `***`. The redactor is intentionally
//! conservative: false positives are preferable to leaking a credential
//! into an audit file. It runs on already-extracted command strings,
//! never on raw structured input.

#![expect(
    clippy::expect_used,
    reason = "static regex literals validated by tests"
)]

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::shell_value::{Lead, mask_ranges, operand_ranges, value_ranges};

const PLACEHOLDER: &str = "***";

/// Names that hold a secret, for assignments, JSON pairs and headers.
/// The second group only counts at the end of a name, so `SSH_AUTH_SOCK`,
/// `GIT_AUTHOR_NAME` and `PWD` keep their values. `(?i-u:…)` folds ASCII
/// case without the optional `unicode-case` feature.
const SECRET_NAME: &str = r"(?i-u:(?:token|key|secret|password|passwd|passphrase|credential|private)[A-Za-z0-9_]*|(?:pass|_pwd|_pw|auth|authorization|cookie))";

static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\b[A-Za-z0-9_]*{SECRET_NAME}(?:\]|\[[^\]\s]*\])?[ \t]*\+?=[ \t]*){VALUE}"
    ))
    .expect("static sensitive-key regex compiles")
});

/// `TOKEN=$(echo VALUE | base64)`. Other commands in a value stay readable.
static ECHOED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"\b[A-Za-z0-9_]*{SECRET_NAME}\+?=["']?(?:\$\(|`)\s*(?:echo|printf)\s"#
    ))
    .expect("echoed secret")
});

/// `read TOKEN <<< VALUE`.
static READ_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\bread\s{ARG}*?{SECRET_NAME}\s*<<<\s*){VALUE}"
    ))
    .expect("read secret")
});

/// The signature of a presigned URL.
static URL_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>[?&](?i-u:x-amz-|x-goog-)?(?i-u:sig|signature)=){VALUE}"
    ))
    .expect("url signature")
});

/// A header in quotes, up to its value: `-H "Authorization: Bearer `. The
/// value may go on behind the closing quote. [`HEADER`] takes what is not a
/// shell word.
static QUOTED_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>['"](?P<key>(?:[A-Za-z.]+=)?[A-Za-z0-9_.-]*{SECRET_NAME}[ \t]*:[ \t]*(?i-u:(?:bearer|basic|token|digest|negotiate)[ \t]+)?))"#
    ))
    .expect("quoted header")
});
/// `-H X-Api-Key:VALUE`.
static HEADER_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>(?:-H|--header)[\s=]*[A-Za-z0-9_.-]*{SECRET_NAME}:){VALUE}"
    ))
    .expect("header option")
});

/// `Authorization: Bearer VALUE`, `X-Api-Key: VALUE`, and the same shape
/// in a YAML body. `Authorization` and `Cookie` count anywhere; the other
/// names also appear in prose, so they need a quote, a `=`, `-H` or the
/// start of a line in front. A quoted value runs to the closing quote. An
/// unquoted one stops at a separator followed by a space, so that
/// `echo Cookie: x; rm …` keeps the command behind it in the log.
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    let name = format!("[A-Za-z0-9_.-]*{SECRET_NAME}");
    let scheme = r"(?i-u:(?:bearer|basic|token|digest|negotiate)[ \t]+)?";
    let sep = format!(r"[ \t]*:[ \t]*{scheme}");
    let arms = [
        format!(r"(?P<sq>'(?:[A-Za-z.]+=)?{name}{sep})[^'\n]+"),
        format!(r#"(?P<dq>"(?:[A-Za-z.]+=)?{name}{sep})(?:\\.|[^"\\\n])+"#),
        format!(
            r#"(?P<line>^[ \t]*(?:-[ \t]+)?{name}{sep})(?:"(?:\\.|[^"\\\n])*"|'[^'\n]*'|[^\n;|&]|[;|&]+[^\s;|&])+"#
        ),
        // `{'Authorization': 'Bearer VALUE'}`
        format!(
            r#"(?P<pair>(?i-u:authorization|cookie)\\?['"]?[ \t]*:[ \t]*\\?['"`]{scheme})[^'"`\n]+"#
        ),
        format!(r#"(?P<bare>(?i-u:authorization|cookie){sep})(?:[^'"\n;|&]|[;|&]+[^\s'";|&])+"#),
    ];
    Regex::new(&format!("(?m){}", arms.join("|"))).expect("header")
});

static GH_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9][A-Za-z0-9_]{9,}").expect("gh token")
});

// GitHub fine-grained PAT — `github_pat_<22 alnum>_<59 alnum>`.
// Keep the format strict (matches AWS_AKID's fixed-length style) so the
// regex engine cannot wander into long alphanumeric strings; future GitHub
// formats falling outside this shape are caught by the SENSITIVE_KEY net
// when surfaced through env assignments.
static GH_FINE_GRAINED_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}[A-Za-z0-9_]*")
        .expect("gh fine-grained pat")
});

// Slack — `xoxb-` and its siblings, or `xapp-`, followed by a
// dash-and-alnum payload.
static SLACK_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9_-]{10,}").expect("slack token")
});

// Stripe — `(sk|pk|rk)_(live|test)_…` API keys plus webhook signing
// secret `whsec_…`. Underscore-separated, so the prefix never collides
// with the dash-style OPENAI_KEY (`sk-…`).
static STRIPE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:sk|pk|rk)_(?:live|test)|whsec)_[A-Za-z0-9][A-Za-z0-9_]{15,}")
        .expect("stripe key")
});

static OPENAI_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}").expect("openai key"));

const AWS_ID_NEEDLES: &[&str] = &["AKIA", "ASIA", "ABIA", "ACCA"];
static AWS_AKID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}[0-9A-Za-z_]*").expect("aws akid")
});

/// Vendor tokens known by a fixed prefix. A prefix added to the regex
/// needs its literal here too, or the gate skips it.
const VENDOR_NEEDLES: &[&str] = &[
    "glpat-",
    "GOCSPX-",
    "SG.",
    "hf_",
    "dapi",
    "ATATT3",
    "dp.",
    "lin_api_",
    "shp",
    ":AA",
    "AGE-SECRET-KEY-1",
    "pypi-AgE",
    "dckr_",
    "ya29.",
    "dop_v1_",
    "0x",
];
static VENDOR_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    let shapes = [
        r"glpat-[A-Za-z0-9_.-]{20,}",
        r"GOCSPX-[A-Za-z0-9_-]{20,}",
        r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"hf_[A-Za-z0-9]{20,}",
        r"dapi[0-9a-f]{32}(?:-[0-9]+)?",
        r"ATATT3[A-Za-z0-9_=-]{20,}",
        r"dp\.[a-z]{2,5}\.[A-Za-z0-9_.-]{20,}",
        r"lin_api_[A-Za-z0-9]{20,}",
        r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}",
        // Telegram. Its API puts the token right behind `/bot`.
        r"(?:bot)?[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}",
        r"AGE-SECRET-KEY-1[0-9A-Z]{20,}",
        r"pypi-AgE[A-Za-z0-9_-]{13,}",
        r"dckr_[a-z]{3}_[A-Za-z0-9_-]{20,}",
        r"ya29\.[A-Za-z0-9_-]{20,}",
        r"dop_v1_[0-9a-f]{64}",
        // Ethereum private key. Transaction hashes look the same.
        r"0x[0-9a-fA-F]{64}\b",
    ];
    Regex::new(&format!(r"\b(?:{})", shapes.join("|"))).expect("vendor token")
});

/// A Slack webhook URL is itself the credential.
static SLACK_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<keep>hooks\.slack\.com/[a-z]+/)[^\s'";|&)]+"#).expect("slack webhook")
});

static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").expect("jwt")
});

// JSON-style sensitive `"key": "value"` pairs — same keyword set as
// SENSITIVE_KEY. Catches GCP service account JSON (`"private_key"`), OAuth
// (`"client_secret"`, `"refresh_token"`), and Firebase admin keys without
// needing one regex per provider.
static JSON_SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>"[A-Za-z0-9_]*{SECRET_NAME}\\*"\s*:\s*(?P<escape>\\*)")"#
    ))
    .expect("json sensitive key regex compiles")
});

/// End of the JSON string that starts at `from`. Each shell level around the
/// JSON escapes its quotes once more, so the closing quote has as many
/// backslashes as the opening one, plus whole escapes of the value.
fn json_string_end(text: &str, from: usize, escape: usize) -> usize {
    let bytes = text.as_bytes();
    // `'{"password":"'SECRET'"}'` and `"'"$VAR"'"`.
    let spliced = escape == 0 && bytes.get(from) == Some(&b'\'');
    let mut backslashes = 0;
    for (i, c) in bytes.iter().enumerate().skip(from) {
        match c {
            b'\\' => backslashes += 1,
            b'"' if spliced && (i < from + 2 || bytes[i - 1] != b'\'') => backslashes = 0,
            b'"' if backslashes >= escape
                && (backslashes - escape).is_multiple_of(2 * (escape + 1)) =>
            {
                return i - escape;
            },
            _ => backslashes = 0,
        }
    }
    text.len()
}

// npm automation / publish token — `npm_` + 36 alnum.
static NPM_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bnpm_[A-Za-z0-9]{36}[A-Za-z0-9_]*").expect("npm token"));

// Google API key — `AIza` + 35 of `[0-9A-Za-z_-]`. No trailing `\b`:
// the key may end in `-`.
static GOOGLE_API_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bAIza[0-9A-Za-z_-]{35}(?P<tail>[^0-9A-Za-z_-]|$)").expect("google api key")
});

/// First character of a value. [`value_ranges`] finds where it ends.
const VALUE: &str = r"[^\s;|&]";

/// A [`VALUE`] that is not itself a long option, for options that may
/// stand without a value (`--use-auth --password VALUE`).
const OPERAND: &str = r"(?:-?[^\s;|&-])";

/// Blanks between two words of a command, with `\`-newline continuations.
const BLANK: &str = r"(?:[ \t]|\\\r?\n)+";

// Long options that take a credential as their next word. The `=` form
// is already covered by SENSITIVE_KEY. `--password-stdin` and friends
// do not match: the option must be followed by whitespace.
static SECRET_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>(?:^|[\s'"])(?P<flag>--(?:[a-z0-9-]*-)?(?:password|passwd|pass|pwd|token|secret|api-?key|access-key|secret-key|private-key|passphrase|auth|bearer))['"]?{BLANK}){OPERAND}"#
    ))
    .expect("secret flag")
});

/// One character, escape or quoted string of a simple command. Quoted
/// separators and `\`-newline continuations stay inside the command; a
/// quote that never closes counts as a plain character.
const ARG: &str = r#"(?:\\[\s\S]|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^;|&\n])"#;

/// One simple command: from a head word up to the next separator.
fn command_segment(heads: &str) -> Regex {
    Regex::new(&format!(r"\b(?:{heads})\b{ARG}*")).expect("command segment")
}

// Commands that take a credential in a short option or as an operand.
// The first match in each command is masked.
const COMMAND_NEEDLES: &[&str] = &[
    "sshpass",
    "redis-cli",
    "mongo",
    "zip",
    "7z",
    "ldap",
    "az",
    "gh",
    "vault",
    "twine",
    "openssl",
    "cargo",
    "mc",
];
static COMMAND_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    let leads = [
        r#"(?:sshpass|mongo[a-z]*|7z[a-z]?|twine)\b{ARG}*?\s['"]?-p"#,
        r#"az\s+login\b{ARG}*?\s['"]?-p"#,
        r#"redis-cli\b{ARG}*?\s['"]?-a"#,
        r#"(?:un)?zip\b{ARG}*?\s['"]?-P"#,
        r#"ldap[a-z]+\b{ARG}*?\s['"]?-w"#,
        r#"gh\s+secret\s+set\b{ARG}*?\s['"]?(?:-b|--body)"#,
        r"openssl\s+enc\b{ARG}*?\s-[kK]{BLANK}",
        r"vault\s+login(?:{BLANK}-[^\s;|&]+)*{BLANK}",
        r"cargo\s+login(?:{BLANK}--registry{BLANK}[^\s;|&]+|{BLANK}-[^\s;|&]+)*{BLANK}",
        // `mc alias set NAME URL ACCESS_KEY VALUE`
        r"mc\s+alias\s+set(?:{BLANK}[^\s;|&]+){3}{BLANK}",
    ]
    .join("|")
    .replace("{ARG}", ARG)
    .replace("{BLANK}", BLANK);
    Regex::new(&format!(r"(?P<keep>\b(?:{leads})(?:{BLANK}|=)?){OPERAND}")).expect("command secret")
});

// `openssl … -pass pass:VALUE`, also `-passin` / `-passout`.
static OPENSSL_PASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?P<keep>\bpass:){VALUE}")).expect("openssl pass"));

// `htpasswd -b [file] user VALUE`: which operand is the password depends
// on the other flags, so every word after the `-b` cluster goes.
static HTPASSWD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\bhtpasswd\b{ARG}*?\s-[A-Za-z]*b[A-Za-z]*\s+){ARG}+"
    ))
    .expect("htpasswd")
});

/// Commands that read a credential from stdin.
const STDIN_READER: &str = r"(?:\bchpasswd\b|--password-stdin\b|--with-token\b|--stdin\b|\bsudo\s+(?:-\S+\s+)*-[A-Za-z]*S\b)";

// `echo VALUE | docker login --password-stdin`.
static PIPED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\b(?:echo|printf)\s+){ARG}+(?P<reader>\|{ARG}*?{STDIN_READER})"
    ))
    .expect("piped secret")
});

// `chpasswd <<< VALUE`.
static HERE_STRING_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?P<keep>{STDIN_READER}{ARG}*?<<<\s*){VALUE}"))
        .expect("here-string secret")
});

// `mysql` family: `-pVALUE` (attached) is the password. A bare `-p`
// prompts and is left alone.
static MYSQL_SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| command_segment(r"mysql[a-z]*|mariadb[a-z-]*"));
static MYSQL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r#"(?P<keep>\s['"]?-p){VALUE}"#)).expect("mysql password")
});

/// Short curl options without a value, which may stand in front of another
/// one (`-su user:VALUE`).
const CURL_SWITCHES: &str = "[#0-46aBfgGiIjJklLMnNOpqRsSvVZ]*";

/// The start of a word up to the first `:`.
const TO_COLON: &str = r#"(?:'[^':]*'|"[^":]*"|\\.|[^\s:;|&'"\\])*(?:'[^':]*|"[^":]*)?:"#;

// `curl -u user:pass` / `--user` / `--proxy-user` / `-U` / `--cert
// file:pass`: mask the part after the first colon.
static CURL_SEGMENT: LazyLock<Regex> = LazyLock::new(|| command_segment("curl"));
static CURL_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>\s['"]?(?:-{CURL_SWITCHES}[uUE]|--user|--proxy-user|--cert|--proxy-cert)(?:{BLANK}|=)?{TO_COLON}){VALUE}"#
    ))
    .expect("curl user")
});
// `curl -b name=VALUE`. Without a `=` the operand is a cookie file.
static CURL_COOKIE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>\s(?:-{CURL_SWITCHES}b|--cookie)(?:{BLANK}|=)?)(?:'[^'=]*=|"[^"=]*=|[^\s;|&='"]+=)"#
    ))
    .expect("curl cookie")
});

// `smbclient -U user%VALUE`.
static SMB_SEGMENT: LazyLock<Regex> = LazyLock::new(|| command_segment("smb[a-z]+|rpcclient"));
static SMB_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\s(?:-U|--user)(?:{BLANK}|=)?[^\s%;|&]*%){VALUE}"
    ))
    .expect("smb user")
});

// `heroku config:set NAME=VALUE`, `fly secrets set NAME=VALUE` and `kubectl
// create secret … --from-literal=NAME=VALUE`: the value is a secret whatever
// its name.
static SECRET_STORE_SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| command_segment(r"heroku\s+config:set|fly(?:ctl)?\s+secrets\s+set"));
static SECRET_STORE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>\s['"]?[A-Za-z_][A-Za-z0-9_]*=){VALUE}"#
    ))
    .expect("secret store value")
});
static KUBECTL_SEGMENT: LazyLock<Regex> = LazyLock::new(|| command_segment(r"create\s+secret"));
static KUBECTL_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?P<keep>--from-literal(?:{BLANK}|=)['"]?[^\s=]+=){VALUE}"#
    ))
    .expect("kubectl literal")
});

// Registry logins: `docker login -p VALUE` / `-pVALUE` / `-p=VALUE`.
static LOGIN_SEGMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"\b(?:docker|podman|nerdctl|finch|buildah|skopeo|helm|oras)\b{ARG}*?\blogin\b{ARG}*"
    ))
    .expect("login segment")
});
static LOGIN_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r#"(?P<keep>\s['"]?-p(?:{BLANK}|=)?){VALUE}"#)).expect("login password")
});

// `npm config set //registry/:_authToken VALUE`, `aws configure set
// aws_secret_access_key VALUE` and other forms whose key names a secret.
static CONFIG_SET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<keep>\bconfig(?:ure)?\s+set\s(?:{ARG}*?\s)?[^\s=]*(?i-u:token|auth|pass|secret|key)[^\s=]*{BLANK}){VALUE}"
    ))
    .expect("config set")
});

/// The value behind the `keep` group of a match.
fn lead(caps: &regex::Captures) -> Option<Lead> {
    let value = caps.name("keep")?.end();
    let key = caps.name("key").map_or(value, |key| key.start());
    Some(Lead { key, value })
}

/// Mask the value behind every match of `pattern`.
fn redact_values(text: &str, pattern: &Regex) -> String {
    let leads: Vec<Lead> = pattern
        .captures_iter(text)
        .filter_map(|c| lead(&c))
        .collect();
    mask_ranges(text, value_ranges(text, &leads), PLACEHOLDER)
}

/// [`redact_values`], for matches inside a match of `segment`.
fn redact_within(text: &str, segment: &Regex, pattern: &Regex) -> String {
    let leads: Vec<Lead> = segment
        .find_iter(text)
        .flat_map(|seg| {
            pattern
                .captures_iter(seg.as_str())
                .filter_map(|c| lead(&c))
                .map(move |l| Lead {
                    key: l.key + seg.start(),
                    value: l.value + seg.start(),
                })
        })
        .collect();
    mask_ranges(text, value_ranges(text, &leads), PLACEHOLDER)
}

fn redact_json(text: &str) -> String {
    let mut ranges = Vec::new();
    for caps in JSON_SENSITIVE_KEY.captures_iter(text) {
        let Some(value) = lead(&caps).map(|l| l.value) else {
            continue;
        };
        if ranges
            .last()
            .is_none_or(|last: &Range<usize>| last.end <= value)
        {
            ranges.push(value..json_string_end(text, value, caps["escape"].len()));
        }
    }
    mask_ranges(text, ranges, PLACEHOLDER)
}

/// Mask `scheme://user:VALUE@`. The password is cut out of the whole word, so
/// it may hold quotes and escaped blanks; what has no `@` is not a password.
fn redact_url_password(text: &str) -> String {
    let leads: Vec<Lead> = URL_USER
        .find_iter(text)
        .map(|m| Lead::at(m.end()))
        .collect();
    let mut ranges = value_ranges(text, &leads);
    // Start of a part that holds an `@`, for a word like `'u:a'\''b@h'`
    // whose parts only have a closing quote between them.
    let mut host_part = None;
    for range in ranges.iter_mut().rev() {
        let word = &text[range.clone()];
        if let Some(first) = word.find('@') {
            // `p@ss@host`: the host starts behind the last `@`.
            let host = word[first..].find('/').map_or(word.len(), |n| first + n);
            host_part = Some(range.start);
            range.end = range.start + word[..host].rfind('@').unwrap_or(first);
        } else if host_part.is_some_and(|next| next <= range.end + 1) {
            host_part = Some(range.start);
        } else {
            range.end = range.start;
        }
    }
    ranges.retain(|range| range.start < range.end);
    mask_ranges(text, ranges, PLACEHOLDER)
}

static BASIC_AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)(?P<user>[^:/@\s]*):(?P<pass>[^@\s]+)@")
        .expect("basic auth")
});
static URL_USER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]*:").expect("url user"));
// `https://TOKEN@host`, `https://TOKEN:@host` and GitHub's
// `https://TOKEN:x-oauth-basic@host`. Other schemes (`ssh://git@host`)
// carry a plain user name there.
static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<scheme>\bhttps?://)[^:/?#@\s'"]+(?::(?:x-oauth-basic)?)?@"#)
        .expect("url userinfo")
});

/// Header lines and base64 behind a BEGIN line whose END line is missing. A
/// lone BEGIN line (`grep "-----BEGIN …"`) is not a key.
const CUT_OFF_BLOCK: &str = r#"(?:[\s\\]*(?:[A-Za-z-]+: [^\n'"]*|[A-Za-z0-9+/=_-]+))+"#;

/// Whole PEM private-key block, built from the same header / footer
/// fragments the sensitive classifier probes with
/// (`crate::facts::sensitive`), so "what counts as a private key block"
/// has one definition across detection and redaction.
static PEM_BLOB: LazyLock<Regex> = LazyLock::new(|| {
    use crate::facts::sensitive::{PEM_PRIVATE_KEY_BEGIN, PEM_PRIVATE_KEY_END};
    Regex::new(&format!(
        "{PEM_PRIVATE_KEY_BEGIN}(?:[\\s\\S]*?{PEM_PRIVATE_KEY_END}|{CUT_OFF_BLOCK})"
    ))
    .expect("pem blob")
});
// `gpg --armor --export-secret-keys`. The sensitive classifier does not
// know this header, so it stays out of the shared fragments.
static PGP_BLOB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----(?:[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----|{CUT_OFF_BLOCK})"
    ))
    .expect("pgp blob")
});

/// Every [`SECRET_NAME`] contains one of these, lowercased.
const KEYWORD_NEEDLES: &[&str] = &[
    "token",
    "key",
    "secret",
    "pass",
    "credential",
    "private",
    "_pw",
    "auth",
    "cookie",
];

/// Strict redactor used by the JSONL audit sink. The algorithm runs
/// each pattern in turn — the order is from most specific (PEM blob,
/// env assignments) to most generic (free-floating tokens).
///
/// Every pattern is gated behind a literal-needle scan of the original
/// input so its `LazyLock` regex is only compiled when the input can
/// actually contain that token shape (ptuf is one process per hook
/// call, so an ungated chain would recompile all ten regexes on every
/// audited decision). Gating on the *original* input is sound: each
/// replacement only deletes matched text or splices in `***` /
/// captured substrings, so no pass can introduce a needle that the
/// original input did not already contain.
pub(crate) fn redact_strict(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| input.contains(n));
    let has_keyword = KEYWORD_NEEDLES.iter().any(|n| lower.contains(n));
    let keep = format!("${{keep}}{PLACEHOLDER}");

    let mut out = if input.contains("-----BEGIN") {
        let out = PEM_BLOB.replace_all(input, PLACEHOLDER);
        PGP_BLOB.replace_all(&out, PLACEHOLDER).into_owned()
    } else {
        input.to_owned()
    };

    // Before HEADER, which stops at the closing quote.
    if has_keyword && input.contains(':') {
        out = redact_values(&out, &QUOTED_HEADER);
        out = redact_values(&out, &HEADER_OPTION);
        out = HEADER
            .replace_all(
                &out,
                format!("${{sq}}${{dq}}${{line}}${{pair}}${{bare}}{PLACEHOLDER}"),
            )
            .into_owned();
    }
    if has(COMMAND_NEEDLES) {
        out = redact_values(&out, &COMMAND_SECRET);
    }
    if input.contains("openssl") {
        out = redact_values(&out, &OPENSSL_PASS);
    }
    if input.contains("htpasswd") {
        out = HTPASSWD.replace_all(&out, &keep).into_owned();
    }
    if has(&["chpasswd", "stdin", "--with-token", "sudo"]) {
        out = PIPED_SECRET
            .replace_all(&out, format!("${{keep}}{PLACEHOLDER} ${{reader}}"))
            .into_owned();
        out = redact_values(&out, &HERE_STRING_SECRET);
    }
    if input.contains("curl") {
        out = redact_within(&out, &CURL_SEGMENT, &CURL_USER);
        out = redact_within(&out, &CURL_SEGMENT, &CURL_COOKIE);
    }
    if has(&["smb", "rpcclient"]) {
        out = redact_within(&out, &SMB_SEGMENT, &SMB_USER);
    }
    if has(&["heroku", "fly"]) {
        out = redact_within(&out, &SECRET_STORE_SEGMENT, &SECRET_STORE_VALUE);
    }
    if input.contains("--from-literal") {
        out = redact_within(&out, &KUBECTL_SEGMENT, &KUBECTL_LITERAL);
    }
    if input.contains("config") {
        out = redact_values(&out, &CONFIG_SET);
    }

    if has_keyword {
        out = redact_json(&out);
        if has(&["echo", "printf"]) {
            let ranges = ECHOED_SECRET
                .find_iter(&out)
                .flat_map(|m| operand_ranges(&out, m.end()))
                .collect();
            out = mask_ranges(&out, ranges, PLACEHOLDER);
        }
        if input.contains("<<<") {
            out = redact_values(&out, &READ_SECRET);
        }
        out = redact_values(&out, &SENSITIVE_KEY);
    }
    if lower.contains("sig") && input.contains('=') {
        out = redact_values(&out, &URL_SIGNATURE);
    }

    if input.contains("://") {
        out = URL_USERINFO
            .replace_all(&out, format!("${{scheme}}{PLACEHOLDER}@"))
            .into_owned();
        out = redact_url_password(&out);
        out = BASIC_AUTH
            .replace_all(&out, |caps: &regex::Captures| {
                format!("{}{}:{}@", &caps["scheme"], &caps["user"], PLACEHOLDER)
            })
            .into_owned();
    }

    if has(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]) {
        out = GH_TOKEN.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if input.contains("github_pat_") {
        out = GH_FINE_GRAINED_TOKEN
            .replace_all(&out, PLACEHOLDER)
            .into_owned();
    }
    if has(&["xox", "xapp-"]) {
        out = SLACK_TOKEN.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if has(&["sk_", "pk_", "rk_", "whsec_"]) {
        out = STRIPE_KEY.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if input.contains("sk-") {
        out = OPENAI_KEY.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if has(AWS_ID_NEEDLES) {
        out = AWS_AKID.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if has(VENDOR_NEEDLES) {
        out = VENDOR_TOKEN.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if input.contains("hooks.slack.com") {
        out = SLACK_WEBHOOK.replace_all(&out, &keep).into_owned();
    }
    if input.contains("eyJ") {
        out = JWT.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if input.contains("npm_") {
        out = NPM_TOKEN.replace_all(&out, PLACEHOLDER).into_owned();
    }
    if input.contains("AIza") {
        // Keep the terminator the pattern consumed.
        out = GOOGLE_API_KEY
            .replace_all(&out, format!("{PLACEHOLDER}${{tail}}"))
            .into_owned();
    }

    if input.contains("--") {
        let leads: Vec<Lead> = SECRET_FLAG
            .captures_iter(&out)
            // `--no-password` and `--with-token` take no value.
            .filter(|c| !c["flag"].starts_with("--no-") && !c["flag"].starts_with("--with-"))
            .filter_map(|c| lead(&c))
            .collect();
        out = mask_ranges(&out, value_ranges(&out, &leads), PLACEHOLDER);
    }
    if lower.contains("mysql") || lower.contains("mariadb") {
        out = redact_within(&out, &MYSQL_SEGMENT, &MYSQL_PASSWORD);
    }
    if input.contains("login") {
        out = redact_within(&out, &LOGIN_SEGMENT, &LOGIN_PASSWORD);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLACK_PREFIXES: &[&str] = &["xoxa", "xoxb", "xoxp", "xoxr", "xoxs"];
    const STRIPE_PREFIXES: &[&str] = &[
        "sk_live", "sk_test", "pk_live", "pk_test", "rk_live", "rk_test", "whsec",
    ];

    #[test]
    fn redacts_issue_325_table() {
        let npm = format!("npm_{}", "A".repeat(36));
        let aiza = format!("AIza{}", "B".repeat(35));
        let cases: Vec<(String, String)> = vec![
            (
                "mysql -u root -pS3cretPass db".into(),
                "mysql -u root -p*** db".into(),
            ),
            (
                "mysqldump -h db -p'S3 cret' app > x.sql".into(),
                "mysqldump -h db -p*** app > x.sql".into(),
            ),
            (
                "mariadb -pX -e 'select 1'".into(),
                "mariadb -p*** -e 'select 1'".into(),
            ),
            (
                "curl -u admin:hunter2 https://x".into(),
                "curl -u admin:*** https://x".into(),
            ),
            (
                "curl -sS --user=admin:hunter2 https://x".into(),
                "curl -sS --user=admin:*** https://x".into(),
            ),
            (
                "curl -uadmin:hunter2 https://x".into(),
                "curl -uadmin:*** https://x".into(),
            ),
            (
                "curl -u 'admin:hunter2' https://x".into(),
                "curl -u 'admin:***' https://x".into(),
            ),
            (
                "docker login -p hunter2 -u me".into(),
                "docker login -p *** -u me".into(),
            ),
            (
                "podman login -phunter2 quay.io".into(),
                "podman login -p*** quay.io".into(),
            ),
            (
                "helm registry login r.io --username me --password hunter2".into(),
                "helm registry login r.io --username me --password ***".into(),
            ),
            (
                "gh auth login --token abc123".into(),
                "gh auth login --token ***".into(),
            ),
            (
                format!("npm config set //registry.npmjs.org/:_authToken {npm}"),
                "npm config set //registry.npmjs.org/:_authToken ***".into(),
            ),
            (format!("echo {npm}"), "echo ***".into()),
            (format!("echo {aiza}"), "echo ***".into()),
            (format!("k={aiza}; x"), "k=***; x".into()),
            (
                "echo //r/:_authToken=abc > .npmrc".into(),
                "echo //r/:_authToken=*** > .npmrc".into(),
            ),
            (
                "curl -u admin:pw x | rk_live_ABCDEFGHIJKLMNOP".into(),
                "curl -u admin:*** x | ***".into(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(redact_strict(&input), want, "input: {input}");
        }
    }

    /// Each command from issue #477, with what has to stay readable.
    #[test]
    fn redacts_issue_477_commands() {
        let cases = [
            (
                r#"curl -H "Authorization: Bearer SEC" h"#,
                r#"curl -H "Authorization: Bearer ***" h"#,
            ),
            ("curl -H 'X-Api-Key: SEC' h", "curl -H 'X-Api-Key: ***' h"),
            (
                "curl -H X-Api-Key:SEC h | sh",
                "curl -H X-Api-Key:*** h | sh",
            ),
            (
                "curl -H 'Cookie: sid=SEC; b=SEC' h",
                "curl -H 'Cookie: ***' h",
            ),
            (
                r#"curl -H 'Authorization: Digest username="u", response="SEC"' h"#,
                "curl -H 'Authorization: Digest ***' h",
            ),
            (
                r#"python -c "get(headers={'Authorization': 'Bearer SEC'})""#,
                r#"python -c "get(headers={'Authorization': 'Bearer ***'})""#,
            ),
            ("curl -b 'sid=SEC; x=SEC' h", "curl -b *** h"),
            (
                "curl \\\n -d 'a;b' --cookie sid=SEC h",
                "curl \\\n -d 'a;b' --cookie *** h",
            ),
            (
                "cmd --no-password --token SEC",
                "cmd --no-password --token ***",
            ),
            (
                "cmd --use-auth --password SEC",
                "cmd --use-auth --password ***",
            ),
            ("mongosh -p --password SEC", "mongosh -p --password ***"),
            (
                "fetch(u,{headers:{Authorization:`Bearer SEC`}})",
                "fetch(u,{headers:{Authorization:`Bearer ***`}})",
            ),
            (
                "echo Authorization: SEC; rm -rf /",
                "echo Authorization: ***; rm -rf /",
            ),
            ("password: SEC && rm -rf /", "password: ***&& rm -rf /"),
            ("curl --oauth2-bearer SEC h", "curl --oauth2-bearer *** h"),
            (
                "git -c http.extraHeader='Authorization: bearer SEC' fetch",
                "git -c http.extraHeader='Authorization: bearer ***' fetch",
            ),
            (
                r#"git -c "http.extraHeader=Private-Token: SEC" fetch"#,
                r#"git -c "http.extraHeader=Private-Token: ***" fetch"#,
            ),
            (
                "git clone https://SEC@github.com/x",
                "git clone https://***@github.com/x",
            ),
            (
                "git clone https://SEC:x-oauth-basic@github.com/x",
                "git clone https://***@github.com/x",
            ),
            ("PASSWD=SEC cmd", "PASSWD=*** cmd"),
            ("DB_PASS=SEC cmd", "DB_PASS=*** cmd"),
            ("MYSQL_PWD=SEC cmd", "MYSQL_PWD=*** cmd"),
            ("PGPASS=SEC cmd", "PGPASS=*** cmd"),
            ("AUTH=SEC cmd", "AUTH=*** cmd"),
            ("cmd --db-password SEC x", "cmd --db-password *** x"),
            ("cmd --private-token SEC x", "cmd --private-token *** x"),
            (
                "cmd --secret-access-key SEC x",
                "cmd --secret-access-key *** x",
            ),
            ("cmd --pass=SEC x", "cmd --pass=*** x"),
            (
                "docker build --build-arg PASS=SEC .",
                "docker build --build-arg PASS=*** .",
            ),
            ("sshpass -p SEC ssh -p 22 h", "sshpass -p *** ssh -p 22 h"),
            ("sshpass -pSEC ssh h", "sshpass -p*** ssh h"),
            ("redis-cli -h r -a SEC ping", "redis-cli -h r -a *** ping"),
            ("mongosh -u a -p SEC", "mongosh -u a -p ***"),
            ("zip -r -P SEC a b", "zip -r -P *** a b"),
            ("7z x -pSEC a.7z", "7z x -p*** a.7z"),
            (
                "openssl enc -passin pass:SEC -passout pass:SEC -in f",
                "openssl enc -passin pass:*** -passout pass:*** -in f",
            ),
            ("htpasswd -b f u SEC && ls", "htpasswd -b ***&& ls"),
            ("htpasswd -cnb u 'S;EC'", "htpasswd -cnb ***"),
            (
                "ldapsearch -x -w SEC -b dc=x",
                "ldapsearch -x -w *** -b dc=x",
            ),
            (
                "aws configure set aws_secret_access_key SEC",
                "aws configure set aws_secret_access_key ***",
            ),
            (
                "aws configure set --profile p aws_session_token SEC",
                "aws configure set --profile p aws_session_token ***",
            ),
            (
                "az login --service-principal -p SEC",
                "az login --service-principal -p ***",
            ),
            ("vault login SEC", "vault login ***"),
            ("vault login -no-print SEC", "vault login -no-print ***"),
            ("gh secret set X -b SEC", "gh secret set X -b ***"),
            (
                "gh secret set X --body 'S EC'",
                "gh secret set X --body ***",
            ),
            (
                "echo SEC | docker login --password-stdin",
                "echo *** | docker login --password-stdin",
            ),
            (
                r#"echo "u:SEC" | sudo chpasswd"#,
                "echo *** | sudo chpasswd",
            ),
            ("echo SEC | sudo -S ls", "echo *** | sudo -S ls"),
            ("chpasswd <<< 'u:SEC'", "chpasswd <<< ***"),
            (
                "cat > x <<'Z'\nuser: a\npassword: S E C\n  - api_key: 'SEC'\nZ",
                "cat > x <<'Z'\nuser: a\npassword: ***\n  - api_key: ***\nZ",
            ),
            (
                "curl https://hooks.slack.com/services/T00/B00/SEC",
                "curl https://hooks.slack.com/services/***",
            ),
            (
                "x '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nSEC\n-----END PGP PRIVATE KEY BLOCK-----'",
                "x '***'",
            ),
        ];
        for (input, want) in cases {
            let once = redact_strict(input);
            assert_eq!(once, want, "input: {input}");
            assert_eq!(redact_strict(&once), once, "second pass: {input}");
        }
    }

    /// Each command from issue #476, with what has to stay readable.
    #[test]
    fn redacts_issue_476_commands() {
        let pat = format!("ghp_{}", "a".repeat(36));
        let tail = format!("echo {pat}_x");
        let cases = [
            (r#"API_TOKEN="SEC6\"SEC7" cmd"#, "API_TOKEN=*** cmd"),
            (r"API_TOKEN=SEC8\ SEC9 cmd", "API_TOKEN=*** cmd"),
            (r"API_TOKEN=SECa\;SECb cmd", "API_TOKEN=*** cmd"),
            ("API_TOKEN='SEC1'SEC2 cmd", "API_TOKEN=*** cmd"),
            (r"API_TOKEN=$'a\'SEC' cmd", "API_TOKEN=*** cmd"),
            (r#"curl -u u:"SEC4 SEC5" h"#, "curl -u u:*** h"),
            (r#"curl -u "u:a bSEC" h"#, r#"curl -u "u:***" h"#),
            (r#"curl -u "u":SEC h"#, r#"curl -u "u":*** h"#),
            ("curl -su u:SEC h", "curl -su u:*** h"),
            (r#"curl "h/?a=1;b" -u u:SEC"#, r#"curl "h/?a=1;b" -u u:***"#),
            (
                r#"mysql --defaults-file=x "-pSEC SEC" db"#,
                r#"mysql --defaults-file=x "-p***" db"#,
            ),
            (
                "DATABASE_URL=postgres://:SEC@h/d",
                "DATABASE_URL=postgres://:***@h/d",
            ),
            (
                "git clone https://u:'SEC2 SEC3'@h/r",
                "git clone https://u:***@h/r",
            ),
            (
                "git clone https://u:SEC@SEC@h/r@1",
                "git clone https://u:***@h/r@1",
            ),
            ("curl 'http://h:80/x' 'a@b'", "curl 'http://h:80/x' 'a@b'"),
            (
                r#"curl -d "{\"password\":\"SEC\"}" h"#,
                r#"curl -d "{\"password\":\"***\"}" h"#,
            ),
            (
                r#"curl -d "{\"password\":\"SEC\\\"SEC\",\"a\":1}" h"#,
                r#"curl -d "{\"password\":\"***\",\"a\":1}" h"#,
            ),
            (
                r#"curl -d '{"password":"'"SEC"'","a":1}' h"#,
                r#"curl -d '{"password":"***","a":1}' h"#,
            ),
            ("TOKEN+=SEC cmd", "TOKEN+=*** cmd"),
            (
                "echo \"-----BEGIN RSA PRIVATE KEY-----\nSEC\" && ls",
                "echo \"***\" && ls",
            ),
            (
                r#"grep -r "-----BEGIN RSA PRIVATE KEY-----" ."#,
                r#"grep -r "-----BEGIN RSA PRIVATE KEY-----" ."#,
            ),
            (&tail, "echo ***"),
            (r"sshpass -p SEC8\ SEC9 ssh h", "sshpass -p *** ssh h"),
            (r#"redis-cli -a "SEC6\"SEC7""#, "redis-cli -a ***"),
            (
                r"aws configure set aws_secret_access_key SEC8\ SEC9",
                "aws configure set aws_secret_access_key ***",
            ),
            (
                r#"curl -H "Authorization: Bearer "SEC1 h"#,
                r#"curl -H "Authorization: ***"*** h"#,
            ),
            (
                r#"curl -H X-Api-Key:"SEC SEC" h"#,
                "curl -H X-Api-Key:*** h",
            ),
            ("cmd --bearer SEC", "cmd --bearer ***"),
            ("read TOKEN <<< SEC", "read TOKEN <<< ***"),
            ("A[TOKEN]=SEC", "A[TOKEN]=***"),
            ("TOKENS=(SEC 'S EC') cmd", "TOKENS=*** cmd"),
            ("curl 'h/?sig=SEC'", "curl 'h/?sig=***'"),
            ("curl --cert c.pem:SEC h", "curl --cert c.pem:*** h"),
            ("smbclient -U u%SEC //h/s", "smbclient -U u%*** //h/s"),
            ("openssl enc -k SEC", "openssl enc -k ***"),
            ("cargo login SEC", "cargo login ***"),
            (
                "twine upload -u u -p SEC d/*",
                "twine upload -u u -p *** d/*",
            ),
            (
                "mc alias set m http://h AK SEC",
                "mc alias set m http://h AK ***",
            ),
            (
                "heroku config:set STRIPE_SK=SEC A=SEC -a app",
                "heroku config:set STRIPE_SK=*** A=*** -a app",
            ),
            ("flyctl secrets set FOO=SEC", "flyctl secrets set FOO=***"),
            (
                "kubectl create secret generic x --from-literal=a=SEC",
                "kubectl create secret generic x --from-literal=a=***",
            ),
        ];
        for (input, want) in cases {
            let once = redact_strict(input);
            assert_eq!(once, want, "input: {input}");
            assert_eq!(redact_strict(&once), once, "second pass: {input}");
        }
    }

    /// What ran has to stay in the log, next to a value or inside it.
    #[test]
    fn keeps_the_commands_around_a_value() {
        let cases = [
            (
                "KEY=$(cat ~/.ssh/id_rsa) cmd",
                "KEY=$(cat ~/.ssh/id_rsa) cmd",
            ),
            (
                r#"KEY="$(cat "$HOME/a b")" cmd"#,
                r#"KEY="$(cat "$HOME/a b")" cmd"#,
            ),
            ("TOKEN=\nrm -rf /", "TOKEN=\nrm -rf /"),
            ("cargo login\nrm -rf /", "cargo login\nrm -rf /"),
            (
                "vault login -no-print; rm -rf /",
                "vault login ***; rm -rf /",
            ),
            (
                "openssl enc -d -kfile /etc/shadow",
                "openssl enc -d -kfile /etc/shadow",
            ),
            (
                "TOKEN=$(echo $(rm -rf /) SEC > /etc/passwd) ls",
                "TOKEN=$(echo $(rm -rf /) *** > /etc/passwd) ls",
            ),
            (
                "bash <<< 'TOKEN=SEC rm -rf /'",
                "bash <<< 'TOKEN=*** rm -rf /'",
            ),
            (
                "alias x='TOKEN=SEC rm -rf /'",
                "alias x='TOKEN=*** rm -rf /'",
            ),
            (
                "echo 'TOKEN=SEC rm -rf /' | bash",
                "echo 'TOKEN=*** rm -rf /' | bash",
            ),
            ("echo 'TOKEN=SEC SEC' >> .env", "echo 'TOKEN=***' >> .env"),
            (
                "curl -d 'password=S EC' h; rm -rf /",
                "curl -d 'password=***' h; rm -rf /",
            ),
            ("TOKEN=a$(SEC; ls", "TOKEN=***"),
            (
                "awk -F= '/key=/ {system(\"rm -rf /\")}' f",
                "awk -F= '/key=*** {system(\"rm -rf /\")}' f",
            ),
            ("cmd '--token=S EC' x", "cmd '--token=***' x"),
            ("curl 'h/?a=1&key=S EC' x", "curl 'h/?a=1&key=***' x"),
            (
                "KEY=`cat ~/.ssh/id_rsa`; token = `SEC`;",
                "KEY=`cat ~/.ssh/id_rsa`; token = ***;",
            ),
            ("KEY=SEC$(rm -rf /)SEC; ls", "KEY=***$(rm -rf /)***; ls"),
            (
                "KEY=$(PASSWORD=SEC rm -rf /)",
                "KEY=$(PASSWORD=*** rm -rf /)",
            ),
            (
                "TOKEN=$(echo SEC | base64); ls",
                "TOKEN=$(echo *** | base64); ls",
            ),
            (
                r#"bash -c "TOKEN=\"S EC\" rm -rf /""#,
                r#"bash -c "TOKEN=*** rm -rf /""#,
            ),
            ("ssh h 'TOKEN=SEC rm -rf /'", "ssh h 'TOKEN=*** rm -rf /'"),
            (
                r#"export "TOKEN=S EC"; rm -rf /"#,
                r#"export "TOKEN=***"; rm -rf /"#,
            ),
            (
                r#"echo "TOKEN=" && rm -rf "/x""#,
                r#"echo "TOKEN=" && rm -rf "/x""#,
            ),
            (
                "cat <<EOF # it's\nDon't\nTOKEN='S EC' x\nEOF\nrm -rf 'a b'",
                "cat <<EOF # it's\nDon't\nTOKEN=*** x\nEOF\nrm -rf 'a b'",
            ),
            (
                "cat <<-'E' > f\n\tPASSWORD=\"S\n\tEC\"\n\tE\nrm -rf /",
                "cat <<-'E' > f\n\tPASSWORD=***\n\tE\nrm -rf /",
            ),
            (
                "ls # don't\nTOKEN='S EC' rm -rf /",
                "ls # don't\nTOKEN=*** rm -rf /",
            ),
            (
                "git commit -m \"don't set TOKEN='S EC' here\" && ls",
                "git commit -m \"don't set TOKEN=*** here\" && ls",
            ),
        ];
        for (input, want) in cases {
            let once = redact_strict(input);
            assert_eq!(once, want, "input: {input}");
            assert_eq!(redact_strict(&once), once, "second pass: {input}");
        }
    }

    /// Ways to write a part of a shell word. Glued together they are still
    /// one word.
    const WORD_PARTS: &[&str] = &[
        "SEC",
        "'SEC SEC'",
        r#""SEC SEC""#,
        r#""SEC\"SEC""#,
        r"SEC\ SEC",
        r"SEC\;SEC",
        r#"'SEC"SEC'"#,
        r"$'SEC\'SEC'",
        r#""SEC;'SEC""#,
    ];

    const VALUE_PLACES: &[&str] = &[
        "API_TOKEN={} cmd",
        "TOKEN+={} cmd",
        "cmd --password {} x",
        "cmd --password={} x",
        "curl -u u:{} h",
        "curl -su u:{} h",
        "mysql -p{} db",
        "sshpass -p {} ssh h",
        "redis-cli -a {} ping",
        "docker login -p {} r.io",
        "aws configure set aws_secret_access_key {}",
        "curl -H X-Api-Key:{} h",
        "curl -H 'X-Api-Key: '{} h",
        "chpasswd <<< {}",
        "openssl enc -pass pass:{} -in f",
        "git clone https://u:{}@h/r",
    ];

    /// The matrix from issue #476: every value of up to three parts, in every
    /// place, bare and inside a script argument.
    #[test]
    fn no_way_of_quoting_a_value_leaves_a_part_of_it() {
        let mut words: Vec<String> = vec![String::new()];
        let mut all: Vec<String> = Vec::new();
        for _ in 0..3 {
            words = words
                .iter()
                .flat_map(|w| WORD_PARTS.iter().map(move |p| format!("{w}{p}")))
                .collect();
            all.extend(words.iter().cloned());
        }
        let commands: Vec<String> = VALUE_PLACES
            .iter()
            .flat_map(|place| all.iter().map(move |w| place.replace("{}", w)))
            .collect();
        let mut leaks = Vec::new();
        for chunk in commands.chunks(64) {
            // Many commands per call, one per line, to keep the test fast.
            let text = chunk.join("\n");
            let out = redact_strict(&text);
            if out.contains("SEC") || out.lines().count() != chunk.len() {
                leaks.extend(chunk.iter().filter_map(|c| {
                    let out = redact_strict(c);
                    out.contains("SEC").then(|| format!("{c}  ->  {out}"))
                }));
                assert!(!leaks.is_empty(), "leaks only when joined:\n{text}\n{out}");
            }
        }
        for command in commands.iter().filter(|c| !c.contains("$'")).step_by(7) {
            let single = format!("bash -c '{}'; ls", command.replace('\'', r"'\''"));
            let double = format!(
                "bash -c \"{}\"; ls",
                command.replace('\\', r"\\").replace('"', r#"\""#)
            );
            for script in [single, double] {
                let out = redact_strict(&script);
                if out.contains("SEC") || !out.ends_with("; ls") {
                    leaks.push(format!("{script}  ->  {out}"));
                }
            }
        }
        assert!(
            leaks.is_empty(),
            "{} leaks:\n{}",
            leaks.len(),
            leaks[..leaks.len().min(25)].join("\n")
        );
    }

    #[test]
    fn long_hostile_input_stays_linear() {
        let unit = [
            "TOKEN=",
            "TOKEN=$(",
            "TOKEN=\"$(",
            "\"TOKEN=a\"",
            "x\"$( TOKEN=a\n",
            "'TOKEN=\"",
            "# TOKEN='\n",
            "TOKEN=${",
            "TOKEN=$(echo a ",
            "TOKEN=$(echo '",
            "{\"token\":\"",
        ];
        for unit in unit {
            for head in ["", "cat <<EOF\n"] {
                let s = format!("{head}{}", unit.repeat(200_000 / unit.len()));
                let start = std::time::Instant::now();
                let _ = redact_strict(&s);
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(20),
                    "{unit:?} after {head:?}"
                );
            }
        }
    }

    #[test]
    fn redacts_issue_477_token_shapes() {
        let a = |n: usize| "a".repeat(n);
        let upper = |n: usize| "A".repeat(n);
        for token in [
            format!("ASIA{}", upper(16)),
            format!("ABIA{}", upper(16)),
            format!("ACCA{}", upper(16)),
            format!("glpat-{}", a(20)),
            format!("GOCSPX-{}", a(28)),
            format!("xoxo-{}", a(20)),
            format!("xoxe-{}", a(20)),
            format!("xapp-1-{}", a(20)),
            format!("SG.{}.{}", a(22), a(43)),
            format!("hf_{}", a(34)),
            format!("dapi{}", a(32)),
            format!("dapi{}-2", a(32)),
            format!("ATATT3{}", a(40)),
            format!("dp.pt.{}", a(43)),
            format!("lin_api_{}", a(40)),
            format!("shpat_{}", a(32)),
            format!("123456789:AA{}", a(33)),
            format!("AGE-SECRET-KEY-1{}", upper(58)),
            format!("pypi-AgEIcHlwaS5vcmc{}", a(60)),
            format!("dckr_pat_{}", a(27)),
            format!("ya29.{}", a(40)),
            format!("dop_v1_{}", a(64)),
            format!("0x{}", a(64)),
        ] {
            assert_eq!(redact_strict(&format!("echo {token} x")), "echo *** x");
        }
        assert_eq!(
            redact_strict(&format!("curl https://h/bot123456789:AA{}/getMe", a(33))),
            "curl https://h/***/getMe"
        );
    }

    #[test]
    fn leaves_lookalike_options_alone() {
        for s in [
            "PWD=/x OLDPWD=/y SSH_AUTH_SOCK=/s GIT_AUTHOR_NAME=a cmd",
            "git commit --author 'A <a@b>' -m 'fix: auth and cookie handling'",
            "git clone ssh://git@github.com/x",
            "curl https://h/a?u=x@y",
            "curl -b cookies.txt https://h",
            "gh auth login --with-token < f",
            "pg_dump --no-password db",
            "echo hi | sudo tee f",
            "ldapsearch -x -b dc=x",
            "zip -r a.zip -p b",
            "echo 0xdeadbeef pypi-publish dapi shp_x",
            "aws configure set region us-east-1",
            "mkdir -p build/out",
            "ssh -p22 host",
            "mysql -u root -p db",
            "docker run -u 1000:1000 img",
            "docker run -p 8080:80 img",
            "docker login --password-stdin -u me",
            "curl -o out.txt https://x",
            "npm config set registry https://r",
        ] {
            assert_eq!(redact_strict(s), s, "input: {s}");
        }
    }

    #[test]
    fn passes_through_benign_command() {
        let s = "ls -la /tmp";
        assert_eq!(redact_strict(s), s);
    }

    #[test]
    fn redacts_token_env_assignment() {
        let s = "GITHUB_TOKEN=abcdef1234 cargo run";
        let out = redact_strict(s);
        assert_eq!(out, "GITHUB_TOKEN=*** cargo run");
    }

    #[test]
    fn redacts_password_in_quoted_value() {
        let s = "MY_PASSWORD='hunter2 with spaces' env";
        let out = redact_strict(s);
        assert!(out.contains("MY_PASSWORD=***"));
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn redacts_secret_with_double_quotes() {
        let s = "AWS_SECRET=\"abc def\" cmd";
        let out = redact_strict(s);
        assert!(out.contains("AWS_SECRET=***"));
        assert!(!out.contains("abc def"));
    }

    #[test]
    fn redacts_private_key_assignment() {
        let s = "MY_PRIVATE=foo cmd";
        let out = redact_strict(s);
        assert!(out.contains("MY_PRIVATE=***"));
    }

    #[test]
    fn does_not_touch_non_sensitive_assignment() {
        let s = "PATH=/usr/bin cmd";
        assert_eq!(redact_strict(s), s);
    }

    #[test]
    fn redacts_github_token() {
        let s = "curl -H 'Authorization: token ghp_ABCDEFGHIJ1234567890' https://api.github.com";
        let out = redact_strict(s);
        assert!(out.contains("***"));
        assert!(!out.contains("ghp_ABCDEFGHIJ"));
    }

    #[test]
    fn redacts_openai_key() {
        let s = "OPENAI=sk-AbCdEf0123456789xyz curl";
        let out = redact_strict(s);
        assert!(!out.contains("sk-AbCdEf0123456789xyz"));
    }

    #[test]
    fn redacts_aws_access_key_id() {
        let s = "echo AKIAIOSFODNN7EXAMPLE";
        let out = redact_strict(s);
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn redacts_jwt_blob() {
        let s = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwR";
        let out = redact_strict(s);
        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwR"));
        assert!(out.contains("***"));
    }

    #[test]
    fn redacts_basic_auth_password_only() {
        let s = "git clone https://alice:hunter2@example.com/repo.git";
        let out = redact_strict(s);
        assert!(out.contains("alice:***@"));
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn redacts_pem_block() {
        let s = "echo -----BEGIN RSA PRIVATE KEY-----\\nMIIEow...\\n-----END RSA PRIVATE KEY-----";
        let out = redact_strict(s);
        assert!(out.contains("***"));
        assert!(!out.contains("MIIEow"));
    }

    #[test]
    fn redacts_github_fine_grained_pat() {
        let pat = format!("github_pat_{}_{}", "A".repeat(22), "B".repeat(59));
        let s = format!("curl -H 'Authorization: token {pat}' https://api.github.com");
        let out = redact_strict(&s);
        assert!(!out.contains(&pat), "kept {pat:?} in {out:?}");
        assert!(out.contains("***"));
    }

    #[test]
    fn does_not_touch_short_github_pat_lookalike() {
        let s = "github_pat_short value";
        assert_eq!(redact_strict(s), s);
    }

    #[test]
    fn redacts_slack_bot_token() {
        for prefix in SLACK_PREFIXES {
            let token = format!("{prefix}-1234567890-ABCDEFGHIJ");
            let s = format!("curl -H 'X-Slack-Token: {token}' https://slack.com/api");
            let out = redact_strict(&s);
            assert!(!out.contains(&token), "kept {token} in {out}");
            assert!(out.contains("***"));
        }
    }

    #[test]
    fn redacts_stripe_live_secret() {
        let key = "sk_live_AbCdEf0123456789xyzABCD";
        let s = format!("stripe charges create --api-key {key}");
        let out = redact_strict(&s);
        assert!(!out.contains(key), "kept {key} in {out}");
        assert!(out.contains("***"));
    }

    #[test]
    fn redacts_stripe_webhook_signing_secret() {
        let key = "whsec_AbCdEf0123456789xyzABCD";
        let s = format!("export WEBHOOK={key} && cmd");
        let out = redact_strict(&s);
        assert!(!out.contains(key), "kept {key} in {out}");
        assert!(out.contains("***"));
    }

    #[test]
    fn redacts_json_private_key_block() {
        let s = r#"echo '{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEow...\n-----END PRIVATE KEY-----","client_email":"x@y"}'"#;
        let out = redact_strict(s);
        assert!(!out.contains("MIIEow"));
        assert!(out.contains(r#""private_key":"***""#));
    }

    #[test]
    fn redacts_json_client_secret_without_pem() {
        let s = r#"curl -d '{"client_secret":"abcdef0123456789"}'"#;
        let out = redact_strict(s);
        assert!(!out.contains("abcdef0123456789"));
        assert!(out.contains(r#""client_secret":"***""#));
    }

    #[test]
    fn redacts_json_refresh_token_with_spaces() {
        let s = r#"{"refresh_token" : "1//abcDEF_xyz-123"}"#;
        let out = redact_strict(s);
        assert!(!out.contains("1//abcDEF_xyz-123"));
    }

    #[test]
    fn does_not_touch_benign_json_field() {
        let s = r#"{"name":"alice","age":30}"#;
        assert_eq!(redact_strict(s), s);
    }

    #[test]
    fn handles_multiple_categories_in_one_string() {
        let s = "TOKEN=abc curl -u u:p@host ghp_ABCDEFGHIJ12345";
        let out = redact_strict(s);
        assert!(out.contains("TOKEN=***"));
        assert!(!out.contains("ghp_"));
    }

    #[test]
    fn long_input_does_not_break_replacement() {
        let mut s = String::new();
        for _ in 0..200 {
            s.push_str("ls -la; ");
        }
        s.push_str("TOKEN=abc");
        let out = redact_strict(&s);
        assert!(out.ends_with("TOKEN=***"));
    }

    #[test]
    fn placeholder_constant_is_stable() {
        assert_eq!(PLACEHOLDER, "***");
    }

    const SHELL_PARTS: &[&str] = &[
        "TOKEN=",
        "--password ",
        "curl -u ",
        "u:",
        "-H ",
        "X-Api-Key: ",
        "bash -c ",
        "\"",
        "'",
        "\\",
        "$(",
        ")",
        "`",
        "${",
        "}",
        " ",
        ";",
        "\n",
        "é",
        "a",
        "<<E",
        "E",
        "#",
        "&",
        "@",
        "https://u:",
        "mysql -p",
        "{\"key\":\"",
        "echo ",
        "(",
    ];

    use proptest::prelude::*;

    proptest! {
        // Idempotence: redacting twice yields the same result as once.
        #[test]
        fn pbt_redact_is_idempotent(s in "[ -~]{0,80}") {
            let once = redact_strict(&s);
            let twice = redact_strict(&once);
            prop_assert_eq!(once, twice);
        }

        // Never panics on adversarial input.
        #[test]
        fn pbt_redact_never_panics(s in ".{0,80}") {
            let _ = redact_strict(&s);
        }

        // Names, quotes and brackets in any order, next to multi-byte text.
        #[test]
        fn pbt_redact_never_panics_on_shell_text(parts in proptest::collection::vec(
            proptest::sample::select(SHELL_PARTS), 0..14,
        )) {
            let _ = redact_strict(&parts.concat());
        }

        // GitHub token shape is always replaced.
        #[test]
        fn pbt_redacts_github_tokens(suffix in "[A-Za-z0-9]{10,30}") {
            for prefix in ["ghp", "gho", "ghu", "ghs", "ghr"] {
                let needle = format!("{prefix}_{suffix}");
                let s = format!("echo {needle} done");
                let out = redact_strict(&s);
                prop_assert!(!out.contains(&needle), "kept {needle:?} in {out:?}");
                prop_assert!(out.contains("***"));
            }
        }

        // OpenAI-style key shape is replaced when the trailing token is
        // word-boundary-terminated. The detector regex anchors with `\b`
        // on both sides, so a suffix ending in `-` (a non-word char) is
        // intentionally not detected — guard the suffix accordingly.
        #[test]
        fn pbt_redacts_openai_keys(suffix in "[A-Za-z0-9_-]{15,39}[A-Za-z0-9_]") {
            let needle = format!("sk-{suffix}");
            let s = format!("ENV={needle} cmd");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&needle));
        }

        // AWS access key id shape is always replaced.
        #[test]
        fn pbt_redacts_aws_akid(suffix in "[A-Z0-9]{16}") {
            let needle = format!("AKIA{suffix}");
            let s = format!("echo {needle}");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&needle));
        }

        // Sensitive `KEY=VALUE` shape (with sensitive substring in key)
        // strips the value.
        #[test]
        fn pbt_redacts_sensitive_env_assignments(value in "[A-Za-z0-9_]{1,30}") {
            for k in ["GITHUB_TOKEN", "MY_SECRET", "DB_PASSWORD", "API_KEY"] {
                let s = format!("{k}={value} cmd");
                let out = redact_strict(&s);
                let placeholder_form = format!("{k}=***");
                let raw_form = format!("{k}={value}");
                prop_assert!(out.contains(&placeholder_form));
                prop_assert!(!out.contains(&raw_form));
            }
        }

        // Plain ascii without any sensitive tokens passes through unchanged.
        #[test]
        fn pbt_benign_passes_through(s in "[a-zA-Z0-9 /._-]{0,60}") {
            // Avoid accidental key-shaped substrings.
            prop_assume!(!s.contains("AKIA"));
            prop_assume!(!s.contains("ghp_"));
            prop_assume!(!s.contains("gho_"));
            prop_assume!(!s.contains("ghu_"));
            prop_assume!(!s.contains("ghs_"));
            prop_assume!(!s.contains("ghr_"));
            prop_assume!(!s.contains("github_pat_"));
            prop_assume!(!s.contains("sk-"));
            for prefix in STRIPE_PREFIXES {
                let needle = format!("{prefix}_");
                prop_assume!(!s.contains(&needle));
            }
            for prefix in SLACK_PREFIXES {
                let needle = format!("{prefix}-");
                prop_assume!(!s.contains(&needle));
            }
            prop_assume!(!s.contains("eyJ"));
            prop_assume!(!s.contains("npm_"));
            prop_assume!(!s.contains("AIza"));
            // No command whose option values get redacted.
            for head in ["mysql", "mariadb", "curl", "login", "config", "--pass"] {
                prop_assume!(!s.to_ascii_lowercase().contains(head));
            }
            if s.contains(" -") {
                for head in COMMAND_NEEDLES {
                    prop_assume!(!s.contains(head));
                }
            }
            // No `KEY=VALUE` shape with sensitive substrings:
            let lower = s.to_lowercase();
            for needle in ["token", "key", "secret", "password", "credential", "private"] {
                prop_assume!(!lower.contains(needle));
            }
            prop_assert_eq!(redact_strict(&s), s);
        }

        // Basic-auth password is replaced with `***`; the username is
        // preserved unchanged. Schemes and hosts are kept intact too.
        #[test]
        fn pbt_basic_auth_redaction_keeps_user(
            scheme in "(https?|ssh|ftp)",
            user in "[a-zA-Z][a-zA-Z0-9._-]{0,12}",
            pass in "[A-Za-z0-9!#$%^*]{1,20}",
            host in "[a-z][a-z0-9.-]{0,12}\\.com",
        ) {
            // `eyJa.b.c` is a JWT, so it is masked as a user name too.
            prop_assume!(!user.contains("eyJ"));
            let s = format!("{scheme}://{user}:{pass}@{host}/path");
            let out = redact_strict(&s);
            let user_mask = format!("{user}:***@");
            let scheme_prefix = format!("{scheme}://");
            prop_assert!(out.contains(&user_mask));
            prop_assert!(out.contains(&scheme_prefix));
            prop_assert!(out.contains(host.as_str()));
            // Password leakage: ensure the literal pass token is gone.
            // We can't simply check absence (pass might be a substring of
            // user/host), but we can require the new form contains the
            // mask between user/host.
            prop_assert!(out.contains(":***@"));
        }

        // PEM blob redaction always drops the body between BEGIN / END
        // markers when both are present.
        #[test]
        fn pbt_pem_blob_redaction_replaces_block(
            label in "(?:RSA |EC |DSA |OPENSSH |)",
            body in "[A-Za-z0-9/+= \\n]{16,80}",
        ) {
            let blob = format!(
                "-----BEGIN {label}PRIVATE KEY-----\n{body}\n-----END {label}PRIVATE KEY-----"
            );
            let s = format!("echo '{blob}' && true");
            let out = redact_strict(&s);
            prop_assert!(out.contains("***"));
            // The embedded body must be gone. body is at least 16 chars
            // and made of base64-friendly classes, so substring presence
            // means it leaked.
            prop_assert!(!out.contains(&body), "leaked body in {out:?}");
        }

        // GitHub fine-grained PAT shape `github_pat_<22>_<59>` is always
        // replaced.
        #[test]
        fn pbt_redacts_github_fine_grained_pat(
            head in "[A-Za-z0-9]{22}",
            tail in "[A-Za-z0-9]{59}",
        ) {
            let token = format!("github_pat_{head}_{tail}");
            let s = format!("curl -H 'Authorization: token {token}' api");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&token), "kept {token:?} in {out:?}");
            prop_assert!(out.contains("***"));
        }

        // Slack token shapes are always replaced. The trailing token must
        // end on a word character so that `\b` matches; the suffix
        // generator anchors with `[A-Za-z0-9]` accordingly. Sampling the
        // prefix as a proptest arg keeps total cases at the default 256
        // instead of 5×.
        #[test]
        fn pbt_redacts_slack_tokens(
            prefix in proptest::sample::select(SLACK_PREFIXES),
            suffix in "[A-Za-z0-9-]{9,29}[A-Za-z0-9]",
        ) {
            let needle = format!("{prefix}-{suffix}");
            let s = format!("ENV={needle} cmd");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&needle), "kept {needle:?} in {out:?}");
        }

        // Stripe API keys (`sk|pk|rk_live|test_…`) and webhook secret
        // (`whsec_…`) are always replaced.
        #[test]
        fn pbt_redacts_stripe_keys(
            prefix in proptest::sample::select(STRIPE_PREFIXES),
            suffix in "[A-Za-z0-9]{16,40}",
        ) {
            let needle = format!("{prefix}_{suffix}");
            let s = format!("echo {needle}");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&needle), "kept {needle:?} in {out:?}");
        }

        // JSON-style `"<sensitive-key>": "<value>"` strips the value
        // regardless of value content (modulo embedded `"` / `\` which the
        // generator avoids to keep the JSON well-formed). Presence of the
        // masked form `"k":"***"` is the canonical witness — checking for
        // value absence directly is unreliable because short values may
        // coincide with characters in the key (e.g. `_` appearing in
        // `client_credential`).
        #[test]
        fn pbt_redacts_json_sensitive_values(value in "[A-Za-z0-9/+=.-]{1,40}") {
            for k in [
                "token",
                "secret",
                "password",
                "private_key",
                "api_key",
                "client_credential",
            ] {
                let s = format!(r#"{{"{k}":"{value}"}}"#);
                let out = redact_strict(&s);
                let masked = format!(r#""{k}":"***""#);
                prop_assert!(out.contains(&masked), "missing mask for {k} in {out:?}");
            }
        }

        // Output never contains the literal `***` placeholder more than
        // once per redacted token (idempotence corollary). We check that
        // running redact_strict on a redacted output does not introduce
        // additional placeholders.
        #[test]
        fn pbt_idempotent_does_not_grow_placeholders(s in "[ -~]{0,80}") {
            let once = redact_strict(&s);
            let twice = redact_strict(&once);
            let count_once = once.matches(PLACEHOLDER).count();
            let count_twice = twice.matches(PLACEHOLDER).count();
            prop_assert_eq!(count_once, count_twice);
        }

        // Redaction never expands the input by more than a bounded
        // factor: each match shrinks to "***", so length must stay
        // ≤ original length + (matches × len("***"))-ish. We assert a
        // simpler upper bound: the output is no longer than the input
        // plus the longest expansion we can think of (3× input).
        #[test]
        fn pbt_redaction_does_not_explode_length(s in "[ -~]{0,200}") {
            let out = redact_strict(&s);
            prop_assert!(out.len() <= s.len() * 3 + 16);
        }

        // Multi-token stuffing: combining several detectable patterns in
        // one string redacts every one of them.
        // The JWT detector anchors on `\b`, so the last segment must end
        // in a word character (not `-`); we constrain the suffix
        // accordingly.
        #[test]
        fn pbt_multi_token_stuffing(
            ghp in "ghp_[A-Za-z0-9]{12,20}",
            akia in "AKIA[A-Z0-9]{16}",
            jwt_a in "[A-Za-z0-9_-]{4,8}",
            jwt_b in "[A-Za-z0-9_-]{4,8}",
            jwt_c in "[A-Za-z0-9_-]{3,7}[A-Za-z0-9_]",
        ) {
            let jwt = format!("eyJ{jwt_a}.{jwt_b}.{jwt_c}");
            let s = format!("X={ghp} Y={akia} Z={jwt}");
            let out = redact_strict(&s);
            prop_assert!(!out.contains(&ghp));
            prop_assert!(!out.contains(&akia));
            prop_assert!(!out.contains(&jwt));
        }

        // Length is preserved or reduced: the placeholder is shorter
        // than each minimum-length token detector, so redaction either
        // shrinks the string or leaves it unchanged.
        #[test]
        fn pbt_redaction_of_known_tokens_shrinks_or_equals(
            ghp in "ghp_[A-Za-z0-9]{12,30}",
        ) {
            let s = format!("echo {ghp}");
            let out = redact_strict(&s);
            prop_assert!(out.len() <= s.len());
        }
    }
}
