//! `ptuf update` — auto-detect cargo install vs. prebuilt installer
//! and shell out to the appropriate updater.
//!
//! This module deliberately avoids pulling in any Rust HTTP / TLS crate.
//! The version check is a one-shot `curl -fsSLI` to the GitHub Releases
//! `latest` redirect, and the actual swap is delegated to either
//! `cargo install ptuf --force` or the cargo-dist-published installer
//! script (`ptuf-installer.sh` / `ptuf-installer.ps1`). SHA-256
//! verification and atomic file replacement are the installer's
//! responsibility.

pub(crate) mod exe;
pub(crate) mod spawn;

use std::cmp::Ordering;
use std::io::{self, Write};
use std::path::Path;

use exe::ExeLocator;
use spawn::Spawner;

const GITHUB_REPO: &str = "watany-dev/ptuf";
const LATEST_REDIRECT_URL: &str = "https://github.com/watany-dev/ptuf/releases/latest";
const RELEASES_TAG_URL_PREFIX: &str = "https://github.com/watany-dev/ptuf/releases/tag/";
const RELEASES_DOWNLOAD_URL_PREFIX: &str = "https://github.com/watany-dev/ptuf/releases/download/";

/// Parsed `ptuf update [--check] [--version <TAG>] [--force]
/// [--skip-attestation]`.
///
/// Re-exported through `crate::cli::UpdateOptions` because it rides
/// inside the `pub Command::Update` variant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateOptions {
    pub check: bool,
    pub version: Option<String>,
    pub force: bool,
    /// When `true`, the prebuilt installer is executed without first
    /// running `gh attestation verify`. Set by `--skip-attestation` or
    /// the `PTUF_UPDATE_SKIP_ATTESTATION=1` env override (the env read
    /// happens in `run`, not the test seam `run_with_platform`, so unit
    /// tests stay deterministic).
    pub skip_attestation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Strategy {
    CargoInstall,
    PrebuiltInstaller,
    ExternallyManaged(PackageManager),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageManager {
    Npm,
}

impl Strategy {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::CargoInstall => "cargo install",
            Self::PrebuiltInstaller => "prebuilt installer",
            Self::ExternallyManaged(manager) => manager.label(),
        }
    }
}

impl PackageManager {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Npm => "npm",
        }
    }

    pub(crate) const fn update_hint(self) -> &'static str {
        match self {
            Self::Npm => {
                "npm update -g @watany-dev/ptuf (or `npm update ptuf` for a project-local install)"
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    Unix,
    Windows,
}

impl Platform {
    pub(crate) const fn host() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Unix
        }
    }
}

#[derive(Debug)]
pub(crate) enum UpdateError {
    CurlMissing,
    LatestTagFetch {
        exit_code: i32,
        stderr: String,
    },
    LatestTagParse(String),
    UpdaterSpawn {
        program: String,
        source: io::Error,
    },
    UpdaterExitCode {
        program: String,
        code: i32,
    },
    /// `gh` (the GitHub CLI used to verify artifact attestations) is not
    /// on PATH and `--skip-attestation` was not passed. Carries the path
    /// of the downloaded installer script so the user can verify it
    /// manually after installing `gh`.
    AttestationToolMissing {
        tmp_path: std::path::PathBuf,
    },
    /// `gh attestation verify` returned a non-zero exit. The downloaded
    /// installer is left at `tmp_path` for forensic inspection.
    AttestationFailed {
        tag: String,
        tmp_path: std::path::PathBuf,
        code: i32,
    },
    /// The download command (curl on Unix, `iwr` on Windows) returned a
    /// non-zero exit. We can't proceed because the installer file may be
    /// truncated.
    DownloadFailed {
        url: String,
        code: i32,
    },
    /// A `--version` value or `Location` tag that is not a release
    /// version. Refused before it reaches a URL or a command line.
    InvalidTag(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CurlMissing => write!(
                f,
                "ptuf update requires curl on PATH (used for the GitHub release lookup)",
            ),
            Self::LatestTagFetch { exit_code, stderr } => {
                let trimmed = stderr.trim();
                if trimmed.is_empty() {
                    write!(
                        f,
                        "failed to fetch latest release tag (curl exit {exit_code})"
                    )
                } else {
                    write!(
                        f,
                        "failed to fetch latest release tag (curl exit {exit_code}): {trimmed}",
                    )
                }
            },
            Self::LatestTagParse(detail) => {
                write!(f, "could not parse latest release tag: {detail}")
            },
            Self::UpdaterSpawn { program, source } => {
                write!(f, "failed to launch {program}: {source}")
            },
            Self::UpdaterExitCode { program, code } => {
                write!(f, "{program} exited with status {code}")
            },
            Self::AttestationToolMissing { tmp_path } => write!(
                f,
                "ptuf update requires `gh` on PATH to verify the prebuilt installer's attestation; install GitHub CLI or pass --skip-attestation. Downloaded script kept at {} for manual verification",
                tmp_path.display(),
            ),
            Self::AttestationFailed {
                tag,
                tmp_path,
                code,
            } => write!(
                f,
                "gh attestation verify rejected the installer for {tag} (exit {code}); refusing to execute. The check needs gh 2.68.0 or later. Script kept at {} for inspection",
                tmp_path.display(),
            ),
            Self::DownloadFailed { url, code } => {
                write!(f, "failed to download installer from {url} (exit {code})")
            },
            Self::InvalidTag(tag) => write!(
                f,
                "invalid release version {tag:?}; expected e.g. v1.2.3 or 1.2.3-rc.1",
            ),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UpdaterSpawn { source, .. } => Some(source),
            Self::CurlMissing
            | Self::LatestTagFetch { .. }
            | Self::LatestTagParse(_)
            | Self::UpdaterExitCode { .. }
            | Self::AttestationToolMissing { .. }
            | Self::AttestationFailed { .. }
            | Self::DownloadFailed { .. }
            | Self::InvalidTag(_) => None,
        }
    }
}

/// Auto-detect whether ptuf was placed by `cargo install` or by the
/// prebuilt installer.
///
/// Returns `(strategy, fallback_warning)`. The warning is non-empty when
/// the binary lives under cargo's bin directory but `cargo` itself is
/// not on PATH, in which case we fall back to the prebuilt installer
/// (which will replace the cargo-managed copy with one cargo no longer
/// tracks).
pub(crate) fn select_strategy<S, E>(spawner: &S, locator: &E) -> (Strategy, Option<String>)
where
    S: Spawner,
    E: ExeLocator,
{
    let exe = match locator.current_exe() {
        Ok(p) => p,
        Err(_) => return (Strategy::PrebuiltInstaller, None),
    };
    if is_under_node_modules(&exe) {
        return (
            Strategy::ExternallyManaged(PackageManager::Npm),
            Some(format!(
                "ptuf update: detected npm-managed binary at {}; use {}",
                exe.display(),
                PackageManager::Npm.update_hint(),
            )),
        );
    }
    let cargo_home = match locator.cargo_home() {
        Some(p) => p,
        None => return (Strategy::PrebuiltInstaller, None),
    };
    if !is_under_cargo_bin(&exe, &cargo_home) {
        return (Strategy::PrebuiltInstaller, None);
    }
    if cargo_is_available(spawner) {
        (Strategy::CargoInstall, None)
    } else {
        (
            Strategy::PrebuiltInstaller,
            Some(format!(
                "ptuf update: cargo not found on PATH; falling back to the prebuilt installer (this will replace the cargo-managed binary at {})",
                exe.display(),
            )),
        )
    }
}

fn is_under_node_modules(exe: &Path) -> bool {
    let canonical_exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    canonical_exe
        .components()
        .any(|component| component.as_os_str() == std::ffi::OsStr::new("node_modules"))
}

fn is_under_cargo_bin(exe: &Path, cargo_home: &Path) -> bool {
    let cargo_bin = cargo_home.join("bin");
    let canonical_cargo_bin = std::fs::canonicalize(&cargo_bin).unwrap_or(cargo_bin);
    let canonical_exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    canonical_exe
        .parent()
        .is_some_and(|parent| parent == canonical_cargo_bin)
}

fn cargo_is_available<S: Spawner>(spawner: &S) -> bool {
    matches!(
        spawner.run("cargo", &["--version"]),
        Ok(outcome) if outcome.exit_code == 0,
    )
}

/// Extract the release tag (e.g. `v0.2.0`) from the headers of a
/// `curl -fsSLI` response. The `latest` URL redirects to
/// `.../releases/tag/<TAG>`, so we look for the last `Location:` header
/// (curl prints one per hop) and strip the prefix.
pub(crate) fn parse_redirect_tag(headers: &str) -> Result<String, UpdateError> {
    let mut last_location: Option<&str> = None;
    for raw_line in headers.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("location") {
            last_location = Some(value.trim());
        }
    }
    let location = last_location.ok_or_else(|| {
        UpdateError::LatestTagParse(
            "no Location header in response from GitHub releases/latest".to_string(),
        )
    })?;
    let tag = location
        .strip_prefix(RELEASES_TAG_URL_PREFIX)
        .ok_or_else(|| {
            UpdateError::LatestTagParse(format!(
                "Location header does not point to a release tag: {location}",
            ))
        })?;
    let tag = tag.trim_end_matches('/').trim();
    if tag.is_empty() {
        return Err(UpdateError::LatestTagParse(
            "Location header pointed to an empty tag".to_string(),
        ));
    }
    Ok(tag.to_string())
}

fn fetch_latest_tag<S: Spawner>(spawner: &S) -> Result<String, UpdateError> {
    let outcome = spawner
        .run("curl", &["-fsSLI", LATEST_REDIRECT_URL])
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                UpdateError::CurlMissing
            } else {
                UpdateError::UpdaterSpawn {
                    program: "curl".to_string(),
                    source: err,
                }
            }
        })?;
    if outcome.exit_code != 0 {
        return Err(UpdateError::LatestTagFetch {
            exit_code: outcome.exit_code,
            stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
        });
    }
    let body = String::from_utf8_lossy(&outcome.stdout);
    parse_redirect_tag(&body)
}

/// True for a release tag: `v?MAJOR.MINOR.PATCH` with an optional
/// `-prerelease` of `[0-9A-Za-z.-]`. Anything else (quotes, `/`, `..`,
/// whitespace) would be spliced into a download URL and, on Windows, a
/// PowerShell command string, so it is rejected up front.
fn is_release_tag(tag: &str) -> bool {
    let bare = strip_v_prefix(tag);
    let (core, pre) = match bare.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (bare, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|pre| {
            !pre.is_empty()
                && pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

/// Quote `s` as a PowerShell single-quoted string literal.
fn powershell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Strip a leading `v` from a tag string for cargo's `--version` flag,
/// which expects bare semver.
fn strip_v_prefix(tag: &str) -> &str {
    tag.strip_prefix('v').unwrap_or(tag)
}

/// Order two versions by SemVer precedence: a pre-release sorts before its
/// release (`0.7.1-rc.1` < `0.7.1` < `0.8.0-rc.1`). Digits are compared as
/// text, so every tag `is_release_tag` accepts has an answer and the
/// downgrade guard never has to let an oversized number through.
fn cmp_versions(lhs: &str, rhs: &str) -> Ordering {
    fn numeric(digits: &str) -> (usize, &str) {
        let digits = digits.trim_start_matches('0');
        (digits.len(), digits)
    }
    // Numeric identifiers sort before alphanumeric ones.
    fn identifier(id: &str) -> (bool, usize, &str) {
        if id.bytes().all(|b| b.is_ascii_digit()) {
            let (len, digits) = numeric(id);
            (false, len, digits)
        } else {
            (true, 0, id)
        }
    }
    fn split(version: &str) -> (&str, Option<&str>) {
        version
            .split_once('-')
            .map_or((version, None), |(core, pre)| (core, Some(pre)))
    }
    let (lhs_core, lhs_pre) = split(lhs);
    let (rhs_core, rhs_pre) = split(rhs);
    lhs_core
        .split('.')
        .map(numeric)
        .cmp(rhs_core.split('.').map(numeric))
        .then_with(|| match (lhs_pre, rhs_pre) {
            (Some(l), Some(r)) => l
                .split('.')
                .map(identifier)
                .cmp(r.split('.').map(identifier)),
            (l, r) => l.is_none().cmp(&r.is_none()),
        })
}

#[derive(Debug)]
pub(crate) struct InstallerCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Three-step plan for the prebuilt installer path: download the
/// installer to `tmp_path`, optionally verify its attestation with
/// `gh`, then execute it. Each step is a separately-spawnable
/// `InstallerCommand` so the run loop can stop and surface specific
/// errors between steps (and so unit tests can assert per-step argv).
///
/// Lifetime contract: the caller of `build_prebuilt_plan` owns
/// `tmp_path`. `run_prebuilt_plan` removes the file (best-effort) on
/// success and leaves it on disk for any failure so the user can
/// re-verify or inspect it.
#[derive(Debug)]
pub(crate) struct PrebuiltPlan {
    pub download: InstallerCommand,
    pub verify: Option<InstallerCommand>,
    pub execute: InstallerCommand,
    pub tmp_path: std::path::PathBuf,
    /// Source URL recorded so error messages can name the artifact even
    /// after `download` is consumed.
    pub url: String,
}

/// Build the argv for `cargo install`. Pure function so it can be
/// asserted from unit tests on any host. Prebuilt installers go
/// through `build_prebuilt_plan` instead because they need a
/// download → verify → execute pipeline.
pub(crate) fn build_installer_command(
    strategy: Strategy,
    tag: &str,
    platform: Platform,
) -> InstallerCommand {
    match strategy {
        Strategy::CargoInstall => {
            // `--locked` pins transitive deps to the published Cargo.lock so
            // the binary the user lands on is bit-identical to the audited
            // release tree. Without it `cargo install` re-resolves the graph,
            // which a yanked / poisoned transitive could exploit.
            //
            // `--version` is always passed: crates.io can lag behind GitHub
            // Releases, and a bare `cargo install ptuf` would then install
            // an older version than the one the downgrade guard checked.
            InstallerCommand {
                program: "cargo".to_string(),
                args: vec![
                    "install".to_string(),
                    "ptuf".to_string(),
                    "--locked".to_string(),
                    "--force".to_string(),
                    "--version".to_string(),
                    strip_v_prefix(tag).to_string(),
                ],
            }
        },
        Strategy::PrebuiltInstaller => {
            // Kept for backwards compatibility with callers / tests that
            // only need the shape of the prebuilt entry (program). The
            // production run loop uses `build_prebuilt_plan` so it can
            // verify the download.
            let plan = build_prebuilt_plan(tag, platform, std::path::Path::new(""), true);
            plan.execute
        },
        Strategy::ExternallyManaged(_) => InstallerCommand {
            program: String::new(),
            args: Vec::new(),
        },
    }
}

/// Build the 3-step prebuilt installer plan: curl/iwr download into
/// `tmp_path`, `gh attestation verify` (omitted when
/// `skip_attestation`), then execute the downloaded script. Pure
/// function so unit tests can assert each step's argv on any host.
pub(crate) fn build_prebuilt_plan(
    tag: &str,
    platform: Platform,
    tmp_path: &std::path::Path,
    skip_attestation: bool,
) -> PrebuiltPlan {
    let tmp = tmp_path.to_string_lossy().into_owned();
    match platform {
        Platform::Unix => {
            let url = format!("{RELEASES_DOWNLOAD_URL_PREFIX}{tag}/ptuf-installer.sh");
            PrebuiltPlan {
                download: InstallerCommand {
                    program: "curl".to_string(),
                    args: vec![
                        "--proto".to_string(),
                        "=https".to_string(),
                        "--tlsv1.2".to_string(),
                        "-fLsS".to_string(),
                        "-o".to_string(),
                        tmp.clone(),
                        url.clone(),
                    ],
                },
                verify: (!skip_attestation).then(|| build_attestation_verify(tag, &tmp)),
                execute: InstallerCommand {
                    program: "sh".to_string(),
                    args: vec![tmp],
                },
                tmp_path: tmp_path.to_path_buf(),
                url,
            }
        },
        Platform::Windows => {
            let url = format!("{RELEASES_DOWNLOAD_URL_PREFIX}{tag}/ptuf-installer.ps1");
            PrebuiltPlan {
                download: InstallerCommand {
                    program: "powershell".to_string(),
                    args: vec![
                        "-NoProfile".to_string(),
                        "-Command".to_string(),
                        format!(
                            "iwr -useb {} -OutFile {}",
                            powershell_quote(&url),
                            powershell_quote(&tmp),
                        ),
                    ],
                },
                verify: (!skip_attestation).then(|| build_attestation_verify(tag, &tmp)),
                execute: InstallerCommand {
                    program: "powershell".to_string(),
                    args: vec![
                        "-NoProfile".to_string(),
                        "-ExecutionPolicy".to_string(),
                        "Bypass".to_string(),
                        "-File".to_string(),
                        tmp,
                    ],
                },
                tmp_path: tmp_path.to_path_buf(),
                url,
            }
        },
    }
}

/// `--repo` alone accepts the installer of any past release, so
/// `--source-ref` ties the attestation to the tag being installed.
fn build_attestation_verify(tag: &str, tmp: &str) -> InstallerCommand {
    InstallerCommand {
        program: "gh".to_string(),
        args: vec![
            "attestation".to_string(),
            "verify".to_string(),
            tmp.to_string(),
            "--repo".to_string(),
            GITHUB_REPO.to_string(),
            "--source-ref".to_string(),
            format!("refs/tags/{tag}"),
        ],
    }
}

/// Compute a fresh tmp path for the prebuilt installer script:
/// `<system tmp>/ptuf-update-<pid>-<nonce>/installer.{sh,ps1}`. The
/// directory does not exist yet; `run_prebuilt_plan` creates it with
/// `create_private_dir`, which refuses an existing one, so a directory
/// another user planted at a guessed name is never reused.
fn installer_tmp_path(platform: Platform) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let nonce = nanos ^ COUNTER.fetch_add(1, Relaxed).wrapping_mul(0x9E37_79B9);
    let dir = std::env::temp_dir().join(format!("ptuf-update-{}-{nonce:08x}", std::process::id()));
    let name = match platform {
        Platform::Unix => "installer.sh",
        Platform::Windows => "installer.ps1",
    };
    dir.join(name)
}

/// Create `dir` as a new directory only this user can enter (0700 on
/// Unix). Fails when `dir` already exists, whoever owns it: accepting
/// an existing directory would let another local user swap the
/// installer between `gh attestation verify` and its execution.
fn create_private_dir(dir: &std::path::Path) -> io::Result<()> {
    #[cfg_attr(not(unix), expect(unused_mut, reason = "only Unix sets a mode"))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Top-level entry: drive the `ptuf update` flow against the injected
/// `Spawner` / `ExeLocator`. Always returns a u8 exit code (`0` on
/// success / `--check` / already-up-to-date, `1` on every failure).
///
/// Reads `PTUF_UPDATE_SKIP_ATTESTATION` here (rather than in
/// `run_with_platform`) so the test seam stays deterministic: tests
/// pass `skip_attestation` explicitly through `UpdateOptions`.
pub(crate) fn run<S, E, W1, W2>(
    mut opts: UpdateOptions,
    spawner: &S,
    locator: &E,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8
where
    S: Spawner,
    E: ExeLocator,
    W1: Write,
    W2: Write,
{
    if !opts.skip_attestation && env_truthy("PTUF_UPDATE_SKIP_ATTESTATION") {
        opts.skip_attestation = true;
    }
    run_with_platform(opts, spawner, locator, Platform::host(), stdout, stderr)
}

fn env_truthy(name: &str) -> bool {
    matches!(
        std::env::var(name).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

// Six args is the natural shape for a fully injected entry point
// (opts + Spawner + ExeLocator + Platform + stdout + stderr). The
// equivalent struct/builder shuffle would obscure rather than clarify
// the call site, and `run()` collapses to five for production callers.
#[expect(
    clippy::too_many_arguments,
    reason = "test seam — Platform is the only extra param vs. run()"
)]
pub(crate) fn run_with_platform<S, E, W1, W2>(
    opts: UpdateOptions,
    spawner: &S,
    locator: &E,
    platform: Platform,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8
where
    S: Spawner,
    E: ExeLocator,
    W1: Write,
    W2: Write,
{
    let current = env!("CARGO_PKG_VERSION");
    let selected_strategy = (!opts.check).then(|| select_strategy(spawner, locator));
    if let Some((Strategy::ExternallyManaged(manager), warning)) = &selected_strategy {
        if let Some(msg) = warning {
            let _ = writeln!(stderr, "{msg}");
        } else {
            let _ = writeln!(
                stderr,
                "ptuf update: detected {}-managed binary; use {}",
                manager.label(),
                manager.update_hint(),
            );
        }
        return 1;
    }

    let pinned = opts.version.is_some();
    let tag = match opts.version {
        Some(v) => v,
        None => match fetch_latest_tag(spawner) {
            Ok(t) => t,
            Err(err) => {
                let _ = writeln!(stderr, "ptuf update: {err}");
                return 1;
            },
        },
    };
    if !is_release_tag(&tag) {
        let _ = writeln!(stderr, "ptuf update: {}", UpdateError::InvalidTag(tag));
        return 1;
    }
    let normalised = strip_v_prefix(&tag);
    let ordering = cmp_versions(normalised, current);

    if opts.check {
        let _ = writeln!(stdout, "ptuf {GITHUB_REPO}");
        let _ = writeln!(stdout, "  current: {current}");
        let _ = writeln!(stdout, "  latest:  {normalised}");
        let status = match ordering {
            Ordering::Less => "installed version is newer than the latest release",
            Ordering::Equal => "up to date",
            Ordering::Greater => "update available",
        };
        let _ = writeln!(stdout, "  status:  {status}");
        return 0;
    }

    if !opts.force {
        match ordering {
            Ordering::Less => {
                let target = if pinned {
                    "requested"
                } else {
                    "latest release"
                };
                let _ = writeln!(
                    stderr,
                    "ptuf update: refusing to downgrade — installed {current} is newer than the {target} {normalised}; pass --force to override",
                );
                return 1;
            },
            Ordering::Equal => {
                let _ = writeln!(stdout, "ptuf is already up to date ({current})");
                return 0;
            },
            Ordering::Greater => {},
        }
    }

    let (strategy, warning) =
        selected_strategy.unwrap_or_else(|| select_strategy(spawner, locator));
    if let Some(msg) = warning {
        let _ = writeln!(stderr, "{msg}");
    }

    let _ = writeln!(
        stdout,
        "ptuf update: {label} -> {normalised} (current {current})",
        label = strategy.label(),
    );

    match strategy {
        Strategy::CargoInstall => {
            let command = build_installer_command(strategy, &tag, platform);
            run_inherited_step(spawner, &command, stderr)
        },
        Strategy::PrebuiltInstaller => {
            let tmp_path = installer_tmp_path(platform);
            let plan = build_prebuilt_plan(&tag, platform, &tmp_path, opts.skip_attestation);
            run_prebuilt_plan(spawner, &plan, &tag, stderr)
        },
        Strategy::ExternallyManaged(_) => 1,
    }
}

fn run_inherited_step<S: Spawner, W: Write>(
    spawner: &S,
    command: &InstallerCommand,
    stderr: &mut W,
) -> u8 {
    let arg_refs: Vec<&str> = command.args.iter().map(String::as_str).collect();
    let exit_code = match spawner.run_inherited(&command.program, &arg_refs) {
        Ok(c) => c,
        Err(source) => {
            let mapped = UpdateError::UpdaterSpawn {
                program: command.program.clone(),
                source,
            };
            let _ = writeln!(stderr, "ptuf update: {mapped}");
            return 1;
        },
    };
    if exit_code != 0 {
        let err = UpdateError::UpdaterExitCode {
            program: command.program.clone(),
            code: exit_code,
        };
        let _ = writeln!(stderr, "ptuf update: {err}");
        return 1;
    }
    0
}

fn run_prebuilt_plan<S: Spawner, W: Write>(
    spawner: &S,
    plan: &PrebuiltPlan,
    tag: &str,
    stderr: &mut W,
) -> u8 {
    if let Some(parent) = plan.tmp_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = create_private_dir(parent)
    {
        let _ = writeln!(
            stderr,
            "ptuf update: failed to create temp directory {}: {err}",
            parent.display(),
        );
        return 1;
    }

    let download_args: Vec<&str> = plan.download.args.iter().map(String::as_str).collect();
    match spawner.run_inherited(&plan.download.program, &download_args) {
        Ok(0) => {},
        Ok(code) => {
            let err = UpdateError::DownloadFailed {
                url: plan.url.clone(),
                code,
            };
            let _ = writeln!(stderr, "ptuf update: {err}");
            return 1;
        },
        Err(source) => {
            // Curl on Unix is the most common missing prerequisite — surface
            // the friendly `CurlMissing` text rather than a raw spawn error.
            let mapped =
                if plan.download.program == "curl" && source.kind() == io::ErrorKind::NotFound {
                    UpdateError::CurlMissing
                } else {
                    UpdateError::UpdaterSpawn {
                        program: plan.download.program.clone(),
                        source,
                    }
                };
            let _ = writeln!(stderr, "ptuf update: {mapped}");
            return 1;
        },
    }

    if let Some(verify) = plan.verify.as_ref() {
        let verify_args: Vec<&str> = verify.args.iter().map(String::as_str).collect();
        match spawner.run_inherited(&verify.program, &verify_args) {
            Ok(0) => {},
            Ok(code) => {
                let err = UpdateError::AttestationFailed {
                    tag: tag.to_string(),
                    tmp_path: plan.tmp_path.clone(),
                    code,
                };
                let _ = writeln!(stderr, "ptuf update: {err}");
                return 1;
            },
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let err = UpdateError::AttestationToolMissing {
                    tmp_path: plan.tmp_path.clone(),
                };
                let _ = writeln!(stderr, "ptuf update: {err}");
                return 1;
            },
            Err(source) => {
                let mapped = UpdateError::UpdaterSpawn {
                    program: verify.program.clone(),
                    source,
                };
                let _ = writeln!(stderr, "ptuf update: {mapped}");
                return 1;
            },
        }
    } else {
        let _ = writeln!(
            stderr,
            "ptuf update: WARNING — running prebuilt installer without attestation verification (--skip-attestation set)",
        );
    }

    let exec_args: Vec<&str> = plan.execute.args.iter().map(String::as_str).collect();
    let exec_code = match spawner.run_inherited(&plan.execute.program, &exec_args) {
        Ok(c) => c,
        Err(source) => {
            let mapped = UpdateError::UpdaterSpawn {
                program: plan.execute.program.clone(),
                source,
            };
            let _ = writeln!(stderr, "ptuf update: {mapped}");
            return 1;
        },
    };
    if exec_code != 0 {
        let err = UpdateError::UpdaterExitCode {
            program: plan.execute.program.clone(),
            code: exec_code,
        };
        let _ = writeln!(stderr, "ptuf update: {err}");
        return 1;
    }

    // Best-effort cleanup on success. Failure to remove (eg. a separate
    // process holding the file open) is not a hard error — the script
    // already ran.
    let _ = std::fs::remove_file(&plan.tmp_path);
    if let Some(parent) = plan.tmp_path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
    0
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::exe::FakeExeLocator;
    use super::spawn::SpawnOutcome;
    use super::spawn::testing::{RecordingSpawner, ok, ok_with_stderr};
    use super::*;

    fn cargo_locator(cargo_home: PathBuf) -> FakeExeLocator {
        FakeExeLocator {
            exe: cargo_home.join("bin").join("ptuf"),
            cargo_home: Some(cargo_home),
        }
    }

    fn system_locator() -> FakeExeLocator {
        // Paths chosen so they cannot exist on a test runner; canonicalize
        // will fall back to the literal strings, keeping the comparison
        // deterministic.
        FakeExeLocator {
            exe: PathBuf::from("/ptuf-test/system/usr/local/bin/ptuf"),
            cargo_home: Some(PathBuf::from("/ptuf-test/system/home/.cargo")),
        }
    }

    fn redirect_headers(tag: &str) -> String {
        format!(
            "HTTP/2 302\r\nlocation: https://github.com/watany-dev/ptuf/releases/tag/{tag}\r\n\r\n",
        )
    }

    /// Tag one patch ahead of the crate under test so update paths run instead
    /// of the already-up-to-date fast exit.
    fn pinned_upgrade_versions() -> (String, String) {
        let current = env!("CARGO_PKG_VERSION");
        let segments: Vec<&str> = current.split('.').collect();
        let normalised = if segments.len() == 3 {
            let patch = segments[2].parse::<u32>().unwrap_or(0).saturating_add(1);
            format!("{}.{}.{}", segments[0], segments[1], patch)
        } else {
            "99.0.0".to_string()
        };
        (format!("v{normalised}"), normalised)
    }

    #[test]
    fn parse_redirect_tag_extracts_tag_with_crlf() {
        let body = redirect_headers("v0.2.0");
        assert_eq!(parse_redirect_tag(&body).unwrap(), "v0.2.0");
    }

    #[test]
    fn parse_redirect_tag_handles_uppercase_header_name() {
        let body = "HTTP/2 302\r\nLOCATION: https://github.com/watany-dev/ptuf/releases/tag/v9.9.9\r\n\r\n";
        assert_eq!(parse_redirect_tag(body).unwrap(), "v9.9.9");
    }

    #[test]
    fn parse_redirect_tag_picks_last_location_when_multi_hop() {
        let body = "HTTP/2 301\r\nlocation: https://example.com/intermediate\r\n\r\nHTTP/2 302\r\nlocation: https://github.com/watany-dev/ptuf/releases/tag/v1.2.3\r\n\r\n";
        assert_eq!(parse_redirect_tag(body).unwrap(), "v1.2.3");
    }

    #[test]
    fn parse_redirect_tag_strips_trailing_slash() {
        let body =
            "HTTP/2 302\r\nlocation: https://github.com/watany-dev/ptuf/releases/tag/v0.0.1/\r\n";
        assert_eq!(parse_redirect_tag(body).unwrap(), "v0.0.1");
    }

    #[test]
    fn parse_redirect_tag_rejects_when_no_location() {
        let body = "HTTP/2 200\r\ncontent-type: text/html\r\n\r\n";
        let err = parse_redirect_tag(body).expect_err("must reject");
        assert!(matches!(err, UpdateError::LatestTagParse(_)));
    }

    #[test]
    fn parse_redirect_tag_rejects_non_release_tag_url() {
        let body = "HTTP/2 302\r\nlocation: https://example.com/elsewhere\r\n\r\n";
        let err = parse_redirect_tag(body).expect_err("must reject");
        assert!(matches!(err, UpdateError::LatestTagParse(_)));
    }

    #[test]
    fn parse_redirect_tag_rejects_empty_tag() {
        let body = "HTTP/2 302\r\nlocation: https://github.com/watany-dev/ptuf/releases/tag/\r\n";
        let err = parse_redirect_tag(body).expect_err("must reject");
        assert!(matches!(err, UpdateError::LatestTagParse(_)));
    }

    #[test]
    fn select_strategy_picks_prebuilt_for_system_install() {
        let spawner = RecordingSpawner::new(vec![]);
        let locator = system_locator();
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::PrebuiltInstaller);
        assert!(warning.is_none());
        assert!(spawner.calls().is_empty(), "no PATH lookup needed");
    }

    #[test]
    fn select_strategy_picks_cargo_when_under_cargo_bin_and_cargo_present() {
        let spawner = RecordingSpawner::new(vec![ok("cargo 1.93.0\n")]);
        let locator = cargo_locator(PathBuf::from("/ptuf-test/cargohome/.cargo"));
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::CargoInstall);
        assert!(warning.is_none());
        let calls = spawner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, "cargo");
        assert_eq!(calls[0].args, vec!["--version".to_string()]);
    }

    #[test]
    fn select_strategy_falls_back_when_cargo_missing() {
        let spawner = RecordingSpawner::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let locator = cargo_locator(PathBuf::from("/ptuf-test/cargohome/.cargo"));
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::PrebuiltInstaller);
        let warning = warning.expect("warning must be emitted on fallback");
        assert!(warning.contains("cargo not found"), "warning: {warning}");
    }

    #[test]
    fn select_strategy_falls_back_when_cargo_returns_nonzero() {
        let spawner = RecordingSpawner::new(vec![ok_with_stderr(127, "cargo: command failed")]);
        let locator = cargo_locator(PathBuf::from("/ptuf-test/cargohome/.cargo"));
        let (strategy, _warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::PrebuiltInstaller);
    }

    #[test]
    fn select_strategy_detects_npm_managed_binary() {
        let spawner = RecordingSpawner::new(vec![]);
        let locator = FakeExeLocator {
            exe: PathBuf::from(
                "/ptuf-test/project/node_modules/@watany-dev/ptuf-cli-linux-x64-gnu/bin/ptuf",
            ),
            cargo_home: None,
        };
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::ExternallyManaged(PackageManager::Npm));
        let warning = warning.expect("npm-managed binary must explain the updater");
        assert!(warning.contains("npm update"), "warning: {warning}");
        assert!(
            spawner.calls().is_empty(),
            "npm detection must not probe cargo"
        );
    }

    #[test]
    fn run_refuses_npm_managed_update_before_fetching_latest() {
        let spawner = RecordingSpawner::new(vec![]);
        let locator = FakeExeLocator {
            exe: PathBuf::from(
                "/ptuf-test/project/node_modules/@watany-dev/ptuf-cli-linux-x64-gnu/bin/ptuf",
            ),
            cargo_home: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_platform(
            UpdateOptions::default(),
            &spawner,
            &locator,
            Platform::Unix,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert_eq!(out.len(), 0);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("npm update"), "stderr: {err_s}");
        assert!(
            spawner.calls().is_empty(),
            "npm-managed update must not fetch latest or run installers"
        );
    }

    #[test]
    fn build_installer_command_cargo_passes_version_without_v() {
        let cmd = build_installer_command(Strategy::CargoInstall, "v0.3.1", Platform::Unix);
        assert_eq!(
            cmd.args,
            vec![
                "install".to_string(),
                "ptuf".to_string(),
                "--locked".to_string(),
                "--force".to_string(),
                "--version".to_string(),
                "0.3.1".to_string(),
            ],
        );
    }

    #[test]
    fn build_installer_command_externally_managed_is_empty() {
        let cmd = build_installer_command(
            Strategy::ExternallyManaged(PackageManager::Npm),
            "v0.3.1",
            Platform::Unix,
        );
        assert_eq!(cmd.program.len(), 0);
        assert_eq!(cmd.args.len(), 0);
    }

    #[test]
    fn build_prebuilt_plan_unix_includes_curl_download_and_sh_execute() {
        let tmp = PathBuf::from("/tmp/ptuf-test-installer.sh");
        let plan = build_prebuilt_plan("v0.2.0", Platform::Unix, &tmp, true);
        assert_eq!(plan.download.program, "curl");
        assert!(plan.download.args.contains(&"--proto".to_string()));
        assert!(plan.download.args.contains(&"=https".to_string()));
        assert!(plan.download.args.contains(&"--tlsv1.2".to_string()));
        assert!(plan.download.args.contains(&"-fLsS".to_string()));
        assert!(plan.download.args.contains(&"-o".to_string()));
        assert!(
            plan.download
                .args
                .contains(&tmp.to_string_lossy().into_owned())
        );
        assert!(
            plan.url
                .contains("releases/download/v0.2.0/ptuf-installer.sh"),
            "url: {}",
            plan.url
        );
        assert_eq!(plan.execute.program, "sh");
        assert_eq!(plan.execute.args, vec![tmp.to_string_lossy().into_owned()]);
        assert_eq!(plan.tmp_path, tmp);
    }

    #[test]
    fn build_prebuilt_plan_windows_uses_iwr_and_powershell_file() {
        let tmp = PathBuf::from("C\\:tmp\\ptuf.ps1");
        let plan = build_prebuilt_plan("v0.2.0", Platform::Windows, &tmp, true);
        assert_eq!(plan.download.program, "powershell");
        let cmd = &plan.download.args[2];
        assert!(cmd.contains("iwr -useb"), "cmd: {cmd}");
        assert!(
            cmd.contains("ptuf-installer.ps1"),
            "cmd should reference the ps1 url: {cmd}"
        );
        assert!(cmd.contains("-OutFile"), "cmd should write to file: {cmd}");
        assert_eq!(plan.execute.program, "powershell");
        assert!(plan.execute.args.contains(&"-File".to_string()));
        assert!(
            plan.execute
                .args
                .contains(&tmp.to_string_lossy().into_owned()),
        );
    }

    #[test]
    fn powershell_download_command_quotes_url_and_path() {
        // #332: defense in depth behind `is_release_tag`.
        let tmp = PathBuf::from("C:\\Users\\o'brien\\ptuf.ps1");
        let plan = build_prebuilt_plan("v1';calc;'", Platform::Windows, &tmp, true);
        let cmd = &plan.download.args[2];
        assert!(cmd.contains("v1'';calc;''"), "cmd: {cmd}");
        assert!(cmd.contains("o''brien"), "cmd: {cmd}");
    }

    #[test]
    fn is_release_tag_accepts_only_versions() {
        for ok in [
            "v0.2.0",
            "0.2.0",
            "v10.20.30",
            "v1.2.3-rc.1",
            "1.0.0-beta-2",
        ] {
            assert!(is_release_tag(ok), "{ok}");
        }
        for bad in [
            "",
            "v1",
            "v1.2",
            "v1.2.3.4",
            "latest",
            "v1';Start-Process calc;'",
            "../v1.2.3",
            "v1.2.3/../../x",
            "v1.2.3-",
            "v1.2.3 ",
            "v1..3",
            "v1.2.x",
        ] {
            assert!(!is_release_tag(bad), "{bad:?}");
        }
    }

    #[test]
    fn run_rejects_invalid_pinned_version() {
        let spawner = RecordingSpawner::new(vec![]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_platform(
            UpdateOptions {
                version: Some("v1';Start-Process calc;'".to_string()),
                force: true,
                ..UpdateOptions::default()
            },
            &spawner,
            &system_locator(),
            Platform::Windows,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("invalid release version"));
        assert!(
            spawner.calls().iter().all(|c| c.program != "powershell"),
            "no installer step may run",
        );
    }

    #[test]
    fn run_rejects_invalid_redirect_tag() {
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers("v1.2.3/../../evil"))]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_platform(
            UpdateOptions {
                force: true,
                ..UpdateOptions::default()
            },
            &spawner,
            &system_locator(),
            Platform::Unix,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("invalid release version"));
    }

    #[test]
    fn installer_tmp_dirs_are_fresh_and_private() {
        // #331: two calls never share a directory, and an existing
        // directory is refused rather than reused.
        let a = installer_tmp_path(Platform::Unix);
        let b = installer_tmp_path(Platform::Unix);
        assert_ne!(a.parent(), b.parent());
        let dir = tempfile::TempDir::new().expect("tempdir");
        let planted = dir.path().join("planted");
        std::fs::create_dir(&planted).expect("plant");
        assert_eq!(
            create_private_dir(&planted).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists,
        );
        let fresh = dir.path().join("fresh");
        create_private_dir(&fresh).expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&fresh)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "mode {mode:o}");
        }
    }

    #[test]
    fn build_prebuilt_plan_verifies_the_installer_of_the_requested_tag() {
        for platform in [Platform::Unix, Platform::Windows] {
            let plan =
                build_prebuilt_plan("v0.2.0", platform, Path::new("/tmp/ptuf-installer"), false);
            let verify = plan
                .verify
                .expect("verify must be present when not skipped");
            assert_eq!(verify.program, "gh");
            assert_eq!(
                verify.args,
                [
                    "attestation",
                    "verify",
                    "/tmp/ptuf-installer",
                    "--repo",
                    "watany-dev/ptuf",
                    "--source-ref",
                    "refs/tags/v0.2.0",
                ],
                "{platform:?}",
            );
        }
    }

    #[test]
    fn build_prebuilt_plan_skips_verify_when_skip_attestation_true() {
        let tmp = PathBuf::from("/tmp/ptuf-installer.sh");
        let plan = build_prebuilt_plan("v0.2.0", Platform::Unix, &tmp, true);
        assert!(plan.verify.is_none(), "verify must be None when skipped");
    }

    #[test]
    fn run_check_only_does_not_invoke_updater() {
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers("v9.9.9"))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: true,
            version: None,
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(spawner.calls().len(), 1);
        assert_eq!(spawner.calls()[0].program, "curl");
        let stdout = String::from_utf8_lossy(&out);
        assert!(stdout.contains("latest:  9.9.9"), "stdout: {stdout}");
        assert!(stdout.contains("update available"), "stdout: {stdout}");
    }

    #[test]
    fn run_check_reports_up_to_date() {
        let current = env!("CARGO_PKG_VERSION");
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers(&format!("v{current}")))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: true,
            version: None,
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0);
        let stdout = String::from_utf8_lossy(&out);
        assert!(stdout.contains("up to date"), "stdout: {stdout}");
    }

    #[test]
    fn run_already_up_to_date_skips_updater() {
        let current = env!("CARGO_PKG_VERSION");
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers(&format!("v{current}")))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions::default();
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(spawner.calls().len(), 1, "only the curl probe should run");
        let stdout = String::from_utf8_lossy(&out);
        assert!(stdout.contains("already up to date"), "stdout: {stdout}");
    }

    #[test]
    fn run_force_reinstalls_even_when_up_to_date() {
        let current = env!("CARGO_PKG_VERSION");
        let spawner = RecordingSpawner::new(vec![
            ok(&redirect_headers(&format!("v{current}"))),
            ok(""),
            ok(""),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: None,
            force: true,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(calls.len(), 3, "curl probe + curl download + sh execute");
        assert_eq!(calls[1].program, "curl");
        assert_eq!(calls[2].program, "sh");
    }

    #[test]
    fn run_version_pin_skips_latest_lookup() {
        let spawner = RecordingSpawner::new(vec![ok(""), ok("")]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some("v9.9.9".to_string()),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            2,
            "no curl probe when version is pinned; download + execute remain",
        );
        assert_eq!(calls[0].program, "curl");
        let download_url = calls[0]
            .args
            .last()
            .expect("download URL is the last curl arg");
        assert!(
            download_url.contains("releases/download/v9.9.9/ptuf-installer.sh"),
            "download URL: {download_url}",
        );
        assert_eq!(calls[1].program, "sh");
    }

    #[test]
    fn run_cargo_strategy_invokes_cargo_install_force() {
        let cargo_home = PathBuf::from("/ptuf-test/cargohome/.cargo");
        let spawner = RecordingSpawner::new(vec![
            ok("cargo 1.93.0\n"),
            ok(&redirect_headers("v9.9.9")),
            ok(""),
        ]);
        let locator = cargo_locator(cargo_home);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions::default();
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(calls.len(), 3, "curl + cargo --version + cargo install");
        assert_eq!(calls[2].program, "cargo");
        assert_eq!(
            calls[2].args,
            vec![
                "install".to_string(),
                "ptuf".to_string(),
                "--locked".to_string(),
                "--force".to_string(),
                "--version".to_string(),
                "9.9.9".to_string(),
            ],
        );
    }

    #[test]
    fn run_cargo_strategy_with_version_pin_passes_version() {
        let (tag, normalised) = pinned_upgrade_versions();
        let cargo_home = PathBuf::from("/ptuf-test/cargohome/.cargo");
        let spawner = RecordingSpawner::new(vec![ok("cargo 1.93.0\n"), ok("")]);
        let locator = cargo_locator(cargo_home);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(tag),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(calls[1].program, "cargo");
        assert!(calls[1].args.contains(&"--version".to_string()));
        assert!(calls[1].args.contains(&normalised));
    }

    #[test]
    fn run_curl_missing_is_friendly_error() {
        let spawner = RecordingSpawner::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions::default();
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("requires curl on PATH"), "stderr: {err_s}");
    }

    #[test]
    fn run_updater_exit_code_is_normalised_to_one() {
        // The installer's own stdout/stderr are inherited (kernel
        // forwards them to the user terminal), so the test only needs
        // to verify that ptuf maps the non-zero exit to 1 and emits a
        // friendly summary on its own stderr.
        let spawner = RecordingSpawner::new(vec![
            ok(&redirect_headers("v9.9.9")),
            ok(""),
            Ok(SpawnOutcome {
                exit_code: 7,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: None,
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("exited with status 7"), "stderr: {err_s}");
    }

    #[test]
    fn strategy_label_distinguishes_variants() {
        assert_eq!(Strategy::CargoInstall.label(), "cargo install");
        assert_eq!(Strategy::PrebuiltInstaller.label(), "prebuilt installer");
        assert_eq!(
            Strategy::ExternallyManaged(PackageManager::Npm).label(),
            "npm"
        );
    }

    #[test]
    fn run_latest_tag_fetch_failure_propagates() {
        let spawner = RecordingSpawner::new(vec![ok_with_stderr(22, "curl: 22 Not Found")]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions::default();
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(
            err_s.contains("failed to fetch latest release tag"),
            "stderr: {err_s}",
        );
    }

    #[test]
    fn update_error_display_round_trips_for_every_variant() {
        let cases: Vec<UpdateError> = vec![
            UpdateError::CurlMissing,
            UpdateError::LatestTagFetch {
                exit_code: 22,
                stderr: "boom".to_string(),
            },
            UpdateError::LatestTagFetch {
                exit_code: 22,
                stderr: String::new(),
            },
            UpdateError::LatestTagParse("bad".to_string()),
            UpdateError::UpdaterSpawn {
                program: "sh".to_string(),
                source: io::Error::from(io::ErrorKind::NotFound),
            },
            UpdateError::UpdaterExitCode {
                program: "cargo".to_string(),
                code: 7,
            },
            UpdateError::AttestationToolMissing {
                tmp_path: PathBuf::from("/tmp/ptuf-installer.sh"),
            },
            UpdateError::AttestationFailed {
                tag: "v0.2.0".to_string(),
                tmp_path: PathBuf::from("/tmp/ptuf-installer.sh"),
                code: 1,
            },
            UpdateError::DownloadFailed {
                url: "https://example.com/installer.sh".to_string(),
                code: 22,
            },
            UpdateError::InvalidTag("v1';x".to_string()),
        ];
        for err in cases {
            let s = err.to_string();
            assert!(!s.is_empty(), "Display must produce text for {err:?}");
        }
    }

    #[test]
    fn platform_host_picks_a_valid_variant() {
        let p = Platform::host();
        assert!(matches!(p, Platform::Unix | Platform::Windows));
    }

    #[test]
    fn run_falls_back_with_warning_when_cargo_bin_but_no_cargo() {
        let cargo_home = PathBuf::from("/ptuf-test/cargohome/.cargo");
        let spawner = RecordingSpawner::new(vec![
            Err(io::Error::from(io::ErrorKind::NotFound)),
            ok(&redirect_headers("v9.9.9")),
            ok(""),
            ok(""),
        ]);
        let locator = cargo_locator(cargo_home);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: None,
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("cargo not found"), "stderr: {err_s}");
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            4,
            "curl probe + cargo --version probe + curl download + sh installer",
        );
        assert_eq!(calls[2].program, "curl");
        assert_eq!(calls[3].program, "sh");
    }

    #[test]
    fn update_error_source_chains_for_io_variants() {
        let err = UpdateError::UpdaterSpawn {
            program: "sh".to_string(),
            source: io::Error::from(io::ErrorKind::NotFound),
        };
        assert!(std::error::Error::source(&err).is_some());
        let err = UpdateError::CurlMissing;
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn cmp_versions_follows_semver_precedence() {
        // Strictly ascending; the pre-release run is the SemVer 2.0.0 §11
        // example.
        let ascending = [
            "0.7.1-rc.1",
            "0.7.1",
            "0.8.0-rc.1",
            "0.8.0-rc.2",
            "0.8.0-rc.10",
            "0.8.0",
            "0.10.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.99999999999999999998",
            "1.0.99999999999999999999",
        ];
        for (i, a) in ascending.iter().enumerate() {
            for (j, b) in ascending.iter().enumerate() {
                assert_eq!(cmp_versions(a, b), i.cmp(&j), "{a} vs {b}");
            }
        }
        assert_eq!(cmp_versions("0.07.1", "0.7.1"), Ordering::Equal);
    }

    #[test]
    fn run_refuses_older_latest_without_force() {
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers("v0.0.1"))]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_platform(
            UpdateOptions::default(),
            &spawner,
            &system_locator(),
            Platform::Unix,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert_eq!(spawner.calls().len(), 1, "only the curl probe should run");
        let err_s = String::from_utf8_lossy(&err);
        assert!(
            err_s.contains("newer than the latest release 0.0.1; pass --force"),
            "stderr: {err_s}",
        );
    }

    #[test]
    fn run_check_reports_older_latest() {
        let spawner = RecordingSpawner::new(vec![ok(&redirect_headers("v0.0.1"))]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: true,
            ..UpdateOptions::default()
        };
        let code = run_with_platform(
            opts,
            &spawner,
            &system_locator(),
            Platform::Unix,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8_lossy(&out);
        assert!(
            stdout.contains("installed version is newer than the latest release"),
            "stdout: {stdout}",
        );
        assert!(!stdout.contains("update available"), "stdout: {stdout}");
    }

    #[test]
    fn run_refuses_downgrade_without_force() {
        // current is `env!("CARGO_PKG_VERSION")`. Pin to v0.0.1 — strictly
        // older — and verify ptuf refuses without invoking any updater.
        let spawner = RecordingSpawner::new(vec![]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some("v0.0.1".to_string()),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        assert!(spawner.calls().is_empty(), "no updater must be spawned");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("refusing to downgrade"), "stderr: {err_s}");
        assert!(err_s.contains("--force"), "stderr: {err_s}");
    }

    #[test]
    fn run_allows_downgrade_with_force() {
        let spawner = RecordingSpawner::new(vec![ok(""), ok("")]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some("v0.0.1".to_string()),
            force: true,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            2,
            "installer should download + execute with --force"
        );
        assert_eq!(calls[0].program, "curl");
        assert_eq!(calls[1].program, "sh");
    }

    #[test]
    fn run_refuses_prerelease_of_the_installed_version() {
        let current = env!("CARGO_PKG_VERSION");
        let spawner = RecordingSpawner::new(vec![]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            version: Some(format!("v{current}-rc.1")),
            ..UpdateOptions::default()
        };
        let code = run_with_platform(
            opts,
            &spawner,
            &system_locator(),
            Platform::Unix,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert!(spawner.calls().is_empty(), "no updater must be spawned");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("refusing to downgrade"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_invokes_curl_then_gh_then_sh_when_attestation_required() {
        // version pin skips the latest-tag probe, so the 3 spawns we
        // observe are exactly the new download / verify / execute pipeline.
        let spawner = RecordingSpawner::new(vec![ok(""), ok(""), ok("")]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(calls.len(), 3, "curl download + gh verify + sh execute");
        assert_eq!(calls[0].program, "curl");
        assert_eq!(calls[1].program, "gh");
        assert!(calls[1].args.contains(&"attestation".to_string()));
        assert!(calls[1].args.contains(&"verify".to_string()));
        assert!(calls[1].args.contains(&"--repo".to_string()));
        assert!(calls[1].args.contains(&"watany-dev/ptuf".to_string()));
        assert_eq!(calls[2].program, "sh");
    }

    #[test]
    fn run_prebuilt_fails_when_gh_missing_and_not_skipped() {
        // gh NotFound on the verify step must hard-fail before sh runs and
        // surface the friendly install / --skip-attestation hint.
        let spawner =
            RecordingSpawner::new(vec![ok(""), Err(io::Error::from(io::ErrorKind::NotFound))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let calls = spawner.calls();
        assert_eq!(calls.len(), 2, "execute must not run when gh is missing");
        assert_eq!(calls[0].program, "curl");
        assert_eq!(calls[1].program, "gh");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("--skip-attestation"), "stderr: {err_s}");
        assert!(
            err_s.contains("install GitHub CLI") || err_s.contains("gh"),
            "stderr: {err_s}",
        );
    }

    #[test]
    fn run_prebuilt_warns_when_attestation_is_skipped() {
        let spawner = RecordingSpawner::new(vec![ok(""), ok("")]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            2,
            "gh must not run when --skip-attestation is set"
        );
        assert_eq!(calls[0].program, "curl");
        assert_eq!(calls[1].program, "sh");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("WARNING"), "stderr: {err_s}");
        assert!(
            err_s.contains("attestation"),
            "WARNING must mention attestation: {err_s}",
        );
    }

    #[test]
    fn run_prebuilt_fails_when_attestation_verify_returns_nonzero() {
        let (tag, _) = pinned_upgrade_versions();
        let spawner = RecordingSpawner::new(vec![
            ok(""),
            Ok(SpawnOutcome {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            2,
            "execute must not run when attestation fails"
        );
        assert_eq!(calls[1].program, "gh");
        let err_s = String::from_utf8_lossy(&err);
        assert!(
            err_s.contains("gh attestation verify rejected"),
            "stderr: {err_s}",
        );
        assert!(err_s.contains(&tag), "stderr: {err_s}");
        assert!(err_s.contains("gh 2.68.0"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_fails_when_download_returns_nonzero() {
        let spawner = RecordingSpawner::new(vec![Ok(SpawnOutcome {
            exit_code: 22,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let calls = spawner.calls();
        assert_eq!(
            calls.len(),
            1,
            "verify / execute must not run after download failure"
        );
        assert_eq!(calls[0].program, "curl");
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("failed to download"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_fails_with_friendly_curl_missing_on_unix_download_spawn_notfound() {
        // Reaches `plan.download.program == "curl"` && NotFound arm so the
        // user sees the same `CurlMissing` text the latest-tag probe uses.
        let spawner = RecordingSpawner::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("requires curl on PATH"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_fails_with_updater_spawn_error_on_windows_download_spawn_notfound() {
        // Windows download (powershell) NotFound must NOT collapse to
        // CurlMissing — the friendly branch is curl-specific.
        let spawner = RecordingSpawner::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(
            opts,
            &spawner,
            &locator,
            Platform::Windows,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(
            err_s.contains("powershell") && err_s.contains("failed to launch"),
            "stderr: {err_s}",
        );
    }

    #[test]
    fn run_prebuilt_fails_with_updater_spawn_error_when_verify_spawn_io_error_other() {
        // gh present but the spawn itself raises a non-NotFound IO error
        // (eg. PermissionDenied) — must route through UpdaterSpawn, not
        // the friendly AttestationToolMissing branch.
        let spawner = RecordingSpawner::new(vec![
            ok(""),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("gh"), "stderr: {err_s}");
        assert!(err_s.contains("failed to launch"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_fails_when_execute_spawn_errors_after_verify() {
        // Download + verify succeed but `sh` itself fails to spawn —
        // must surface the UpdaterSpawn variant.
        let spawner = RecordingSpawner::new(vec![
            ok(""),
            ok(""),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("sh"), "stderr: {err_s}");
        assert!(err_s.contains("failed to launch"), "stderr: {err_s}");
    }

    #[test]
    fn run_prebuilt_fails_when_execute_returns_nonzero() {
        // Full pipeline runs but the installer script exits non-zero.
        let spawner = RecordingSpawner::new(vec![
            ok(""),
            ok(""),
            Ok(SpawnOutcome {
                exit_code: 42,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
        ]);
        let locator = system_locator();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: false,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("exited with status 42"), "stderr: {err_s}");
    }

    #[test]
    fn run_cargo_strategy_fails_when_cargo_spawn_errors() {
        // The cargo strategy is reached after the `cargo --version` probe
        // succeeds, but the actual `cargo install` spawn raises an IO
        // error. Exercises the run_inherited_step error branch.
        let cargo_home = PathBuf::from("/ptuf-test/strategy/.cargo");
        let spawner = RecordingSpawner::new(vec![
            ok("cargo 1.93.0 (abc 2026-01-01)"),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]);
        let locator = cargo_locator(cargo_home);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = UpdateOptions {
            check: false,
            version: Some(pinned_upgrade_versions().0),
            force: false,
            skip_attestation: true,
        };
        let code = run_with_platform(opts, &spawner, &locator, Platform::Unix, &mut out, &mut err);
        assert_eq!(code, 1);
        let err_s = String::from_utf8_lossy(&err);
        assert!(err_s.contains("cargo"), "stderr: {err_s}");
        assert!(err_s.contains("failed to launch"), "stderr: {err_s}");
    }

    #[test]
    fn select_strategy_returns_prebuilt_when_cargo_home_missing() {
        // `cargo_home: None` short-circuits before the `cargo --version`
        // probe and routes to the prebuilt strategy without warning.
        let spawner = RecordingSpawner::new(vec![]);
        let locator = FakeExeLocator {
            exe: PathBuf::from("/usr/local/bin/ptuf"),
            cargo_home: None,
        };
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::PrebuiltInstaller);
        assert!(warning.is_none());
        assert!(
            spawner.calls().is_empty(),
            "cargo --version must not run when cargo_home is unknown"
        );
    }

    #[test]
    fn select_strategy_returns_prebuilt_when_current_exe_errors() {
        // current_exe() failing (eg. on stripped binaries) routes to the
        // safe prebuilt fallback rather than panicking.
        struct ErroringLocator;
        impl ExeLocator for ErroringLocator {
            fn current_exe(&self) -> io::Result<PathBuf> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn cargo_home(&self) -> Option<PathBuf> {
                Some(PathBuf::from("/tmp/.cargo"))
            }
        }
        let spawner = RecordingSpawner::new(vec![]);
        let locator = ErroringLocator;
        let (strategy, warning) = select_strategy(&spawner, &locator);
        assert_eq!(strategy, Strategy::PrebuiltInstaller);
        assert!(warning.is_none());
    }

    // `proptest::prelude::*` would glob in a `Strategy` trait that collides
    // with this module's `Strategy` enum.
    use proptest::collection::vec;
    use proptest::prelude::{prop_assert_eq, prop_assert_ne, proptest};

    // Release tags without the `v` or leading zeros. Small alphabets
    // make equal and near-equal pairs common.
    fn release_version() -> impl proptest::strategy::Strategy<Value = String> {
        "(0|1|2|10)\\.(0|1|10)\\.(0|1|10)(-(rc|a|1|2|10)(\\.(rc|a|1|2|10)){0,2})?"
    }

    proptest! {
        #[test]
        fn pbt_cmp_versions_is_antisymmetric(
            a in release_version(),
            b in release_version(),
        ) {
            prop_assert_eq!(cmp_versions(&a, &b), cmp_versions(&b, &a).reverse());
            prop_assert_eq!(cmp_versions(&a, &b) == Ordering::Equal, a == b);
        }

        #[test]
        fn pbt_cmp_versions_is_transitive(
            a in release_version(),
            b in release_version(),
            c in release_version(),
        ) {
            let ab = cmp_versions(&a, &b);
            let bc = cmp_versions(&b, &c);
            if ab != Ordering::Greater && bc != Ordering::Greater {
                prop_assert_ne!(cmp_versions(&a, &c), Ordering::Greater);
            }
        }

        // A well-formed `releases/tag/<TAG>` Location header round-trips
        // through `parse_redirect_tag` back to the original tag. The
        // noise lines carry no colon, so they never form competing
        // headers.
        #[test]
        fn pbt_parse_redirect_tag_recovers_well_formed_tag(
            tag in "[A-Za-z0-9.][A-Za-z0-9._-]{0,20}",
            noise in vec("[A-Za-z0-9 /-]{0,20}", 0..4),
        ) {
            let mut headers = String::new();
            for line in &noise {
                headers.push_str(line);
                headers.push_str("\r\n");
            }
            headers.push_str("location: ");
            headers.push_str(RELEASES_TAG_URL_PREFIX);
            headers.push_str(&tag);
            headers.push_str("\r\n\r\n");
            prop_assert_eq!(parse_redirect_tag(&headers).ok(), Some(tag));
        }

        // `parse_redirect_tag` is total: arbitrary header text yields
        // `Ok` or `Err`, never a panic.
        #[test]
        fn pbt_parse_redirect_tag_is_total(
            headers in crate::testing::proptest::arbitrary_command(),
        ) {
            let _ = parse_redirect_tag(&headers);
        }
    }
}
