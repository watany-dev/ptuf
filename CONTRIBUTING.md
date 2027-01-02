# Contributing to ptuf

Thank you for considering a contribution. This document covers the
expectations for code, the local development workflow, and the release
mechanics that affect commercial-grade quality.

## Code of Conduct

Be respectful, on-topic, and stay within the project's scope (`docs/design/overview.md`).

## Development Workflow

### Required local checks

Run before every push:

```sh
make check
```

Node 24 is required to execute the generated OpenCode TypeScript plugins.

This runs the same gates that block CI. `make check` installs only
`cargo-deny` when missing; `tarpaulin` / fuzz / mutants / semver-checks
stay on their own Make targets.

| Step | What it checks |
| --- | --- |
| `fmt-check` | `cargo fmt -- --check` |
| `lint` | `cargo clippy --all-targets --locked -- -D warnings` |
| `test` | `cargo test --locked` |
| `test-opencode` | Installed v1/v2 TypeScript callback tests with the real CLI and failing subprocess fixtures |
| `doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked` |
| `deny` | `cargo deny check advisories licenses bans sources` |

CI additionally runs `tarpaulin` (95% coverage floor), an MSRV build on Rust
1.93.0 (`cargo build`, `cargo test --no-run`, and `cargo doc` — not merely
`cargo check`), `cargo-semver-checks` (public-API SemVer gate), `actionlint`,
`cargo-machete`, and `zizmor` (workflow security audit). A daily scheduled
`cargo deny check advisories` workflow (`audit.yml`) catches newly-published RustSec advisories outside the
PR loop, and a scheduled `Nightly` workflow runs coverage-guided fuzzing and
mutation testing (see below). The MSRV is the floor — do not raise it without
prior discussion.

### Property-Based Testing

`make pbt` runs every `proptest!` block at 10 000 cases (`PROPTEST_CASES`
override available). Run it before tagging a release.

### Heavy end-to-end tests

To verify actual OpenCode hosts on Linux/macOS, install both generations in
separate directories and run the host smoke test (Python 3.9+ and Git required):

```sh
npm install --prefix /tmp/ptuf-host-v1 opencode-ai@1.19.3
npm install --prefix /tmp/ptuf-host-v2 @opencode/cli@2.0.32
cargo build --locked
python3 scripts/smoke-opencode-hosts.py \
  --v1 /tmp/ptuf-host-v1/node_modules/.bin/opencode \
  --v2 /tmp/ptuf-host-v2/node_modules/.bin/opencode
```

This runs the real hosts and installed ptuf plugins with a local deterministic
model endpoint; no model account or API key is required. It checks preservation
of the installed generation through agentless init, safe shell
execution, rejection of `git reset --hard HEAD`, preservation of uncommitted
changes in disposable Git repositories, and ptuf audit records. Host stdout,
stderr, model requests, and results stay in the printed artifact directory.
This opt-in check is separate from `make check` because it requires both hosts.

`make e2e` runs the `#[ignore]`d subprocess suite in
`tests/e2e_heavy.rs`, exercising real-world ptuf invocation patterns
across eight axes (44 cases). The first four cover fd / tempfile leak
detection over 200 spawns, the 8 MiB stdin boundary, sequential and
parallel hook spawns sharing one audit file under `flock`, and a full
4-layer config + plugin + audit end-to-end build inside a tempdir. The
last four regression-detect crashes, hangs, and delays: output-contract
parity across adapters under `src/init/` (claude-code / codex / copilot / kiro /
cline / cursor / pi / opencode), pathological input (non-UTF-8, NUL bytes, deeply nested JSON and
bash, truncated envelopes, huge secret runs, long prefix-wrapper chains) that must fail closed,
per-call latency budgets, and repeated / adversarial `check`,
`plugin check`, `init`, and `update` subcommand runs. The `spawn`
harness is timeout-equipped: it polls `Child::try_wait()` so an
unbounded hang surfaces as a timeout *failure* rather than wedging
`make e2e`, and a child killed by a signal (a crash) is reported via
`SpawnOutcome::signal` — `assert_clean_exit` asserts against both. It is
excluded from `make check` (each axis takes minutes) and runs on the
nightly schedule via `.github/workflows/nightly.yml` (`make e2e` job);
run it locally before tagging a release. The target passes
`--test-threads=1`; the fd-leak and shared-audit axes interfere when run
in parallel.

### Fuzzing, mutation testing, and the bypass corpus

These layers run outside the PR gate (the `Nightly` workflow / on
demand) and are not part of `make check`:

- **Fuzzing** — `make fuzz` drives the targets in `fuzz/fuzz_targets/`
  with coverage-guided `cargo fuzz`. The `fuzz/` crate is a standalone
  workspace and needs a nightly toolchain; `make fuzz-soak FUZZ_TARGET=<name>`
  runs one target for longer. Crash reproducers belong in `fuzz/artifacts/`
  when they exist.
- **Mutation testing** — `make mutants` runs `cargo-mutants` over the
  decision core and the trust boundaries feeding it (`src/decision.rs`,
  `src/rules/**`, `src/engine/**`, `src/plugin/dsl.rs`,
  `src/facts/shell.rs`, `src/config/merge.rs`, `src/self_paths.rs`,
  `src/self_readers.rs`;
  scope in `.cargo/mutants.toml`). `make mutants-diff` mutates only the
  lines changed since `BASE` (default `origin/main`) and mirrors the PR `mutants-diff` job, which fails on a missed mutant.
  Deleting or weakening a test adds no mutant there; the nightly full run
  catches that.
  A surviving (`MISSED`) mutant marks a behaviour the test suite fails to
  verify — close it with an example-based test, or exclude an equivalent
  mutant in `.cargo/mutants.toml` with a comment saying why. A failed
  nightly run on `main` files or comments on one tracking issue. Triage
  lives in `docs/design/mutants-inventory.md`.
- **Script tests** — `make test-scripts` runs the stdlib-only unittests
  for `scripts/*.py` (`tests/scripts/`). Keep a script's judging logic in
  functions those tests can call. `make lint-scripts` runs ruff and
  shellcheck at the versions pinned in the `Makefile`; it needs
  [uv](https://docs.astral.sh/uv/), so it is not in `make check`. CI runs
  both targets in the `Test scripts` job.
- **Decision diff** — `make decision-diff` judges a few hundred thousand
  generated hook inputs with your tree and with `BASE` (default
  `origin/main`), and fails on any that got a weaker decision. CI runs it on
  every PR. Declare a false positive you fixed on purpose in `loosened.d/`
  ([format](loosened.d/README.md)); anything else it reports is a regression
  to fix.
- **Bypass corpus** — `tests/bypass/corpus.jsonl` is a version-controlled
  adversarial negative-security suite (`tests/bypass_corpus.rs`, run by
  the ordinary `cargo test` / `make check` `test` step). New bypasses
  found by fuzzing or audit are appended there.

`make semver` runs the public-API SemVer check locally (same comparison
as the PR `semver` job). The baseline is the last stable release tag
(`scripts/semver-baseline.sh`), not `origin/main`: after vX.Y.Z, the
first PR with a breaking public-API change bumps `Cargo.toml` to the next
minor (0.x) and every later breaking PR in the same cycle passes without
another bump. Do not bump the version in a PR unless the gate asks for it.

## Commit & PR Hygiene

- One logical change per PR. Mechanical refactors (Tidy First) go in their
  own PRs ahead of the behavioural change.
- Title in imperative mood (`fix:`, `feat:`, `refactor:` etc).
- Include a `test plan` section in the PR body.
- Do not edit `CHANGELOG.md`; add a file to [`changelog.d/`](changelog.d/README.md).
  CI fails a PR that changes `src/` without one.
- Squash-merge by default.

## Code Style

- `unsafe_code` is forbidden project-wide via `[lints.rust]` in
  `Cargo.toml` and `#![forbid(unsafe_code)]` in `src/lib.rs`.
- `unwrap()` / `expect()` are forbidden in non-test code (`unwrap_used` /
  `expect_used` are `deny` in `Cargo.toml` `[lints.clippy]`).
- Lint policy lives in `Cargo.toml` `[lints]`; do not restate individual
  lint levels here.

## Cross-Platform Code

`ptuf` targets Linux, macOS, and Windows. When introducing
platform-specific code:

- Use `#[cfg(target_os = "windows")]` (or `unix`/`macos`) at the **module
  or file boundary**, not inline `cfg!(...)` checks.
- Path handling must use `std::path::Path` / `PathBuf`. Never assume
  POSIX separators or case-sensitive comparisons.
- When a test mutates `std::env`, isolate it in a subprocess so it cannot
  leak into other tests.

## Releasing

Release mechanics live in [`docs/RELEASING.md`](docs/RELEASING.md).
GitHub, crates.io and npm settings that CI cannot see (branch ruleset,
required checks, environments) are listed in
[`docs/repository-settings.md`](docs/repository-settings.md).
The short version:

1. Bump `version` in `Cargo.toml` and collect `changelog.d/` into `CHANGELOG.md`
   (`python3 scripts/changelog.py release X.Y.Z`).
2. `git tag vX.Y.Z && git push --tags`.
3. The `Release` workflow builds the targets listed in `dist-workspace.toml`
   and publishes GitHub Release artifacts.
4. `Release` then starts the `Publish to crates.io` workflow, which runs
   `cargo publish`.

### Regenerating `release.yml`

`release.yml` is generated by `dist init` / `dist generate`, but it
carries several **manual hardening patches** that must survive every
regeneration. `dist-workspace.toml` sets `allow-dirty = ["ci"]` so
`dist generate` does not refuse to overwrite the file; the trade-off
is that you have to re-apply the patches by hand.

The current hand-patch set:

- Workflow-level `permissions: contents: read` (minimum), with
  per-job `permissions:` blocks granting only what each job needs
  (zizmor `excessive-permissions` requirement).
- A top-level `concurrency:` group keyed on `github.ref` with
  `cancel-in-progress` only on PRs, so a re-triggered tag never abandons
  partially-uploaded artifacts.
- `on.pull_request.paths`, which limits the PR builds of
  `pr-run-mode = "upload"` to the files that can break the packaging.
- The `build-local-artifacts` job runs `scripts/smoke-archive.py` on the archive
  it built, and the `npm-artifacts` job (PRs only) puts the npm packages
  together from all of them.
- The `plan` step uses `env: { IS_PR, REF_NAME }` instead of inline
  `${{ github.ref_name }}` to keep ref names out of shell template
  expansion (zizmor `template-injection`).
- The `plan` job runs `scripts/changelog.py tag` before anything is built, so a
  final tag with uncollected `changelog.d/` entries publishes nothing.
- Every third-party action is pinned to a full commit SHA with a
  trailing `# vX.Y.Z` comment.
- The `host` job creates canonical verified-install archives
  (`ptuf-x86_64-unknown-linux-musl.tar.gz`,
  `ptuf-aarch64-apple-darwin.tar.gz`,
  `ptuf-x86_64-pc-windows-msvc.zip`), generates `ptuf-${TAG}.spdx.json` in
  SPDX JSON format, writes `SHA256SUMS` for canonical archives/installers/SBOM,
  and runs separate `actions/attest` steps for provenance and SBOM before the
  GitHub Release is created.
- The `host` job permissions are limited to `contents: write`,
  `id-token: write`, `attestations: write`, and `artifact-metadata: write`.
- The provenance attestation uses only
  `subject-checksums: artifacts/SHA256SUMS`. The SBOM attestation uses the
  same `subject-checksums` plus
  `sbom-path: artifacts/ptuf-${TAG}.spdx.json`.
- crates.io publishing is **not** part of `release.yml`; it lives in
  `.github/workflows/publish-crates.yml`, started by the
  `dispatch-publish-crates` job after `host`. Keep that job, and do not re-add
  a `publish-crates-io` job, when regenerating.

`zizmor` audit suppressions for cargo-dist patterns that cannot currently be
patched live in `.github/zizmor.yml`.

### Bumping cargo-dist

```sh
# 1. Update dist-workspace.toml `cargo-dist-version`.
# 2. Install the matching dist binary locally and regenerate
#    (allow-dirty=["ci"] keeps `dist generate` from refusing):
dist init  # answer prompts as before, or `dist generate`
# 3. Re-apply the hardening patches listed above:
#    - workflow-level `permissions: contents: read`
#    - per-job `permissions:` blocks
#    - top-level `concurrency:` block
#    - `on.pull_request.paths`, the smoke step and the `npm-artifacts` job
#    - `plan` step env-based ref handling
#    - `plan` job changelog check
#    - SHA-pin every third-party action
#    - host job canonical archives, SPDX JSON SBOM, SHA256SUMS, and
#      separate provenance/SBOM actions/attest steps
# 4. Diff against the previous release.yml carefully (the
#    DO-NOT-REGENERATE header in release.yml lists the patch set).
# 5. Run `actionlint .github/workflows/release.yml`, `zizmor
#    .github/workflows/`, and `dist plan`.
# 6. Run the workflow on a tagged PR to validate end-to-end.
```

## Reporting Security Issues

See [SECURITY.md](SECURITY.md).
