.PHONY: build test test-opencode test-scripts lint-scripts changelog lint fmt fmt-check check clean coverage deny doc e2e bench pbt pbt-quick pbt-deep fuzz fuzz-soak mutants mutants-diff decision-diff semver tla formal-git formal-rm formal-shell formal-secrets formal-fetch kani tools tools-deny install-hooks

# Keep these aligned with .github/workflows/ci.yml and nightly.yml:
# - CARGO_DENY_VERSION must match the cargo-deny pinned in
#   EmbarkStudios/cargo-deny-action's Dockerfile (currently v2.0.17 -> 0.19.2).
# - CARGO_TARPAULIN_VERSION must match the `taiki-e/install-action` tool pin
#   in the coverage job.
# - CARGO_FUZZ / CARGO_MUTANTS / CARGO_NEXTEST / CARGO_SEMVER_CHECKS versions must match the
#   `taiki-e/install-action` tool pins in nightly.yml / the semver job.
CARGO_DENY_VERSION ?= 0.19.2
CARGO_TARPAULIN_VERSION ?= 0.35.1
CARGO_FUZZ_VERSION ?= 0.13.1
CARGO_MUTANTS_VERSION ?= 27.0.0
CARGO_NEXTEST_VERSION ?= 0.9.133
CARGO_SEMVER_CHECKS_VERSION ?= 0.50.0
KANI_VERSION ?= 0.68.0
RUFF_VERSION ?= 0.17.8
SHELLCHECK_PY_VERSION ?= 0.12.0.1

# When set to a non-empty value, `tools` only verifies presence and exits
# non-zero if a required binary is missing (no `cargo install`). Useful in CI
# or environments that pre-provision toolchains.
SKIP_TOOL_INSTALL ?=

build:
	cargo build --release --locked

test:
	cargo test --locked

# stdlib-only unittests for scripts/*.py (requires Python 3.10+).
# Not part of `make check`; CI runs it in the `test-scripts` job.
test-scripts:
	python3 -m unittest discover -s tests/scripts -p 'test_*.py'

# ruff (ruff.toml) and shellcheck over the helper scripts. Not part of
# `make check`, which would then need uv; CI runs it in the `test-scripts`
# job with UVX="pipx run --spec", since its runner has pipx and not uv.
UVX ?= uvx --from
lint-scripts:
	$(UVX) ruff==$(RUFF_VERSION) ruff check .
	$(UVX) shellcheck-py==$(SHELLCHECK_PY_VERSION) shellcheck scripts/*.sh scripts/hooks/*

# The PR's changelog entry (changelog.d/README.md), as CI checks it.
changelog:
	python3 scripts/changelog.py check --base $(BASE)

# Executes the generated TypeScript callbacks (requires Node 24).
test-opencode:
	cargo build --locked
	node --test tests/opencode_plugin.test.mjs

lint:
	cargo clippy --all-targets --locked -- -D warnings

fmt:
	cargo fmt

fmt-check:
	cargo fmt -- --check

coverage: tools
	cargo tarpaulin --out html --out json \
		--locked \
		--skip-clean \
		--fail-under 95 \
		--exclude-files "src/main.rs" \
		--exclude-files "src/testing/**" \
		--timeout 300 \
		-- --test-threads=1

deny:
	cargo deny check advisories licenses bans sources

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked

# Property-based testing tiers. Three case-count budgets that trade
# breadth for runtime so the same `proptest!` blocks can be exercised
# at the right depth for the layer they run in:
#   - `pbt-quick` (1024) ............ PR CI gate (`.github/workflows/ci.yml`).
#   - `pbt`        (10000) .......... default deep run, also nightly CI.
#   - `pbt-deep`  (100000) .......... pre-release / local soak; not on CI.
# Override per-tier with `make pbt-deep PBT_DEEP_CASES=N` etc.
PBT_QUICK_CASES ?= 1024
pbt-quick:
	PROPTEST_CASES=$(PBT_QUICK_CASES) cargo test --locked

PBT_CASES ?= 10000
pbt:
	PROPTEST_CASES=$(PBT_CASES) cargo test --locked

PBT_DEEP_CASES ?= 100000
pbt-deep:
	PROPTEST_CASES=$(PBT_DEEP_CASES) cargo test --locked

# Hook hot-path benchmarks (benches/hot_path.rs, harness-free / no
# extra dependencies). Builds the release binary first so the e2e tier
# can measure real spawn-to-exit latency. Not part of `make check`;
# run before/after performance-sensitive changes and compare output.
bench: build
	cargo bench --locked --bench hot_path

# Heavy E2E tests reproducing real-world ptuf invocation patterns
# (fd / tempfile leak checks, 8 MiB stdin boundary, sequential and
# parallel hook spawns, 4-layer config + plugin + audit end-to-end).
# Not part of `make check` because each axis takes minutes; intended
# for nightly CI and pre-release validation. `--test-threads=1` is
# required: the fd-leak axis and the shared-audit axis interfere if
# run in parallel.
e2e:
	cargo test --locked --test e2e_heavy -- --ignored --test-threads=1

# Coverage-guided fuzzing of the targets in `fuzz/fuzz_targets/`.
# `cargo fuzz` needs a nightly toolchain; the `fuzz/` crate is a
# standalone workspace so it never touches `make check`. Not part of
# `make check` — see nightly.yml.
#   - `fuzz` ........ short smoke run of every target (FUZZ_TIME each).
#   - `fuzz-soak` ... long single-target run for pre-release / triage.
FUZZ_TARGETS ?= fuzz_shell_parse fuzz_hook_pipeline fuzz_config_merge fuzz_plugin_dsl fuzz_copilot_parse fuzz_opencode_parse
FUZZ_TIME ?= 60
fuzz: tools
	@for t in $(FUZZ_TARGETS); do \
		echo "=== fuzz $$t ($(FUZZ_TIME)s) ==="; \
		cargo +nightly fuzz run $$t -- -max_total_time=$(FUZZ_TIME) -timeout=10 || exit 1; \
	done

FUZZ_TARGET ?= fuzz_shell_parse
FUZZ_SOAK_TIME ?= 3600
fuzz-soak: tools
	cargo +nightly fuzz run $(FUZZ_TARGET) -- -max_total_time=$(FUZZ_SOAK_TIME) -timeout=10

# Mutation testing of the decision core (scope set in .cargo/mutants.toml).
# Surfaces MISSED mutants — source changes the test suite fails to catch.
# Runs on stable; not part of `make check` — see nightly.yml.
#
# mutants:      full scope (nightly). Builds dominate the wall clock, so
#               debuginfo is dropped to keep each per-job build dir small
#               and linking fast. Narrow with ARGS, e.g.
#               ARGS="--no-config -f src/rules/destructive_rm.rs"
#               (`-f` is ignored while .cargo/mutants.toml sets
#               examine_globs). Results: mutants.out/.
# mutants-diff: only the mutants on lines changed since BASE (default
#               origin/main). Mirrors the PR `mutants-diff` job, which
#               fails on a missed mutant.
MUTANTS_ENV  = CARGO_PROFILE_DEV_DEBUG=0
MUTANTS_JOBS ?= 2
BASE         ?= origin/main

mutants: tools
	$(MUTANTS_ENV) cargo mutants -j $(MUTANTS_JOBS) $(ARGS)

mutants-diff: tools
	mkdir -p target
	git diff $(BASE)... > target/mutants.diff
	$(MUTANTS_ENV) cargo mutants -j $(MUTANTS_JOBS) --in-diff target/mutants.diff $(ARGS)

# Judges the same generated hook inputs with this tree and with $(BASE), and
# fails on a weaker decision that loosened.d/ does not declare. Takes a few
# minutes. BASE=vX.Y.Z compares with a release, ARGS="--seed 2" draws others.
decision-diff:
	python3 scripts/decision-diff/compare.py --base $(BASE) $(ARGS)

# Public-API SemVer gate. Compares the working tree's exported surface
# against the last release tag (see scripts/semver-baseline.sh); fails on
# a breaking change the Cargo.toml version does not account for.
semver: tools
	cargo semver-checks --baseline-rev "$$(scripts/semver-baseline.sh)"


# Formal models (formal/README.md). Not part of `make check`.
#   - `tla` .... TLC over formal/tla: `<Spec>.cfg` must hold,
#                `violations/*.cfg` must be violated (pre-fix bugs pinned
#                as counterexamples). Needs Java 11+;
#                scripts/formal-tla.sh fetches a pinned tla2tools.jar.
#   - `formal-git` .. every case of the git models through `ptuf check`, and
#                a sample through real git in throwaway repositories.
#   - `formal-rm` ... the same for the rm models, with rm, find and bash.
#                Nothing outside a temporary directory is deleted.
#   - `formal-shell` . the same for the models of how a line is read, with
#                bash and, when installed, zsh. BASH53=PATH adds bash 5.3.
#   - `formal-secrets` ... the same for credentials files that one command
#                hands to another, with find, bash and a stand-in for curl.
#   - `formal-fetch` .. the same for the FetchRun model, with bash. Nothing is
#                downloaded.
#   - `kani` ... Kani bounded model checking of the `#[cfg(kani)]`
#                harnesses in src/. Installs KANI_VERSION when missing.
tla:
	scripts/formal-tla.sh

formal-git: tla
	cargo build --locked
	python3 scripts/formal-git.py --git

formal-rm: tla
	cargo build --locked
	python3 scripts/formal-rm.py --real

formal-shell: tla
	cargo build --locked
	python3 scripts/formal-shell.py $(if $(BASH53),--bash53 $(BASH53))

formal-secrets: tla
	cargo build --locked
	python3 scripts/formal-secrets.py --real

formal-fetch: tla
	cargo build --locked
	python3 scripts/formal-fetch.py --real

# A freshly restored `cargo-kani` sets itself up on its first call, so the version
# check must read all of its output: `grep -q` would cut the setup short.
kani:
	@if ! cargo kani --version 2>/dev/null | grep "$(KANI_VERSION)" >/dev/null; then \
		if [ -n "$(SKIP_TOOL_INSTALL)" ]; then echo "missing: kani $(KANI_VERSION)"; exit 1; fi; \
		cargo install --locked kani-verifier --version $(KANI_VERSION) && cargo kani setup; \
	fi
	cargo kani --lib --output-format terse

tools:
ifeq ($(SKIP_TOOL_INSTALL),)
	@command -v cargo-deny >/dev/null 2>&1 || \
		cargo install --locked cargo-deny@$(CARGO_DENY_VERSION)
	@command -v cargo-tarpaulin >/dev/null 2>&1 || \
		cargo install --locked cargo-tarpaulin@$(CARGO_TARPAULIN_VERSION)
	@command -v cargo-fuzz >/dev/null 2>&1 || \
		cargo install --locked cargo-fuzz@$(CARGO_FUZZ_VERSION)
	@command -v cargo-mutants >/dev/null 2>&1 || \
		cargo install --locked cargo-mutants@$(CARGO_MUTANTS_VERSION)
	@command -v cargo-nextest >/dev/null 2>&1 || \
		cargo install --locked cargo-nextest@$(CARGO_NEXTEST_VERSION)
	@command -v cargo-semver-checks >/dev/null 2>&1 || \
		cargo install --locked cargo-semver-checks@$(CARGO_SEMVER_CHECKS_VERSION)
else
	@command -v cargo-deny >/dev/null 2>&1 || { \
		echo "cargo-deny not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
	@command -v cargo-tarpaulin >/dev/null 2>&1 || { \
		echo "cargo-tarpaulin not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
	@command -v cargo-fuzz >/dev/null 2>&1 || { \
		echo "cargo-fuzz not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
	@command -v cargo-mutants >/dev/null 2>&1 || { \
		echo "cargo-mutants not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
	@command -v cargo-nextest >/dev/null 2>&1 || { \
		echo "cargo-nextest not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
	@command -v cargo-semver-checks >/dev/null 2>&1 || { \
		echo "cargo-semver-checks not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
endif

# `make check` only needs cargo-deny. tarpaulin / fuzz / mutants /
# semver-checks are pulled in by their own targets.
tools-deny:
ifeq ($(SKIP_TOOL_INSTALL),)
	@command -v cargo-deny >/dev/null 2>&1 || \
		cargo install --locked cargo-deny@$(CARGO_DENY_VERSION)
else
	@command -v cargo-deny >/dev/null 2>&1 || { \
		echo "cargo-deny not found. Run 'make tools' (or unset SKIP_TOOL_INSTALL)." >&2; \
		exit 1; }
endif

check: tools-deny fmt-check lint test test-opencode doc deny

install-hooks:
	bash scripts/install-hooks.sh

clean:
	cargo clean
