# Changelog

All notable changes to `fireworks-bug-digger` (`fbd`) will be documented in this file.

## [2.2.0] - 2026-12-03

### Added (Fireworks Trilogy Tight Integration: `fbk` · `feb` · `fbd`)
- **Automatic `feb clean-run` isolation on repro & fixtures**: Every entry in `locate-repro`, `fixture-hunt`, and `triage` emits a self-contained `isolated_command` resolving executable `feb` even when absent from `PATH`; `triage` only forwards `-run` symbols matching `Test*`/`test_*` (never HTTP hint nouns).
- **JS/TS E2E coverage & zero false-positive PG/digest matching**: Added Playwright/Vitest/Supertest/MSW recognition in `fixture-hunt`, eliminated standalone `"postgres"` mentions in plain unit tests, excluded `docs/`/`tests/` from `@sha256` manifest lookups in `k8s-baseline`, and added `install --link-bin`.
- **Trilogy discovery & triage handoff**: `fbd doctor` reports sibling `fbk`/`feb`/`fbd` status via `trilogy_synergy`, and `fbd triage` appends `trilogy_handoff.next_actions` linking `feb preflight`, `feb parity`, piped `k8s-baseline -> feb ledger record`, and post-merge `fbk close`.

## [2.1.2] - 2026-12-03

### Fixed & Improved (from real multi-agent field validation)
- **Full-repo `fixture-hunt` & strict hint matching**: Removed the 300-file fixture scan cap and lifted the `_list_repo_files` 5,000-file unsorted `rg --files` truncation (deterministic sort up to 50,000 files, skipping `docs/`/`docs-evidence/`) so integration fixtures in 10k+ file monorepos are never randomly dropped; explicit `--hint` queries enforce strict matching (`[]` on zero hits instead of unrelated fallbacks); suppresses package-wide Go test commands when a fixture file contains no `TestXxx` entrypoints (`requires_manual_symbol: true`).
- **Accurate `k8s-baseline` offline/online semantics & Job support**: Added `--job-json-file` for offline Job baseline snapshots; preserved full untruncated `image_id` digests; split `input_loaded` vs `cluster_reachable` (`false` in offline JSON mode); enforced `--namespace` and `--selector` label filtering across both live and offline JSON inputs.
- **Direct `fbd -> feb` handoff**: `k8s-baseline` now generates a copy-pasteable `suggested_feb_ledger_cmd` pre-filled with discovered namespace, matched git commit SHA, and image digest for instant `feb ledger record` persistence.
- **`prepack` hygiene**: Synced `package.json` to `2.1.2` and added `prepack` `__pycache__` cleanup alongside stricter `.npmignore` globs.

## [2.1.1] - 2026-12-03

### Improved
- **`k8s-baseline` `@sha256` digest lookup**: Correlates digest-pinned Pod images directly with repository manifest references and git commits when image tags do not carry explicit commit SHAs.

## [2.1.0] - 2026-12-03

### Added
- **`fbd fixture-hunt` & `triage` integration**: Ranks existing full-stack/PG/E2E test fixtures and required env vars in milliseconds so agents clone proven bootstraps instead of burning 35+ minutes hand-wiring complex migration chains from scratch.
- **`fbd k8s-baseline`**: Read-only snapshot that fetches Pod image SHAs (matching them directly to local `git log` commits & distance from `HEAD`), container restart reasons/exit codes, recent Job/migration history, and `<REDACTED>` env specs.

## [2.0.1] - 2026-12-03

### Fixed & Improved (from live production triage telemetry)
- **Eliminated `PY-BARE-EXCEPT` false positives**: Ignored `# noqa`-annotated exceptions and inspected subsequent indented body lines so handled blocks like `except Exception as exc:  # noqa` are skipped while true bare `except:` / `except ...: pass` still trigger (`83 -> 2` findings on live backend repo).
- **Enhanced `log-sieve` for K8s/JSON logs**: Added structured JSON HTTP log & standard HTTP access log parsing plus `kept_sample` output (up to 30 denoised non-noise lines) when non-2xx buckets are empty.

## [2.0.0] - 2026-12-03

### Added
- **Multi-Language RCA Engine**: Automatic tech stack detection & targeted diagnostic rules across **Go, TypeScript/JS, Python, Rust, Java/Kotlin, SQL/PostgreSQL, and Kubernetes/Shell**.
- **`D7 stack-diff` (`fbd stack-diff`)**: Multi-language stack trace frame parser (Go, Python, V8 TS/JS, Rust, Java/Kotlin) that intersects frames with recent `git diff --unified=0` hunks and enriches top causal frames with `git log -L` commit blame.
- **`D6 lang-probe` (`fbd lang-probe`)**: High-signal static pitfall scanner (`async` blocking IO in Python, silent empty `catch`/`_ = fn()`, `as any` contract drift in TS, `.unwrap()` in Rust prod code, missing `set -e` in Shell).
- **`fbd bisect-gen`**: Generates idempotent `git bisect run` scripts per language with proper `exit 125` handling for uncompilable historical commits.
- **`fbd doctor` & `fbd install`**: Toolchain health check and clean multi-harness sync (`--dry-run` by default, `--apply` to sync).
- **Playbook Expansion**: Expanded `builtin-playbooks.json` from 6 to **12 cross-language root-cause templates**.
- **Brand Identity & Docs**: Added flat Swiss Kinetic `assets/logo.svg` + `assets/logo.png`, `agents/openai.yaml`, `config.example.json`, `bin/fbd`, `README.md`, `README.zh.md`, `references/multi-lang-rcl-playbook.md`, and `references/ai-coding-debugging-antipatterns.md`.

## [1.0.0] - 2026-12-03

### Added
- Initial 60-second parallel 5-dimension RCA triage engine (`triage`, `trace-handler`, `env-parity`, `log-sieve`, `locate-repro`, `learn`, `show-playbook`).
- Verified sub-5s end-to-end root-cause reproduction on production Go & TypeScript repositories.
