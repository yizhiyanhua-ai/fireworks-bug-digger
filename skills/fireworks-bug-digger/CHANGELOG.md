# Changelog

All notable changes to `fireworks-bug-digger` (`fbd`) will be documented in this file.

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
