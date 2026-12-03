[English](README.md) | [中文](README.zh.md)

[Architecture & Multi-Lang Playbook](references/multi-lang-rcl-playbook.md) · [AI Debugging Anti-Patterns](references/ai-coding-debugging-antipatterns.md) · [Case Studies](references/case-studies.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<p align="center">
  <img src="assets/logo.png" alt="fireworks-bug-digger logo" width="144" />
</p>

<h1 align="center">fireworks-bug-digger</h1>

<p align="center">
  <strong>Stop burning 60+ minutes on sequential grep-and-pray debugging.</strong><br/>
  Zero-dependency deterministic 60-second causal root-cause debugger across Go, TypeScript/JS, Python, Rust, Java/Kotlin, PostgreSQL, and Kubernetes.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B%20Zero--Deps-3776AB" alt="Python 3.9+ Zero-Deps" />
  <img src="https://img.shields.io/badge/Languages-7%20Stacks-FF5226" alt="7 Stacks Supported" />
  <img src="https://img.shields.io/badge/Dimensions-D1--D7%20Parallel-FF9500" alt="7 Parallel Dimensions" />
  <img src="https://img.shields.io/badge/Mode-Read--Only%20%26%20Redacted-22c55e" alt="Read-Only & Redacted" />
</p>

---

## Why This Exists

Debugging complex production & test failures with AI coding agents often devolves into **75-minute loops**: hundreds of sequential `read_file` calls, unfiltered Kubernetes logs, `go.work` false positives, ignored silent `503` swallows, 35 minutes spent hand-wiring complex DB fixtures from scratch, and **Sunk Cost Loops** feeding the same stack trace back into the context window.

![75-min brute-force debugging vs 60-sec fbd parallel RCA funnel](assets/diagrams/seven-dimension-architecture.svg)

---

## Installation

### Option 1: Install as an AI Agent Skill via `npx skills` (Recommended)

```bash
npx -y skills add \
  yizhiyanhua-ai/fireworks-bug-digger/skills/fireworks-bug-digger \
  --agent codex claude-code -g -y --copy
```

### Option 2: Direct Sync Script

```bash
git clone https://github.com/yizhiyanhua-ai/fireworks-bug-digger.git
cd fireworks-bug-digger
python3 scripts/fbd.py install --apply
```

`fireworks-bug-digger` (`fbd`) pairs **deterministic multi-language static/Git forensics** with **strict parallel & circuit-breaker discipline**:

1. **D1 Reverse Fault Tree**: Extracts 1–2 hop error return paths for any route/symbol and automatically flags `[SILENT]` error-collapsing exits (e.g., `writeError(w, 503)` without logs).
2. **D2 Diff Radar**: Inspects recent commits, dirty state, and suspect-directory history.
3. **D3 Redacted Env Parity**: Cross-references env/feature-flag reads (`os.Getenv`, `process.env`, `std::env::var`, `System.getenv`) against runtime manifests with strict `<REDACTED>` masking.
4. **D4 Log Sieve**: Drops `/healthz` & probe noise, clusters non-2xx fast-fails (`duration < 100ms`), and correlates anomalies within ±5s windows.
5. **D5 Evolving Playbook (`learn`)**: Matches 12 built-in multi-language root-cause signatures + persists your project's own lessons.
6. **D6 Language Pitfall Radar (`lang-probe`)**: Auto-detects tech stacks (even polyglot monorepos) and scans high-signal language traps (`async` blocking IO in Python, `as any` contract drift & empty `catch` in TS, `.unwrap()` in Rust prod paths, `_ = fn()` in Go).
7. **D7 Stack-to-Diff Intersection (`stack-diff`)**: Parses Go, TS/JS V8, Python, Rust, and Java stack frames (stripping container prefixes like `/app/`), intersects line numbers with recent `git diff --unified=0` hunks, and fetches exact offending commits via `git log -L`.

## Quick Start

```bash
# Run full 7-dimensional triage in ~1 second
./bin/fbd triage \
  --repo /path/to/repo \
  --route "/api/v1/workspaces/tokens" \
  --status 503 \
  --hint "TargetMemberID,RoutingPolicy"

# Intersect a pasted stack trace with recent Git commits
./bin/fbd stack-diff --repo /path/to/repo --trace-file /tmp/trace.txt

# Generate a minimal single-package test slice (Go auto-sets GOWORK=off)
./bin/fbd locate-repro --repo /path/to/repo --file internal/api/keys.go --symbol TestCreateKey

# Generate an idempotent git bisect script (handles exit 125 build skips)
./bin/fbd bisect-gen --repo /path/to/repo --good HEAD~30

# Check local toolchain availability
./bin/fbd doctor --repo /path/to/repo

# Find existing full-stack E2E/DB test fixtures to clone (skip hand-wiring!)
./bin/fbd fixture-hunt --repo /path/to/repo --hint "tokenapi"

# Align running K8s Pod image SHA -> git commit, recent migration Jobs & redacted env
./bin/fbd k8s-baseline --repo /path/to/repo -n prod -l app=backend
```

## Multi-Language Coverage

| Stack | Fault Tree & Env | Stack-to-Diff | Pitfall Probes (`lang-probe`) | Repro Slice & Bisect |
| :--- | :--- | :--- | :--- | :--- |
| **Go** | `func`, `writeError`, `os.Getenv` | Goroutine/panic frames | `context.Background()`, `_ = err` | `GOWORK=off go test [-race] -v` |
| **TypeScript / JS** | `function`, `throw`, `process.env` | V8 / Node / Chrome frames | `as any`, `@ts-ignore`, empty `catch` | `npx vitest run` / `node --test` |
| **Python** | `def`, `async def`, `os.environ` | `Traceback` frames | Blocking IO inside `async def`, bare `except:` | `pytest` / `python3 -m unittest` |
| **Rust** | `fn`, `panic!`, `std::env::var` | `RUST_BACKTRACE=1` frames | Prod `.unwrap()` / `.expect()`, `let _ =` | `cargo test <sym>` |
| **Java / Kotlin** | Annotations, `System.getenv` | Exception / `Caused by:` | Empty `catch {}` | `mvn test` / `./gradlew test` |
| **SQL & K8s/Shell** | Manifests & migrations | Generic `file:line` | Missing `set -e` in `.sh`, RLS/ACL rules | Schema / Probe checklists |
