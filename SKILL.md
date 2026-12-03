---
name: fireworks-bug-digger
description: >-
  Rapid 60-second multi-language causal root-cause debugger (`fbd`) for deep
  production and test bugs across Go, TypeScript/JS, Python, Rust, Java/Kotlin,
  PostgreSQL/SQL, and Kubernetes/Shell. Combines a deterministic zero-dependency
  engine (`scripts/fbd.py`: reverse fault-tree extraction, silent-error-collapse
  detection, stack-to-diff causal intersection, multi-language static pitfall radar,
  env parity check, log noise sieve, and git bisect generator) with strict parallel
  and 3-turn circuit-breaker discipline. Use when debugging stubborn 500/503/403 bugs,
  panics/tracebacks, async deadlocks, DB/schema drift, env mismatches, or slow loops,
  and when asked to "快速定位bug", "1分钟查根因", "深层bug排查", "fireworks-bug-digger", or "fbd".
---

# Fireworks Bug Digger (`fbd`)

Pinpoint deep bug root causes in **under 60 seconds** across **Go, TypeScript/JS, Python, Rust, Java/Kotlin, PostgreSQL/SQL, and Kubernetes** instead of burning 30–75 minutes on sequential `read_file` loops.

## Non-Negotiable Investigation Contract

1. **Tool First, Never Blind-Read (`0–15s`)**:
   Never start with sequential file sweeps or raw unfiltered `kubectl logs`. Run `./scripts/fbd.py triage` (or `bin/fbd triage`) first — it concurrently executes **D1–D7** (`fault-tree`, `diff-radar`, `env-parity`, `log-sieve`, `playbook`, `lang-probe`, and `stack-diff`) in `< 15s` (usually `0.3–3s`).
2. **Stack-to-Diff Before Guessing**:
   Whenever a panic, traceback, or V8/JVM stack trace exists, pass `--trace-file` / `--trace-text` to `triage` or run `fbd stack-diff` immediately to intersect frames against recent Git diff hunks (`EXACT_DIFF_HUNK_HIT`).
3. **Parallelize Orthogonal Hypotheses (`15–35s`)**:
   Spawn up to **3 parallel `research` subagents** or concurrent checks to falsify distinct branches simultaneously (e.g., Env/K8s vs DB Schema vs Handler Branch).
4. **3-Turn Sunk-Cost Circuit Breaker (Anti-Loop Rule)**:
   If the same error/hypothesis fails to narrow down after **3 consecutive turns**, **STOP editing blind patches**. Switch dimension (`env-parity`, image digest check, `lang-probe`, or `fbd bisect-gen`), or distill confirmed facts into a fresh clean context. See [references/ai-coding-debugging-antipatterns.md](references/ai-coding-debugging-antipatterns.md).
5. **Never Build Multi-Module DB/E2E Fixtures from Scratch (`fixture-hunt` First)**:
   Do NOT spend 30 minutes hand-wiring complex database migrations and service dependencies in a brand-new test. Run `fbd fixture-hunt` (auto-included in `triage`) to find an existing full-stack/E2E fixture in the repo and clone or adapt it. If hand-wiring a fixture fails 3 times, trip the circuit breaker immediately.
6. **Lock Live Deployment & Migration Baseline First (`k8s-baseline`)**:
   For cluster/prod bugs, run `fbd k8s-baseline --repo <repo> -n <ns> -l <selector> [--kubeconfig ...]` first to map running container image SHAs back to exact git commits, inspect recent migration Jobs, and diff redacted envs before reading local `main`.
7. **Isolate & Reproduce Early (`35–55s`)**:
   Execute only the minimal targeted test slice from `repro_slices` (never full-repo slow suites; Go slices auto-prepend `GOWORK=off` when `go.work` exists, plus provide a `race_command`). Keep everything read-only and **never expose secrets** (`DSN`/`SECRET`/`KEY`/`TOKEN`).

## 60-Second Standard Workflow

### Step 1: One-Shot 7-Dimensional Triage (`0–15s`)
```bash
python3 scripts/fbd.py triage \
  --repo /path/to/repo \
  --route "/api/v1/workspaces/tokens" \
  --status 503 \
  --hint "TargetMemberID,RoutingPolicy" \
  --trace-file /tmp/err_stack.txt \
  --log-file /tmp/trimmed.log \
  --env-file /tmp/env_names.txt
```
Pass `--json` when piping structured evidence into subagent briefs.

### Step 2: Targeted Multi-Language Commands (`15–40s`)
- **Stack Trace × Git Diff Intersection (Go/TS/JS/Py/Rust/Java)**:
  `python3 scripts/fbd.py stack-diff --repo /path/to/repo --trace-file /tmp/stack.txt`
- **Multi-Language Pitfall Scan (`async` blocking, `as any`, `.unwrap()`, empty `catch`, `_ =`)**:
  `python3 scripts/fbd.py lang-probe --repo /path/to/repo`
- **2-Hop Reverse Fault Tree + Silent Error Collapse**:
  `python3 scripts/fbd.py trace-handler --repo /path/to/repo --query "<route_or_err>" --status 503 --hops 2`
- **Redacted Env Parity Check**:
  `python3 scripts/fbd.py env-parity --repo /path/to/repo --env-file /tmp/env.txt`
- **Log Noise Sieve & Fast-Fail Clustering**:
  `python3 scripts/fbd.py log-sieve --log-file /tmp/pod.log --focus "<route>" --window-sec 5`

### Step 3: Minimal Repro or $O(\log n)$ Regression Bisect (`40–55s`)
- **Single-Package / Single-Case Repro Slice**:
  `python3 scripts/fbd.py locate-repro --repo /path/to/repo --file <suspect_file> --symbol <TestName>`
- **Hunt Existing Full-Stack E2E/DB Test Fixtures (Stop Hand-Wiring Fixtures!)**:
  `python3 scripts/fbd.py fixture-hunt --repo /path/to/repo --hint "<module_or_route>"`
- **Cluster Image Commit, Env & Migration Baseline (`read-only, redacted`)**:
  `python3 scripts/fbd.py k8s-baseline --repo /path/to/repo -n <ns> -l <selector> [--kubeconfig ...]`
- **Automated Multi-Language `git bisect run` Script (with `exit 125` skip)**:
  `python3 scripts/fbd.py bisect-gen --repo /path/to/repo --test-cmd "<minimal_test_cmd>" --good HEAD~30`

### Step 4: Toolchain Health & Continuous Self-Evolution (`doctor` / `learn` / `install`)
- **Toolchain & Repo Doctor**: `python3 scripts/fbd.py doctor --repo /path/to/repo [--learn]`
- **Record Newly Solved Deep Bugs**:
  `python3 scripts/fbd.py learn --id PB-CUSTOM-01 --title "..." --signatures "sig1,sig2" --root-cause "..." --fast-check "..." --fix-pattern "..."`
- **Clean Multi-Harness Sync**: `python3 scripts/fbd.py install [--target ...] [--apply]` (dry-run by default)

## Trilogy Synergy & Handoff (`fbk` · `feb` · `fbd`)

- **Isolation (`feb clean-run`)**: Every slice returned by `fbd locate-repro`, `fbd fixture-hunt`, and `fbd triage` includes an `isolated_command` wrapped with `feb clean-run` so ambient `PG*`/`KUBECONFIG`/`*_DSN` exports never pollute shared environments.
- **Metadata Memory (`feb ledger`)**: Pipe `fbd k8s-baseline --repo . -n <ns> | feb ledger record --env dev --from-k8s-baseline -` so discovered Pod SHAs, digests, and namespaces persist across agent sessions.
- **Worktree Hygiene (`fbk`)**: Inspect trilogy health via `fbd doctor --repo .` (`trilogy_synergy`) or `feb trilogy --repo .`, and cleanly close merged worktrees via `fbk close --apply`.

## Deep References
- [references/multi-lang-rcl-playbook.md](references/multi-lang-rcl-playbook.md) — Shortest RCA paths for Go, TS/JS, Python, Rust, Java/Kotlin, PostgreSQL, and K8s.
- [references/ai-coding-debugging-antipatterns.md](references/ai-coding-debugging-antipatterns.md) — 5 AI debugging traps & the 3-turn circuit breaker.
- [references/fault-tree-playbook.md](references/fault-tree-playbook.md) — Reverse fault-tree checklist & silent collapse heuristics.
- [references/case-studies.md](references/case-studies.md) — Anonymized postmortem benchmarks comparing 75-min brute-force loops vs `<5s` `fbd` isolation.
