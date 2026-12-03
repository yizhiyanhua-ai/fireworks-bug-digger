# Contributing

`fireworks-bug-digger` welcomes new language probes, stack-frame extractors, built-in RCA playbooks, and documentation improvements.

## Local Checks

Requirements: Python 3.9+ and `git` (`rg` / Ripgrep recommended for maximum scan speed).

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile scripts/*.py tools/*.py
python3 tools/distribution.py --check
./bin/fbd doctor
```

## Rules for Contributors

1. Every behavioral change or new language pitfall rule MUST include a temporary-directory regression test in `tests/test_fbd.py` covering both positive detection and false-positive avoidance.
2. All diagnostic probes (`triage`, `stack-diff`, `lang-probe`, `fixture-hunt`, `k8s-baseline`, `env-parity`, `log-sieve`, `doctor`) must remain strictly read-only with zero mutations to the target workspace.
3. All environment and cluster outputs must redact sensitive tokens and credentials before printing.
4. Run `python3 tools/distribution.py --sync` after modifying packaged files so `skills/fireworks-bug-digger/` stays byte-identical.
5. Never commit personal home paths, private repository names, kubeconfigs, tokens, or `.cache/` state.

Security issues should follow [SECURITY.md](SECURITY.md).
