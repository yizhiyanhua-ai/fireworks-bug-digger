# Security Reporting

Please do not post exploit details, unredacted customer logs, credentials, kubeconfigs, or private repository URLs in public issues.

Use GitHub private vulnerability reporting in the repository Security tab if enabled, or open a minimal issue requesting a private contact channel without including sensitive details.

## Scope & Safety Guarantees

- `scripts/fbd.py` operates strictly **read-only** against target repositories and Kubernetes clusters (`--no-optional-locks` semantics on Git reads; `kubectl get pods/jobs` only).
- **Zero raw secrets**: `env-parity` and `k8s-baseline` strictly redact variables matching `SECRET_KEY_RE` (`DSN`, `SECRET`, `PASSWORD`, `TOKEN`, `PEPPER`, `PRIVATE`, `HMAC`, `API_KEY`, `SIGNING_KEY`) and any `://...@` credentials into `<REDACTED>`.
- `scripts/fbd.py` never runs subprocesses with `shell=True`; all external tool calls pass explicit argument arrays (`subprocess.run([...])`).
- `cmd_install` keeps dry-run by default and explicitly checks `dst == src` before syncing.
