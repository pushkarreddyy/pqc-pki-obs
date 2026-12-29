# Security & Coordinated Research Policy

## Reporting a Security Vulnerability

If you discover an SSRF bypass, path traversal, unbounded memory/CPU amplification, parser panic, or cryptographic verification defect in `pqc-pki-obs`, please **do not** open a public GitHub issue with exploit details.

Instead, report it privately via [GitHub Private Vulnerability Reporting](https://github.com/pushkarreddyy/pqc-pki-obs/security/advisories/new). Please include:

- Steps or minimal reproduction inputs (e.g., crafted X.509/PEM bytes, HTTP redirect chain, or target normalization string).
- Expected safeguard behavior vs. observed behavior.
- Go version and OS (`go version`).

## Operational Safeguards Built Into `pqc-pki-obs`

All active measurements follow conservative network hygiene:

- **SSRF Protection**: Loopback, RFC 1918, ULA, CGNAT, link-local, multicast, and RFC 6890 non-public IP ranges are rejected both before DNS/dial and inside `net.Dialer.Control` (across TLS probes, AIA certificate fetches, and CDN `HEAD /` checks).
- **Single-Port Scope**: Active TLS probes target TCP port `443` only, with no port scanning.
- **Per-Host Concurrency & Pacing**: At most one active host pipeline runs per normalized domain, with a `500ms` inter-probe spacing floor on live scans.
- **Domain Opt-Out & Post-Remediation Re-Scan**: Operators requesting exclusion in [`exclude.txt`](exclude.txt) or a post-remediation verification run can open a request using [`.github/ISSUE_TEMPLATE/opt-out-or-rescan.yml`](.github/ISSUE_TEMPLATE/opt-out-or-rescan.yml).
