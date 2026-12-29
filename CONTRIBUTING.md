# Contributing to `pqc-pki-obs`

Contributions, bug reports, parser edge cases, and upstream schema/root-store test fixtures are welcome.

## Design Invariants

Every pull request must preserve these project invariants:

1. **Zero External Go Dependencies (`CGO_ENABLED=0`)**: [`go.mod`](go.mod) uses Go `1.27.5` standard library packages only. Do not add third-party Go modules, CGO drivers, npm toolchains, or container runtime requirements for core CLI/dashboard execution.
2. **Categorical Telemetry Only**: Do not introduce opaque `0–100` readiness scores or `A–F` grades. Classifications must trace directly to wire telemetry, ASN.1 X.509 fields, or public root-program criteria.
3. **SSRF & Pacing Safety**: Any network-facing change must preserve `ValidatePublicAddr`, `Dialer.Control` socket re-verification, bounded reads (`readLimitedBody`), and strict host pacing.
4. **Offline-First Testing**: Default tests (`go test ./...`) must remain 100% deterministic without network access. Place live internet checks strictly behind `//go:build live` in [`live_test.go`](live_test.go) with skip handling on local network timeouts.

## Local Verification Checklist

Before opening a pull request, run:

```bash
gofmt -l .
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go vet -tags=live ./...
CGO_ENABLED=0 go test -v -count=1 ./...
CGO_ENABLED=0 go build .
```

## Opt-Out or Re-Scan Requests

If you represent a domain operator requesting inclusion in [`exclude.txt`](exclude.txt) or a post-remediation re-scan, use the [Opt-Out or Re-Scan Issue Form](.github/ISSUE_TEMPLATE/opt-out-or-rescan.yml) rather than opening a generic bug report.
