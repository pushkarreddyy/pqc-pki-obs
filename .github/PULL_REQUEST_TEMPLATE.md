## Summary

<!-- Describe what changed and why. -->

## Checklist

- [ ] `gofmt -l .` returns empty
- [ ] `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go vet -tags=live ./...` pass
- [ ] `CGO_ENABLED=0 go test -v -count=1 ./...` passes with zero skips
- [ ] Zero third-party Go modules added to `go.mod` (`CGO_ENABLED=0` preserved)
- [ ] SSRF guards (`ValidatePublicAddr`, `Dialer.Control`) and categorical-only output preserved
