//go:build live

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var liveUUIDv4URNRegexp = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func liveRunProbeOrSkip(t *testing.T, ctx context.Context, cfg ProbeConfig) *ProbeResult {
	t.Helper()
	res, err := RunProbe(ctx, cfg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			t.Skipf("live target %s timed out from this environment: %v", cfg.TargetHost, err)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Skipf("live target %s network timeout: %v", cfg.TargetHost, err)
		}
		t.Skipf("live target %s unreachable before probe completion: %v", cfg.TargetHost, err)
	}
	if res == nil {
		t.Fatalf("RunProbe(%s) returned nil result with nil error", cfg.TargetHost)
	}
	if res.PQCStatus == StatusUnreachableControlFailed {
		t.Skipf("live target %s unreachable/filtered from test environment (probe_a status=%s, wire_kind=%s, err=%s)",
			cfg.TargetHost, res.PQCStatus, res.ProbeA.Wire.FailureKind, res.ProbeA.Error)
	}
	return res
}

func liveLoadCDNMatcher(t *testing.T) (*CDNMatcher, bool) {
	t.Helper()
	path := filepath.Join("data", "cdn-cidrs.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			matcher, mErr := NewCDNMatcher(&CDNCIDRsBundle{
				Providers: map[string]CDNProviderCIDRs{},
			})
			if mErr != nil {
				t.Fatalf("NewCDNMatcher(empty) unexpected error: %v", mErr)
			}
			return matcher, false
		}
		t.Fatalf("reading %s: %v", path, err)
	}

	var bundle CDNCIDRsBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}
	matcher, err := NewCDNMatcher(&bundle)
	if err != nil {
		t.Fatalf("NewCDNMatcher(%s): %v", path, err)
	}
	return matcher, true
}

func liveLoadCCADBBundleAndPools(t *testing.T) (*CCADBBundle, *StorePools) {
	t.Helper()
	path := filepath.Join("data", "ccadb-bundle.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("local CCADB bundle not present at %s; run sync-ccadb first", path)
		}
		t.Fatalf("reading %s: %v", path, err)
	}

	var bundle CCADBBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}
	pools, err := BuildStorePools(&bundle)
	if err != nil {
		t.Fatalf("BuildStorePools(%s): %v", path, err)
	}
	return &bundle, pools
}

func liveAssertCBOMValid(t *testing.T, bom *CycloneDXBOM, expectedHost string, expectedLeaf []byte) {
	t.Helper()
	if bom == nil {
		t.Fatal("GenerateCBOM returned nil BOM")
	}
	if bom.Schema != "https://cyclonedx.org/schema/bom-1.7.schema.json" {
		t.Fatalf("unexpected BOM schema: %q", bom.Schema)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("unexpected bomFormat: %q", bom.BOMFormat)
	}
	if bom.SpecVersion != "1.7" {
		t.Fatalf("unexpected specVersion: %q", bom.SpecVersion)
	}
	if bom.Version != 1 {
		t.Fatalf("unexpected BOM version: %d", bom.Version)
	}
	if !liveUUIDv4URNRegexp.MatchString(bom.SerialNumber) {
		t.Fatalf("BOM serialNumber %q is not a valid UUIDv4 URN", bom.SerialNumber)
	}
	if len(bom.Metadata.Tools.Components) == 0 {
		t.Fatal("expected non-empty metadata.tools.components")
	}
	if len(bom.Components) == 0 {
		t.Fatal("expected non-empty components in CBOM")
	}

	declaredRefs := make(map[string]bool, len(bom.Components))
	var foundHostService bool
	var foundLeafHash bool
	var expectedLeafDigest string
	if len(expectedLeaf) > 0 {
		sum := sha256.Sum256(expectedLeaf)
		expectedLeafDigest = hex.EncodeToString(sum[:])
	}

	for _, comp := range bom.Components {
		if comp.BOMRef == "" {
			t.Fatalf("component %q has empty bom-ref", comp.Name)
		}
		if declaredRefs[comp.BOMRef] {
			t.Fatalf("duplicate bom-ref %q", comp.BOMRef)
		}
		declaredRefs[comp.BOMRef] = true

		if comp.Type == "cryptographic-asset" && comp.CryptoProperties != nil &&
			comp.CryptoProperties.AssetType == "protocol" && strings.Contains(comp.Name, expectedHost) {
			foundHostService = true
		}
		for _, h := range comp.Hashes {
			if h.Alg == "SHA-256" && len(h.Content) != 64 {
				t.Fatalf("component %q invalid SHA-256 digest %q", comp.BOMRef, h.Content)
			}
			if expectedLeafDigest != "" && h.Alg == "SHA-256" && strings.EqualFold(h.Content, expectedLeafDigest) {
				foundLeafHash = true
			}
		}
	}
	if !foundHostService {
		t.Fatalf("expected target component for %q in CBOM", expectedHost)
	}
	if expectedLeafDigest != "" && !foundLeafHash {
		t.Fatalf("expected leaf certificate SHA-256 %s in CBOM component hashes", expectedLeafDigest)
	}

	for _, comp := range bom.Components {
		if comp.CryptoProperties == nil {
			continue
		}
		if cp := comp.CryptoProperties.CertificateProperties; cp != nil {
			for _, ref := range cp.RelatedCryptographicAssets {
				if !declaredRefs[ref.Ref] {
					t.Fatalf("certificate %q references unknown bom-ref %q", comp.BOMRef, ref.Ref)
				}
			}
		}
		if mp := comp.CryptoProperties.RelatedCryptoMaterialProps; mp != nil {
			for _, ref := range mp.RelatedCryptographicAssets {
				if !declaredRefs[ref.Ref] {
					t.Fatalf("material %q references unknown bom-ref %q", comp.BOMRef, ref.Ref)
				}
			}
		}
		if pp := comp.CryptoProperties.ProtocolProperties; pp != nil {
			for _, ref := range pp.RelatedCryptographicAssets {
				if !declaredRefs[ref.Ref] {
					t.Fatalf("protocol %q references unknown bom-ref %q", comp.BOMRef, ref.Ref)
				}
			}
			for _, cs := range pp.CipherSuites {
				for _, algRef := range cs.Algorithms {
					if !declaredRefs[algRef] {
						t.Fatalf("protocol %q cipherSuite %q references unknown algorithm %q", comp.BOMRef, cs.Name, algRef)
					}
				}
			}
		}
	}

	for _, dep := range bom.Dependencies {
		if !declaredRefs[dep.Ref] {
			t.Fatalf("dependency ref %q does not resolve to declared component", dep.Ref)
		}
		for _, child := range dep.DependsOn {
			if !declaredRefs[child] {
				t.Fatalf("dependency %q dependsOn unknown bom-ref %q", dep.Ref, child)
			}
		}
	}

	if _, err := json.Marshal(bom); err != nil {
		t.Fatalf("json.Marshal(bom): %v", err)
	}
}

func TestLive_PQHybridAndCloudflareCDN(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	res := liveRunProbeOrSkip(t, ctx, ProbeConfig{
		TargetHost: "pq.cloudflareresearch.com",
		Port:       443,
		Timeout:    8 * time.Second,
	})

	if res.PQCStatus != StatusPQCHybridPreferred {
		t.Fatalf("pq.cloudflareresearch.com PQCStatus = %s, want %s (probe_a=%s curve=%s, probe_b=%s curve=%s)",
			res.PQCStatus, StatusPQCHybridPreferred, res.ProbeA.Status, res.ProbeA.CurveName, res.ProbeB.Status, res.ProbeB.CurveName)
	}
	if res.NegotiatedCurve != "X25519MLKEM768" {
		t.Fatalf("pq.cloudflareresearch.com NegotiatedCurve = %q, want %q", res.NegotiatedCurve, "X25519MLKEM768")
	}
	if len(res.PeerCerts) == 0 {
		t.Fatal("pq.cloudflareresearch.com returned zero PeerCerts")
	}

	pinnedIP, err := netip.ParseAddr(res.PinnedIP)
	if err != nil {
		t.Fatalf("invalid PinnedIP %q: %v", res.PinnedIP, err)
	}

	matcher, _ := liveLoadCDNMatcher(t)
	cdnRes, err := AnalyzeCDN(ctx, CDNConfig{
		Domain:    "pq.cloudflareresearch.com",
		PinnedIP:  pinnedIP,
		Port:      443,
		Matcher:   matcher,
		PeerCerts: res.PeerCerts,
		Timeout:   8 * time.Second,
	})
	if err != nil {
		t.Fatalf("AnalyzeCDN(pq.cloudflareresearch.com): %v", err)
	}
	if cdnRes.TerminationLayer != TerminationEdgeCDN || cdnRes.AttributedProvider != "cloudflare" {
		t.Fatalf("CDN attribution = (%s, %q), want (%s, %q); signals=%+v warnings=%v",
			cdnRes.TerminationLayer, cdnRes.AttributedProvider, TerminationEdgeCDN, "cloudflare", cdnRes.Signals, cdnRes.Warnings)
	}

	bom, err := GenerateCBOM([]CBOMTargetInput{{
		Host:      res.Host,
		Port:      res.Port,
		Probe:     res,
		CDN:       cdnRes,
		PeerCerts: res.PeerCerts,
	}}, CBOMOptions{
		ToolVersion: "live-test",
	})
	if err != nil {
		t.Fatalf("GenerateCBOM(pq.cloudflareresearch.com): %v", err)
	}
	liveAssertCBOMValid(t, bom, "pq.cloudflareresearch.com", res.PeerCerts[0].Raw)
}

func TestLive_AWSCloudFrontAttribution(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	res := liveRunProbeOrSkip(t, ctx, ProbeConfig{
		TargetHost:     "aws.amazon.com",
		Port:           443,
		Timeout:        8 * time.Second,
		Fast:           true,
		DisableSpacing: true,
	})

	pinnedIP, err := netip.ParseAddr(res.PinnedIP)
	if err != nil {
		t.Fatalf("invalid PinnedIP %q: %v", res.PinnedIP, err)
	}

	matcher, _ := liveLoadCDNMatcher(t)
	cdnRes, err := AnalyzeCDN(ctx, CDNConfig{
		Domain:    "aws.amazon.com",
		PinnedIP:  pinnedIP,
		Port:      443,
		Matcher:   matcher,
		PeerCerts: res.PeerCerts,
		Timeout:   8 * time.Second,
	})
	if err != nil {
		t.Fatalf("AnalyzeCDN(aws.amazon.com): %v", err)
	}
	if cdnRes.AttributedProvider == "cloudflare" {
		t.Fatalf("aws.amazon.com misclassified as cloudflare; signals=%+v", cdnRes.Signals)
	}
	if cdnRes.AttributedProvider != "" &&
		cdnRes.AttributedProvider != "cloudfront" &&
		cdnRes.AttributedProvider != "aws" {
		t.Fatalf("aws.amazon.com unexpected AttributedProvider %q; signals=%+v", cdnRes.AttributedProvider, cdnRes.Signals)
	}

	hasAttributionTelemetry := len(cdnRes.Signals) > 0 ||
		len(cdnRes.OriginASNs) > 0 ||
		cdnRes.CNAME != "" ||
		cdnRes.HTTPStatus > 0
	if !hasAttributionTelemetry {
		t.Fatalf("expected DNS CNAME, Cymru ASN, HTTP, or provider attribution signals for aws.amazon.com, got none (warnings=%v)", cdnRes.Warnings)
	}
}

func TestLive_PKIAgainstLocalCCADBBundle(t *testing.T) {
	bundle, pools := liveLoadCCADBBundleAndPools(t)

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	res := liveRunProbeOrSkip(t, ctx, ProbeConfig{
		TargetHost:     "www.google.com",
		Port:           443,
		Timeout:        8 * time.Second,
		Fast:           true,
		DisableSpacing: true,
	})
	if len(res.PeerCerts) == 0 {
		t.Fatal("www.google.com returned zero PeerCerts")
	}

	tls13Supported := res.ProbeA.VersionCode == tls.VersionTLS13 ||
		res.ProbeB.VersionCode == tls.VersionTLS13 ||
		res.NegotiatedTLS == "TLS 1.3"
	pkiRes, err := AnalyzePKI(ctx, res.PeerCerts, PKIConfig{
		DNSName:        "www.google.com",
		Cohort:         "global_benchmark",
		TLSReachable:   true,
		TLS13Supported: tls13Supported,
		LegacyTLS12:    res.LegacyTLS12,
		PQCStatus:      res.PQCStatus,
		Pools:          pools,
		Bundle:         bundle,
		AIAFetch:       true,
		Timeout:        8 * time.Second,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AnalyzePKI(www.google.com): %v", err)
	}
	if !pkiRes.PubliclyTrusted {
		t.Fatalf("www.google.com PubliclyTrusted = false, want true; store_details=%+v anomalies=%v",
			pkiRes.StoreDetails, pkiRes.Anomalies)
	}
	chromeDetail, ok := pkiRes.StoreDetails["chrome"]
	if !ok || chromeDetail.Verdict == "" || chromeDetail.Verdict == VerdictUntrustedPrivatePKI {
		t.Fatalf("www.google.com unexpected Chrome StoreDetail: ok=%v detail=%+v", ok, chromeDetail)
	}
	if pkiRes.SC081Compliance == "" || pkiRes.SC081Compliance == SC081NotApplicablePrivatePKI {
		t.Fatalf("www.google.com unexpected SC081Compliance: %q", pkiRes.SC081Compliance)
	}
}

func TestLive_BadSSLIncompleteChainAndErrorCases(t *testing.T) {
	bundle, pools := liveLoadCCADBBundleAndPools(t)

	cases := []struct {
		name string
		host string
		fn   func(t *testing.T, res *ProbeResult, pkiRes *PKIResult)
	}{
		{
			name: "incomplete_chain",
			host: "incomplete-chain.badssl.com",
			fn: func(t *testing.T, _ *ProbeResult, pkiRes *PKIResult) {
				if !pkiRes.ServerChainIncomplete {
					t.Fatalf("incomplete-chain.badssl.com ServerChainIncomplete = false, want true (wire_cert_count=%d)", pkiRes.WireCertCount)
				}
				if !pkiRes.PubliclyTrusted {
					t.Fatalf("incomplete-chain.badssl.com expected IntermediatePool rescue to yield PubliclyTrusted = true; store_details=%+v", pkiRes.StoreDetails)
				}
			},
		},
		{
			name: "expired_cert",
			host: "expired.badssl.com",
			fn: func(t *testing.T, _ *ProbeResult, pkiRes *PKIResult) {
				if !pkiRes.IsExpired {
					t.Fatalf("expired.badssl.com IsExpired = false, want true (not_after=%s)", pkiRes.NotAfterUTC)
				}
			},
		},
		{
			name: "wrong_host",
			host: "wrong.host.badssl.com",
			fn: func(t *testing.T, _ *ProbeResult, pkiRes *PKIResult) {
				if pkiRes.HostnameMatch {
					t.Fatalf("wrong.host.badssl.com HostnameMatch = true, want false (subject=%s)", pkiRes.LeafSubject)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			res := liveRunProbeOrSkip(t, ctx, ProbeConfig{
				TargetHost:     tc.host,
				Port:           443,
				Timeout:        8 * time.Second,
				Fast:           true,
				DisableSpacing: true,
			})
			if len(res.PeerCerts) == 0 {
				t.Fatalf("%s handshake succeeded (%s) but returned zero PeerCerts", tc.host, res.PQCStatus)
			}

			pkiRes, err := AnalyzePKI(ctx, res.PeerCerts, PKIConfig{
				DNSName:        tc.host,
				Cohort:         "badssl_validation",
				TLSReachable:   true,
				TLS13Supported: res.ProbeA.VersionCode == tls.VersionTLS13 || res.ProbeB.VersionCode == tls.VersionTLS13 || res.NegotiatedTLS == "TLS 1.3",
				LegacyTLS12:    res.LegacyTLS12,
				PQCStatus:      res.PQCStatus,
				Pools:          pools,
				Bundle:         bundle,
				AIAFetch:       false,
				Timeout:        8 * time.Second,
				Now:            time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("AnalyzePKI(%s): %v", tc.host, err)
			}
			tc.fn(t, res, pkiRes)
		})
	}
}

func TestLive_SSRFRefusalEndToEnd(t *testing.T) {
	blockedAddrs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		err := ValidatePublicAddr(addr)
		if !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("ValidatePublicAddr(%s) = %v, want errSSRFBlocked", raw, err)
		}
	}

	targets := []string{
		"localhost",
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
	}
	for _, host := range targets {
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			res, err := RunProbe(ctx, ProbeConfig{
				TargetHost:     host,
				Port:           443,
				Timeout:        2 * time.Second,
				Fast:           true,
				DisableSpacing: true,
			})
			if err == nil {
				t.Fatalf("RunProbe(%q) unexpectedly succeeded: %+v", host, res)
			}
			if !errors.Is(err, errSSRFBlocked) {
				t.Fatalf("RunProbe(%q) error = %v, want errSSRFBlocked", host, err)
			}
			if res != nil {
				t.Fatalf("RunProbe(%q) returned non-nil result on SSRF refusal", host)
			}
		})
	}
}
