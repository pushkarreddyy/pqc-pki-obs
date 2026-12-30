package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestCDNLeafCert(t *testing.T, cn, org, issuerOrg, issuerCN string, dnsNames []string, nb, na time.Time) tls.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf): %v", err)
	}

	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}

	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{Organization: []string{issuerOrg}, CommonName: issuerCN},
		NotBefore:             nb.Add(-24 * time.Hour),
		NotAfter:              na.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}

	leafTmpl := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{Organization: []string{org}, CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate(leaf): %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
}

func TestCDNMatcher(t *testing.T) {
	t.Parallel()

	t.Run("nil_bundle_and_malformed_cidr_error", func(t *testing.T) {
		t.Parallel()
		if _, err := NewCDNMatcher(nil); err == nil {
			t.Fatalf("NewCDNMatcher(nil) = nil, want error")
		}
		badBundle := &CDNCIDRsBundle{
			Providers: map[string]CDNProviderCIDRs{
				"cloudflare": {IPv4: []string{"999.0.0.1/24"}},
			},
		}
		if _, err := NewCDNMatcher(badBundle); err == nil {
			t.Fatalf("NewCDNMatcher(malformed CIDR) = nil, want error")
		}
	})

	t.Run("longest_prefix_tiebreak_and_v4mapped_unmapping", func(t *testing.T) {
		t.Parallel()
		// "cloudflare" sorts lexicographically before "fastly", so "fastly" having /20
		// MUST still beat "cloudflare" having /16 via longest-prefix matching.
		bundle := &CDNCIDRsBundle{
			Providers: map[string]CDNProviderCIDRs{
				"cloudflare": {
					IPv4: []string{"104.18.0.0/16", "104.16.0.0/16"},
					IPv6: []string{"2606:4700::/32"},
				},
				"fastly": {
					IPv4: []string{"104.18.0.0/20"},
				},
			},
		}
		m, err := NewCDNMatcher(bundle)
		if err != nil {
			t.Fatalf("NewCDNMatcher failed: %v", err)
		}

		prov, pfx, ok := m.Match(netip.MustParseAddr("104.18.5.42"))
		if !ok || prov != "fastly" || pfx != "104.18.0.0/20" {
			t.Fatalf("Match(104.18.5.42) = (%q, %q, %v), want (fastly, 104.18.0.0/20, true)", prov, pfx, ok)
		}

		prov, pfx, ok = m.Match(netip.MustParseAddr("104.18.32.1"))
		if !ok || prov != "cloudflare" || pfx != "104.18.0.0/16" {
			t.Fatalf("Match(104.18.32.1) = (%q, %q, %v), want (cloudflare, 104.18.0.0/16, true)", prov, pfx, ok)
		}

		// IPv4-mapped IPv6 MUST unmap cleanly to match IPv4 CIDR.
		prov, pfx, ok = m.Match(netip.MustParseAddr("::ffff:104.16.0.1"))
		if !ok || prov != "cloudflare" || pfx != "104.16.0.0/16" {
			t.Fatalf("Match(::ffff:104.16.0.1) = (%q, %q, %v), want (cloudflare, 104.16.0.0/16, true)", prov, pfx, ok)
		}

		// Native IPv6 match.
		prov, pfx, ok = m.Match(netip.MustParseAddr("2606:4700::1111"))
		if !ok || prov != "cloudflare" || pfx != "2606:4700::/32" {
			t.Fatalf("Match(2606:4700::1111) = (%q, %q, %v), want (cloudflare, 2606:4700::/32, true)", prov, pfx, ok)
		}

		// Non-matching IP and invalid zero Addr.
		if prov, pfx, ok := m.Match(netip.MustParseAddr("198.51.100.1")); ok {
			t.Fatalf("Match(198.51.100.1) = (%q, %q, true), want false", prov, pfx)
		}
		if prov, pfx, ok := m.Match(netip.Addr{}); ok {
			t.Fatalf("Match(invalid) = (%q, %q, true), want false", prov, pfx)
		}
	})
}

func TestCymruHelpers(t *testing.T) {
	t.Parallel()

	t.Run("CymruQueryName", func(t *testing.T) {
		t.Parallel()
		q4, err := CymruQueryName(netip.MustParseAddr("1.2.3.4"))
		if err != nil {
			t.Fatalf("CymruQueryName(1.2.3.4) failed: %v", err)
		}
		if q4 != "4.3.2.1.origin.asn.cymru.com" {
			t.Fatalf("CymruQueryName(1.2.3.4) = %q, want 4.3.2.1.origin.asn.cymru.com", q4)
		}

		q6, err := CymruQueryName(netip.MustParseAddr("2606:4700::1111"))
		if err != nil {
			t.Fatalf("CymruQueryName(2606:4700::1111) failed: %v", err)
		}
		wantQ6 := "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.6.0.6.2.origin6.asn.cymru.com"
		if q6 != wantQ6 {
			t.Fatalf("CymruQueryName(2606:4700::1111) = %q, want %q", q6, wantQ6)
		}

		if _, err := CymruQueryName(netip.Addr{}); err == nil {
			t.Fatalf("CymruQueryName(invalid) = nil, want error")
		}
	})

	t.Run("ParseCymruTXT", func(t *testing.T) {
		t.Parallel()
		asns, pfx, cc, err := ParseCymruTXT([]string{"13335 | 104.18.16.0/20 | US | arin | 2014-03-28"})
		if err != nil {
			t.Fatalf("ParseCymruTXT(single) failed: %v", err)
		}
		if !slices.Equal(asns, []uint32{13335}) || pfx != "104.18.16.0/20" || cc != "US" {
			t.Fatalf("ParseCymruTXT(single) = (%v, %q, %q), want ([13335], 104.18.16.0/20, US)", asns, pfx, cc)
		}

		asns2, pfx2, cc2, err := ParseCymruTXT([]string{"13335 20940 | 104.18.16.0/20 | US | arin | 2014-03-28"})
		if err != nil {
			t.Fatalf("ParseCymruTXT(multi) failed: %v", err)
		}
		if !slices.Equal(asns2, []uint32{13335, 20940}) || pfx2 != "104.18.16.0/20" || cc2 != "US" {
			t.Fatalf("ParseCymruTXT(multi) = (%v, %q, %q), want ([13335 20940], 104.18.16.0/20, US)", asns2, pfx2, cc2)
		}

		asnsNA, pfxNA, ccNA, errNA := ParseCymruTXT([]string{"NA | 198.51.100.0/24 | ZZ | arin | "})
		if errNA != nil || len(asnsNA) != 0 || pfxNA != "198.51.100.0/24" || ccNA != "ZZ" {
			t.Fatalf("ParseCymruTXT(NA) = (%v, %q, %q, %v), want ([], 198.51.100.0/24, ZZ, nil)", asnsNA, pfxNA, ccNA, errNA)
		}

		if _, _, _, err := ParseCymruTXT([]string{""}); err == nil {
			t.Fatalf("ParseCymruTXT(empty string) = nil, want error")
		}

		if _, _, _, err := ParseCymruTXT(nil); err == nil {
			t.Fatalf("ParseCymruTXT(nil) = nil, want error")
		}
	})
}

func startCDNTestTLSServer(t *testing.T, cert tls.Certificate, handler http.Handler) (uint16, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	port := uint16(srv.Listener.Addr().(*net.TCPAddr).Port)
	return port, &hits
}

func TestAnalyzeCDN_AllSignalsAndEdgeCases(t *testing.T) {
	t.Parallel()

	nonCDNOriginIP := netip.MustParseAddr("9.9.9.9")
	nonCDNTXTFn := func(_ context.Context, _ string) ([]string, error) {
		return []string{"64512 | 9.9.9.0/24 | US | arin | 2020-01-01"}, nil
	}
	emptyCNAMEFn := func(_ context.Context, host string) (string, error) {
		return host + ".", nil
	}
	emptyMatcher, err := NewCDNMatcher(&CDNCIDRsBundle{
		Providers: map[string]CDNProviderCIDRs{
			"fastly": {IPv4: []string{"23.235.32.0/20"}},
		},
	})
	if err != nil {
		t.Fatalf("NewCDNMatcher: %v", err)
	}

	t.Run("CNAME_suffix_boundaries", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			domain      string
			cname       string
			wantLayer   TerminationLayer
			wantVis     OriginPQCVisibility
			wantProv    string
			wantEmptyCN bool
		}{
			{
				name:      "cloudfront_uppercase_trailing_dot",
				domain:    "app.example.test",
				cname:     "D111111ABCDEF8.CLOUDFRONT.NET.",
				wantLayer: TerminationEdgeCDN,
				wantVis:   VisibilityMaskedByCDNEdge,
				wantProv:  "cloudfront",
			},
			{
				name:      "akamai_edgekey_suffix",
				domain:    "www.example.test",
				cname:     "www.example.test.edgekey.net.",
				wantLayer: TerminationEdgeCDN,
				wantVis:   VisibilityMaskedByCDNEdge,
				wantProv:  "akamai",
			},
			{
				name:        "cname_equal_to_domain_ignored",
				domain:      "origin.example.test",
				cname:       "origin.example.test.",
				wantLayer:   TerminationOriginDirect,
				wantVis:     VisibilityDirectOrigin,
				wantProv:    "",
				wantEmptyCN: true,
			},
			{
				name:      "lookalike_evilcloudfront_must_not_match",
				domain:    "evil.example.test",
				cname:     "evilcloudfront.net.",
				wantLayer: TerminationOriginDirect,
				wantVis:   VisibilityDirectOrigin,
				wantProv:  "",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res, err := AnalyzeCDN(t.Context(), CDNConfig{
					Domain:   tc.domain,
					PinnedIP: nonCDNOriginIP,
					Port:     443,
					Matcher:  emptyMatcher,
					NoHTTP:   true,
					Timeout:  2 * time.Second,
					LookupTXTFn: func(_ context.Context, _ string) ([]string, error) {
						return []string{"64512 | 9.9.9.0/24 | US | arin | 2020-01-01"}, nil
					},
					LookupCNAMEFn: func(_ context.Context, _ string) (string, error) {
						return tc.cname, nil
					},
				})
				if err != nil {
					t.Fatalf("AnalyzeCDN failed: %v", err)
				}
				if res.TerminationLayer != tc.wantLayer {
					t.Fatalf("TerminationLayer = %q, want %q (signals=%+v)", res.TerminationLayer, tc.wantLayer, res.Signals)
				}
				if res.OriginPQCVisibility != tc.wantVis {
					t.Fatalf("OriginPQCVisibility = %q, want %q", res.OriginPQCVisibility, tc.wantVis)
				}
				if res.AttributedProvider != tc.wantProv {
					t.Fatalf("AttributedProvider = %q, want %q", res.AttributedProvider, tc.wantProv)
				}
				if tc.wantEmptyCN && res.CNAME != "" {
					t.Fatalf("CNAME = %q, want empty when CNAME equals Domain", res.CNAME)
				}
			})
		}
	})

	t.Run("HTTP_HEAD_expired_cert_no_redirect_no_http_and_ssrf", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		expiredCert := makeTestCDNLeafCert(t, "cdn.example.test", "Test Org", "Test CA", "Test CA",
			[]string{"cdn.example.test"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
		validCert := makeTestCDNLeafCert(t, "cdn.example.test", "Test Org", "Test CA", "Test CA",
			[]string{"cdn.example.test"}, now.Add(-1*time.Hour), now.Add(24*time.Hour))

		t.Run("expired_cert_delivers_Cf_Ray_via_HEAD", func(t *testing.T) {
			t.Parallel()
			var gotMethod atomic.Value
			port, hits := startCDNTestTLSServer(t, expiredCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod.Store(r.Method)
				w.Header().Set("Cf-Ray", "8abc123-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "cdn.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				Timeout:       3 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if hits.Load() != 1 {
				t.Fatalf("HTTP hits = %d, want 1", hits.Load())
			}
			if m, _ := gotMethod.Load().(string); m != http.MethodHead {
				t.Fatalf("HTTP method = %q, want HEAD", m)
			}
			if res.HTTPStatus != http.StatusOK {
				t.Fatalf("HTTPStatus = %d, want 200", res.HTTPStatus)
			}
			if res.TerminationLayer != TerminationEdgeCDN || res.AttributedProvider != "cloudflare" {
				t.Fatalf("got (%q, %q), want (EDGE_CDN_TERMINATED, cloudflare)", res.TerminationLayer, res.AttributedProvider)
			}
		})

		t.Run("redirect_302_not_followed", func(t *testing.T) {
			t.Parallel()
			var redirHits atomic.Int64
			port, hits := startCDNTestTLSServer(t, validCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redir" {
					redirHits.Add(1)
					w.Header().Set("Cf-Ray", "should-never-see")
					w.WriteHeader(http.StatusOK)
					return
				}
				w.Header().Set("Location", "/redir")
				w.WriteHeader(http.StatusFound)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "cdn.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				Timeout:       3 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if hits.Load() != 1 || redirHits.Load() != 0 {
				t.Fatalf("hits=%d redirHits=%d, want 1 and 0", hits.Load(), redirHits.Load())
			}
			if res.HTTPStatus != http.StatusFound {
				t.Fatalf("HTTPStatus = %d, want 302", res.HTTPStatus)
			}
			if res.TerminationLayer != TerminationOriginDirect {
				t.Fatalf("TerminationLayer = %q, want %q", res.TerminationLayer, TerminationOriginDirect)
			}
		})

		t.Run("no_http_skips_http_probe", func(t *testing.T) {
			t.Parallel()
			port, hits := startCDNTestTLSServer(t, validCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cf-Ray", "8abc123-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "cdn.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				NoHTTP:        true,
				Timeout:       2 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("NoHTTP=true made %d HTTP requests, want 0", hits.Load())
			}
			if res.HTTPStatus != 0 || res.TerminationLayer != TerminationOriginDirect {
				t.Fatalf("HTTPStatus=%d TerminationLayer=%q, want 0 / ORIGIN_OR_SELF_HOSTED", res.HTTPStatus, res.TerminationLayer)
			}
		})

		t.Run("allowLoopback_false_blocks_loopback_with_errSSRFBlocked", func(t *testing.T) {
			t.Parallel()
			port, hits := startCDNTestTLSServer(t, validCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cf-Ray", "8abc123-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "cdn.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				NoHTTP:        false,
				Timeout:       2 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: false,
			})
			if hits.Load() != 0 {
				t.Fatalf("allowLoopback=false contacted 127.0.0.1 %d times, want 0", hits.Load())
			}
			blockedInWarnings := res != nil && strings.Contains(strings.Join(res.Warnings, "\n"), errSSRFBlocked.Error())
			if !errors.Is(err, errSSRFBlocked) && !(err == nil && blockedInWarnings && res.HTTPStatus == 0) {
				t.Fatalf("AnalyzeCDN(allowLoopback=false) = (res=%+v, err=%v), want errSSRFBlocked", res, err)
			}
		})
	})

	t.Run("Fastly_x_served_by_corroboration_rule", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		cert := makeTestCDNLeafCert(t, "fastly.example.test", "Test Org", "Test CA", "Test CA",
			[]string{"fastly.example.test"}, now.Add(-1*time.Hour), now.Add(24*time.Hour))

		t.Run("x_served_by_cache_alone_stays_origin_direct", func(t *testing.T) {
			t.Parallel()
			port, _ := startCDNTestTLSServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("x-served-by", "cache-iad1-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "fastly.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				Timeout:       3 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if res.TerminationLayer != TerminationOriginDirect || res.OriginPQCVisibility != VisibilityDirectOrigin {
				t.Fatalf("got (%q, %q), want ORIGIN_OR_SELF_HOSTED / DIRECT_ORIGIN_OBSERVED", res.TerminationLayer, res.OriginPQCVisibility)
			}
		})

		t.Run("x_served_by_cache_plus_via_varnish_is_fastly_edge", func(t *testing.T) {
			t.Parallel()
			port, _ := startCDNTestTLSServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("x-served-by", "cache-iad1-IAD")
				w.Header().Set("Via", "1.1 varnish")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "fastly.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       emptyMatcher,
				Timeout:       3 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if res.TerminationLayer != TerminationEdgeCDN || res.AttributedProvider != "fastly" {
				t.Fatalf("got (%q, %q), want (EDGE_CDN_TERMINATED, fastly)", res.TerminationLayer, res.AttributedProvider)
			}
		})

		t.Run("x_served_by_cache_plus_fastly_ASN_54113_is_fastly_edge", func(t *testing.T) {
			t.Parallel()
			port, _ := startCDNTestTLSServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("x-served-by", "cache-iad1-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:   "fastly.example.test",
				PinnedIP: netip.MustParseAddr("127.0.0.1"),
				Port:     port,
				Matcher:  emptyMatcher,
				Timeout:  3 * time.Second,
				LookupTXTFn: func(_ context.Context, _ string) ([]string, error) {
					return []string{"54113 | 151.101.0.0/16 | US | arin | 2011-05-01"}, nil
				},
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if res.TerminationLayer != TerminationEdgeCDN || res.AttributedProvider != "fastly" {
				t.Fatalf("got (%q, %q), want (EDGE_CDN_TERMINATED, fastly)", res.TerminationLayer, res.AttributedProvider)
			}
		})

		t.Run("x_served_by_cache_plus_fastly_CIDR_is_fastly_edge", func(t *testing.T) {
			t.Parallel()
			fastlyMatcher, err := NewCDNMatcher(&CDNCIDRsBundle{
				Providers: map[string]CDNProviderCIDRs{
					"fastly": {IPv4: []string{"127.0.0.0/8"}},
				},
			})
			if err != nil {
				t.Fatalf("NewCDNMatcher: %v", err)
			}
			port, _ := startCDNTestTLSServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("x-served-by", "cache-iad1-IAD")
				w.WriteHeader(http.StatusOK)
			}))
			res, err := AnalyzeCDN(t.Context(), CDNConfig{
				Domain:        "fastly.example.test",
				PinnedIP:      netip.MustParseAddr("127.0.0.1"),
				Port:          port,
				Matcher:       fastlyMatcher,
				Timeout:       3 * time.Second,
				LookupTXTFn:   nonCDNTXTFn,
				LookupCNAMEFn: emptyCNAMEFn,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzeCDN failed: %v", err)
			}
			if res.TerminationLayer != TerminationEdgeCDN || res.AttributedProvider != "fastly" {
				t.Fatalf("got (%q, %q), want (EDGE_CDN_TERMINATED, fastly)", res.TerminationLayer, res.AttributedProvider)
			}
		})
	})

	t.Run("CertMetadata_Tier2_Invariance", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC()
		cfCert := makeTestCDNLeafCert(t, "origin.example.test", "Cloudflare, Inc.", "Cloudflare, Inc.", "Cloudflare Inc ECC CA-3",
			[]string{"origin.example.test"}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
		parsedLeaf, err := x509.ParseCertificate(cfCert.Certificate[0])
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		parsedIssuer, err := x509.ParseCertificate(cfCert.Certificate[1])
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}

		res, err := AnalyzeCDN(t.Context(), CDNConfig{
			Domain:        "origin.example.test",
			PinnedIP:      nonCDNOriginIP,
			Port:          443,
			Matcher:       emptyMatcher,
			PeerCerts:     []*x509.Certificate{parsedLeaf, parsedIssuer},
			NoHTTP:        true,
			Timeout:       2 * time.Second,
			LookupTXTFn:   nonCDNTXTFn,
			LookupCNAMEFn: emptyCNAMEFn,
		})
		if err != nil {
			t.Fatalf("AnalyzeCDN failed: %v", err)
		}
		if res.TerminationLayer != TerminationOriginDirect || res.OriginPQCVisibility != VisibilityDirectOrigin {
			t.Fatalf("got (%q, %q), want ORIGIN_OR_SELF_HOSTED / DIRECT_ORIGIN_OBSERVED", res.TerminationLayer, res.OriginPQCVisibility)
		}
	})

	t.Run("Cloud_IaaS_vs_Direct_Origin", func(t *testing.T) {
		t.Parallel()
		resAWS, err := AnalyzeCDN(t.Context(), CDNConfig{
			Domain:   "alb.example.test",
			PinnedIP: nonCDNOriginIP,
			Port:     443,
			Matcher:  emptyMatcher,
			NoHTTP:   true,
			Timeout:  2 * time.Second,
			LookupTXTFn: func(_ context.Context, _ string) ([]string, error) {
				return []string{"16509 | 9.9.9.0/24 | US | arin | 2020-01-01"}, nil
			},
			LookupCNAMEFn: emptyCNAMEFn,
		})
		if err != nil {
			t.Fatalf("AnalyzeCDN(AWS IaaS) failed: %v", err)
		}
		if resAWS.TerminationLayer != TerminationCloudLB || resAWS.OriginPQCVisibility != VisibilityCloudLBTerminated {
			t.Fatalf("AWS IaaS got (%q, %q), want CLOUD_IAAS_OR_LB / CLOUD_LB_TERMINATED", resAWS.TerminationLayer, resAWS.OriginPQCVisibility)
		}

		resDirect, err := AnalyzeCDN(t.Context(), CDNConfig{
			Domain:        "direct.example.test",
			PinnedIP:      nonCDNOriginIP,
			Port:          443,
			Matcher:       emptyMatcher,
			NoHTTP:        true,
			Timeout:       2 * time.Second,
			LookupTXTFn:   nonCDNTXTFn,
			LookupCNAMEFn: emptyCNAMEFn,
		})
		if err != nil {
			t.Fatalf("AnalyzeCDN(Direct) failed: %v", err)
		}
		if resDirect.TerminationLayer != TerminationOriginDirect || resDirect.OriginPQCVisibility != VisibilityDirectOrigin {
			t.Fatalf("Direct got (%q, %q), want ORIGIN_OR_SELF_HOSTED / DIRECT_ORIGIN_OBSERVED", resDirect.TerminationLayer, resDirect.OriginPQCVisibility)
		}
	})

	t.Run("DNS_failure_tolerance_vs_ctx_Canceled", func(t *testing.T) {
		t.Parallel()
		res, err := AnalyzeCDN(t.Context(), CDNConfig{
			Domain:   "dnsfail.example.test",
			PinnedIP: nonCDNOriginIP,
			Port:     443,
			Matcher:  emptyMatcher,
			NoHTTP:   true,
			Timeout:  2 * time.Second,
			LookupTXTFn: func(_ context.Context, _ string) ([]string, error) {
				return nil, errors.New("dns temporary failure")
			},
			LookupCNAMEFn: func(_ context.Context, _ string) (string, error) {
				return "", errors.New("cname lookup failed")
			},
		})
		if err != nil {
			t.Fatalf("AnalyzeCDN(non-fatal DNS failure) = %v, want nil error with warnings", err)
		}
		if len(res.Warnings) == 0 {
			t.Fatalf("expected non-empty Warnings on DNS failures")
		}
		if res.TerminationLayer != TerminationOriginDirect {
			t.Fatalf("TerminationLayer = %q, want %q", res.TerminationLayer, TerminationOriginDirect)
		}

		preCtx, preCancel := context.WithCancel(t.Context())
		preCancel()
		if _, err := AnalyzeCDN(preCtx, CDNConfig{
			Domain:        "cancel.example.test",
			PinnedIP:      nonCDNOriginIP,
			Port:          443,
			Matcher:       emptyMatcher,
			NoHTTP:        true,
			Timeout:       2 * time.Second,
			LookupTXTFn:   nonCDNTXTFn,
			LookupCNAMEFn: emptyCNAMEFn,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("AnalyzeCDN(pre-cancelled ctx) err = %v, want context.Canceled", err)
		}

		midCtx, midCancel := context.WithCancel(t.Context())
		defer midCancel()
		if _, err := AnalyzeCDN(midCtx, CDNConfig{
			Domain:   "midcancel.example.test",
			PinnedIP: nonCDNOriginIP,
			Port:     443,
			Matcher:  emptyMatcher,
			NoHTTP:   true,
			Timeout:  2 * time.Second,
			LookupTXTFn: func(ctx context.Context, _ string) ([]string, error) {
				midCancel()
				return nil, ctx.Err()
			},
			LookupCNAMEFn: emptyCNAMEFn,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("AnalyzeCDN(mid-cancelled ctx) err = %v, want context.Canceled", err)
		}
	})
}

func TestRedactEdgePoPSignals(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	cert := makeTestCDNLeafCert(t, "pop.example.test", "Test Org", "Test CA", "Test CA",
		[]string{"pop.example.test"}, now.Add(-1*time.Hour), now.Add(24*time.Hour))

	port, _ := startCDNTestTLSServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cf-Ray", "99aabbcc1122-XYZ")
		w.Header().Set("X-Amz-Cf-Pop", "XYZ50-P1")
		w.Header().Set("X-Served-By", "cache-xyz123-XYZ")
		w.Header().Set("X-Azure-Ref", "Ref A: AAA Ref B: XYZEDGE01 Ref C: BBB")
		w.WriteHeader(http.StatusOK)
	}))

	res, err := AnalyzeCDN(t.Context(), CDNConfig{
		Domain:   "pop.example.test",
		PinnedIP: netip.MustParseAddr("127.0.0.1"),
		Port:     port,
		Timeout:  3 * time.Second,
		LookupTXTFn: func(_ context.Context, _ string) ([]string, error) {
			return []string{"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"}, nil
		},
		LookupCNAMEFn: func(_ context.Context, h string) (string, error) { return h + ".", nil },
		RedactEdgePoP: true,
		allowLoopback: true,
	})
	if err != nil {
		t.Fatalf("AnalyzeCDN(RedactEdgePoP) failed: %v", err)
	}
	if res.TerminationLayer != TerminationEdgeCDN || res.AttributedProvider != "cloudflare" {
		t.Fatalf("got (%s, %q), want (EDGE_CDN_TERMINATED, cloudflare)", res.TerminationLayer, res.AttributedProvider)
	}
	for _, sig := range res.Signals {
		if strings.Contains(strings.ToUpper(sig.Evidence), "XYZ") {
			t.Fatalf("RedactEdgePoP left raw PoP token in evidence: %+v", sig)
		}
	}
}
