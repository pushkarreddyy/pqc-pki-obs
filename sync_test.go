package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testSyntheticCert struct {
	cn        string
	caOwner   string
	notBefore time.Time
	notAfter  time.Time
	sha256Hex string
	pemText   string
}

type testCAKeys struct {
	p384 *ecdsa.PrivateKey
	rsa  *rsa.PrivateKey
}

func generateTestCAKeys(t *testing.T) testCAKeys {
	t.Helper()
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("GenerateKey(RSA-4096): %v", err)
	}
	return testCAKeys{p384: p384Key, rsa: rsaKey}
}

func makeSyntheticCACert(t *testing.T, priv any, pub any, caOwner, cn string, notBefore, notAfter time.Time, isRoot bool) testSyntheticCert {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{caOwner},
			CommonName:   cn,
		},
		NotBefore:             notBefore.UTC(),
		NotAfter:              notAfter.UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if !isRoot {
		tmpl.MaxPathLen = 0
		tmpl.MaxPathLenZero = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", cn, err)
	}
	sum := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return testSyntheticCert{
		cn:        cn,
		caOwner:   caOwner,
		notBefore: notBefore.UTC(),
		notAfter:  notAfter.UTC(),
		sha256Hex: strings.ToUpper(hex.EncodeToString(sum[:])),
		pemText:   string(pemBytes),
	}
}

func encodeCSVRows(t *testing.T, bom bool, header []string, rows [][]string) string {
	t.Helper()
	var buf bytes.Buffer
	if bom {
		buf.WriteString("\xef\xbb\xbf")
	}
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		t.Fatalf("csv.Write header: %v", err)
	}
	for _, r := range rows {
		if err := w.Write(r); err != nil {
			t.Fatalf("csv.Write row: %v", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatalf("csv.Flush: %v", err)
	}
	return buf.String()
}

type syncFixture struct {
	v5CSV        string
	decade1CSV   string
	decade2CSV   string
	intsCSV      string
	cfV4         string
	cfV6         string
	awsJSON      string
	fastlyJSON   string
	v5Status     int
	awsStatus    int
	cfStatus     int
	fastlyStatus int
}

func buildCDNPayloads(t *testing.T, reverseOrder bool) (cfV4, cfV6, awsJSON, fastlyJSON string) {
	t.Helper()
	cfV4List := []string{"173.245.48.0/20", "103.21.244.0/22"}
	cfV6List := []string{"2606:4700::/32", "2400:cb00::/32"}
	cfPrefixes := []string{"13.32.0.0/15", "54.192.0.0/16"}
	cfV6Prefixes := []string{"2600:9000:5300::/48", "2600:9000:fff0::/48"}
	fastlyV4 := []string{"43.249.72.0/22", "23.235.32.0/20"}
	fastlyV6 := []string{"2a04:4e42::/32", "2a04:4e40::/32"}

	if reverseOrder {
		slices.Reverse(cfV4List)
		slices.Reverse(cfV6List)
		slices.Reverse(cfPrefixes)
		slices.Reverse(cfV6Prefixes)
		slices.Reverse(fastlyV4)
		slices.Reverse(fastlyV6)
	}

	awsPayload := map[string]any{
		"syncToken":  "1700000000",
		"createDate": "2026-12-29-00-00-00",
		"prefixes": []map[string]string{
			{"ip_prefix": cfPrefixes[0], "region": "GLOBAL", "service": "CLOUDFRONT"},
			{"ip_prefix": "52.94.76.0/22", "region": "us-east-1", "service": "EC2"},
			{"ip_prefix": cfPrefixes[1], "region": "GLOBAL", "service": "CLOUDFRONT"},
		},
		"ipv6_prefixes": []map[string]string{
			{"ipv6_prefix": cfV6Prefixes[0], "region": "GLOBAL", "service": "CLOUDFRONT"},
			{"ipv6_prefix": "2600:1f18::/32", "region": "us-east-1", "service": "EC2"},
			{"ipv6_prefix": cfV6Prefixes[1], "region": "GLOBAL", "service": "CLOUDFRONT"},
		},
	}
	awsBytes, err := json.Marshal(awsPayload)
	if err != nil {
		t.Fatalf("json.Marshal awsPayload: %v", err)
	}
	fastlyPayload := map[string]any{
		"addresses":      fastlyV4,
		"ipv6_addresses": fastlyV6,
	}
	fastlyBytes, err := json.Marshal(fastlyPayload)
	if err != nil {
		t.Fatalf("json.Marshal fastlyPayload: %v", err)
	}
	return strings.Join(cfV4List, "\n") + "\n", strings.Join(cfV6List, "\n") + "\n", string(awsBytes), string(fastlyBytes)
}

func buildValidSyncFixture(t *testing.T, keys testCAKeys) (syncFixture, map[string]testSyntheticCert) {
	t.Helper()

	nb := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	naValid := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	naExpired := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	rootChromeApple := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "P384 Test Authority", "Test Chrome Apple P384 Root", nb, naValid, true)
	rootMSMozilla := makeSyntheticCACert(t, keys.rsa, &keys.rsa.PublicKey, "RSA4096 Test Authority", "Test MS Mozilla RSA4096 Root", nb, naValid, true)
	rootMSSMIME := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "SMIME Test Authority", "Test MS SMIME Excluded Root", nb, naValid, true)
	rootMSNotBefore := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "NotBefore Test Authority", "Test MS NotBefore Excluded Root", nb, naValid, true)
	rootRevoked := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "Revoked Test Authority", "Test Revoked Excluded Root", nb, naValid, true)
	rootExpired := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "Expired Root Authority", "Test Expired Included Root", nb, naExpired, true)

	intValid := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "P384 Intermediate Authority", "Test Valid Intermediate", nb, naValid, false)
	intExpired := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "Expired Intermediate Authority", "Test Expired Intermediate", nb, naExpired, false)
	intParentRevoked := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "Parent Revoked Authority", "Test Parent Revoked Intermediate", nb, naValid, false)
	intNonTLS := makeSyntheticCACert(t, keys.p384, &keys.p384.PublicKey, "NonTLS Intermediate Authority", "Test NonTLS Intermediate", nb, naValid, false)

	unusedBlankPEMFP := strings.Repeat("AA", 32)
	missingIntPEMFP := strings.Repeat("BB", 32)

	certs := map[string]testSyntheticCert{
		"rootChromeApple":  rootChromeApple,
		"rootMSMozilla":    rootMSMozilla,
		"rootMSSMIME":      rootMSSMIME,
		"rootMSNotBefore":  rootMSNotBefore,
		"rootRevoked":      rootRevoked,
		"rootExpired":      rootExpired,
		"intValid":         intValid,
		"intExpired":       intExpired,
		"intParentRevoked": intParentRevoked,
		"intNonTLS":        intNonTLS,
	}

	v5Header := []string{
		"CA Owner",
		"Certificate Name",
		"Certificate Record Type",
		"Revocation Status",
		"SHA-256 Fingerprint",
		"Valid From (GMT)",
		"Valid To (GMT)",
		"Chrome Status",
		"Apple Status",
		"Microsoft Status",
		"Mozilla Status",
		"TLS Capable",
	}
	v5Rows := [][]string{
		// Empty Revocation Status + TLS Capable == True -> MUST include in ChromeRoots & AppleRoots
		{rootChromeApple.caOwner, rootChromeApple.cn, "Root Certificate", "", rootChromeApple.sha256Hex, "2025.01.01", "2028.01.01", "Included", "Included", "", "", "True"},
		// Included in Microsoft & Mozilla + TLS Capable == True -> MUST include in MicrosoftRoots & MozillaRoots
		{rootMSMozilla.caOwner, rootMSMozilla.cn, "Root Certificate", "Not Revoked", rootMSMozilla.sha256Hex, "2025.01.01", "2028.01.01", "", "", "Included", "Included", "True"},
		// Microsoft Included + TLS Capable == False -> MUST exclude
		{rootMSSMIME.caOwner, rootMSSMIME.cn, "Root Certificate", "", rootMSSMIME.sha256Hex, "2025.01.01", "2028.01.01", "", "", "Included", "", "False"},
		// Microsoft NotBefore + TLS Capable == True -> MUST exclude
		{rootMSNotBefore.caOwner, rootMSNotBefore.cn, "Root Certificate", "", rootMSNotBefore.sha256Hex, "2025.01.01", "2028.01.01", "", "", "NotBefore", "", "True"},
		// Revoked root with Chrome Included -> MUST exclude
		{rootRevoked.caOwner, rootRevoked.cn, "Root Certificate", "Revoked", rootRevoked.sha256Hex, "2025.01.01", "2028.01.01", "Included", "", "", "", "True"},
		// Expired root (NotAfter < now) with Chrome+Apple Included + TLS Capable == True -> MUST exclude cleanly
		{rootExpired.caOwner, rootExpired.cn, "Root Certificate", "", rootExpired.sha256Hex, "2025.01.01", "2026.01.01", "Included", "Included", "", "", "True"},
		// Unselected non-TLS / revoked row whose PEM row in decade CSV is blank -> MUST NOT fail
		{"Unused Blank PEM Authority", "Test Unused Blank PEM", "Root Certificate", "Revoked", unusedBlankPEMFP, "2025.01.01", "2028.01.01", "", "", "", "", "False"},
		// Trusted TLS intermediate row in V5 whose PEM is absent from PEM CSVs -> skipped cleanly without error
		{"V5 Intermediate Missing PEM Authority", "Test V5 Missing PEM Intermediate", "Intermediate Certificate", "Not Revoked", missingIntPEMFP, "2025.01.01", "2028.01.01", "", "", "", "Trusted", "True"},
	}

	pemHeader := []string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)", "PEM Info"}
	decade1Rows := [][]string{
		{rootChromeApple.sha256Hex, rootChromeApple.pemText, rootChromeApple.pemText},
		{rootMSSMIME.sha256Hex, rootMSSMIME.pemText, rootMSSMIME.pemText},
		{rootMSNotBefore.sha256Hex, rootMSNotBefore.pemText, rootMSNotBefore.pemText},
		{rootExpired.sha256Hex, rootExpired.pemText, rootExpired.pemText},
		// Blank PEM for unselected/revoked row -> must not crash loadPEMCSV
		{unusedBlankPEMFP, "", ""},
	}
	decade2Rows := [][]string{
		{rootMSMozilla.sha256Hex, rootMSMozilla.pemText, rootMSMozilla.pemText},
		{rootRevoked.sha256Hex, rootRevoked.pemText, rootRevoked.pemText},
	}

	intsHeader := []string{
		"CA Owner",
		"Certificate Name",
		"Intermediate Certificate",
		"SHA-256 Fingerprint",
		"Valid From [GMT]",
		"Valid To [GMT]",
		"Valid From (GMT)",
		"Valid To (GMT)",
		"Revocation Status",
		"Trust",
		"Validation Status",
		"Trust Status",
		"Mozilla Status",
		"OneCRL Status",
		"TLS Capable",
		"PEM Info",
	}
	intsRows := [][]string{
		// Leading single-quote before PEM + Trusted + TLS Capable == True -> MUST strip ' and include
		{intValid.caOwner, intValid.cn, intValid.cn, intValid.sha256Hex, "2025.01.01", "2028.01.01", "2025.01.01", "2028.01.01", "Not Revoked", "Trusted", "Trusted", "Trusted", "Trusted", "", "True", "'" + intValid.pemText},
		// Expired intermediate (NotAfter < now) + Trusted + TLS Capable == True -> MUST exclude
		{intExpired.caOwner, intExpired.cn, intExpired.cn, intExpired.sha256Hex, "2025.01.01", "2026.01.01", "2025.01.01", "2026.01.01", "Not Revoked", "Trusted", "Trusted", "Trusted", "Trusted", "", "True", "'" + intExpired.pemText},
		// Parent Cert Revoked -> MUST exclude
		{intParentRevoked.caOwner, intParentRevoked.cn, intParentRevoked.cn, intParentRevoked.sha256Hex, "2025.01.01", "2028.01.01", "2025.01.01", "2028.01.01", "Parent Cert Revoked", "Parent Cert Revoked", "Parent Cert Revoked", "Parent Cert Revoked", "Parent Cert Revoked", "Parent Cert Revoked", "True", "'" + intParentRevoked.pemText},
		// TLS Capable == False -> MUST exclude
		{intNonTLS.caOwner, intNonTLS.cn, intNonTLS.cn, intNonTLS.sha256Hex, "2025.01.01", "2028.01.01", "2025.01.01", "2028.01.01", "Not Revoked", "Trusted", "Trusted", "Trusted", "Trusted", "", "False", "'" + intNonTLS.pemText},
	}

	cfV4, cfV6, awsJSON, fastlyJSON := buildCDNPayloads(t, false)
	return syncFixture{
		v5CSV:        encodeCSVRows(t, true, v5Header, v5Rows), // UTF-8 BOM at byte 0
		decade1CSV:   encodeCSVRows(t, false, pemHeader, decade1Rows),
		decade2CSV:   encodeCSVRows(t, false, pemHeader, decade2Rows),
		intsCSV:      encodeCSVRows(t, false, intsHeader, intsRows),
		cfV4:         cfV4,
		cfV6:         cfV6,
		awsJSON:      awsJSON,
		fastlyJSON:   fastlyJSON,
		v5Status:     http.StatusOK,
		awsStatus:    http.StatusOK,
		cfStatus:     http.StatusOK,
		fastlyStatus: http.StatusOK,
	}, certs
}

func reverseCSVBody(t *testing.T, rawCSV string, keepBOM bool) string {
	t.Helper()
	trimmed := strings.TrimPrefix(rawCSV, "\xef\xbb\xbf")
	r := csv.NewReader(strings.NewReader(trimmed))
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("reverseCSVBody ReadAll: %v", err)
	}
	if len(records) <= 2 {
		return rawCSV
	}
	header := records[0]
	rows := records[1:]
	slices.Reverse(rows)
	return encodeCSVRows(t, keepBOM, header, rows)
}

func startSyncMockServer(t *testing.T, initial syncFixture) (*httptest.Server, syncEndpoints, *atomic.Pointer[syncFixture], *[]string, *sync.Mutex) {
	t.Helper()
	var fxPtr atomic.Pointer[syncFixture]
	fxCopy := initial
	fxPtr.Store(&fxCopy)

	var mu sync.Mutex
	var userAgents []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		userAgents = append(userAgents, r.Header.Get("User-Agent"))
		mu.Unlock()
		cur := fxPtr.Load()

		switch r.URL.Path {
		case "/v5.csv":
			if cur.v5Status != http.StatusOK {
				http.Error(w, "v5 error", cur.v5Status)
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			_, _ = w.Write([]byte(cur.v5CSV))
		case "/decade1.csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			_, _ = w.Write([]byte(cur.decade1CSV))
		case "/decade2.csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			_, _ = w.Write([]byte(cur.decade2CSV))
		case "/intermediates.csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			_, _ = w.Write([]byte(cur.intsCSV))
		case "/cf-v4.txt":
			if cur.cfStatus != http.StatusOK {
				http.Error(w, "cf error", cur.cfStatus)
				return
			}
			_, _ = w.Write([]byte(cur.cfV4))
		case "/cf-v6.txt":
			_, _ = w.Write([]byte(cur.cfV6))
		case "/aws-ip-ranges.json":
			if cur.awsStatus != http.StatusOK {
				http.Error(w, "aws error", cur.awsStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(cur.awsJSON))
		case "/fastly-ips.json":
			if cur.fastlyStatus != http.StatusOK {
				http.Error(w, "fastly error", cur.fastlyStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(cur.fastlyJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	ep := syncEndpoints{
		ccadbV5:          srv.URL + "/v5.csv",
		ccadbDecadeURLs:  []string{srv.URL + "/decade1.csv", srv.URL + "/decade2.csv"},
		ccadbMozillaInts: srv.URL + "/intermediates.csv",
		cloudflareV4:     srv.URL + "/cf-v4.txt",
		cloudflareV6:     srv.URL + "/cf-v6.txt",
		awsIPRanges:      srv.URL + "/aws-ip-ranges.json",
		fastlyIPs:        srv.URL + "/fastly-ips.json",
	}
	return srv, ep, &fxPtr, &userAgents, &mu
}

func assertEntrySHA256Set(t *testing.T, label string, entries []CCADBEntry, want []string) {
	t.Helper()
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, strings.ToUpper(e.SHA256))
	}
	wantUpper := make([]string, 0, len(want))
	for _, w := range want {
		wantUpper = append(wantUpper, strings.ToUpper(w))
	}
	slices.Sort(got)
	slices.Sort(wantUpper)
	if !slices.Equal(got, wantUpper) {
		t.Fatalf("%s sha256 set = %v, want %v", label, got, wantUpper)
	}
}

func TestSyncAllOfflineSuccess(t *testing.T) {
	t.Parallel()

	// Sanity check defaultSyncEndpoints() produces non-empty HTTPS endpoints.
	defEP := defaultSyncEndpoints()
	if !strings.HasPrefix(defEP.ccadbV5, "https://") || len(defEP.ccadbDecadeURLs) == 0 ||
		!strings.HasPrefix(defEP.ccadbMozillaInts, "https://") || !strings.HasPrefix(defEP.cloudflareV4, "https://") ||
		!strings.HasPrefix(defEP.cloudflareV6, "https://") || !strings.HasPrefix(defEP.awsIPRanges, "https://") ||
		!strings.HasPrefix(defEP.fastlyIPs, "https://") {
		t.Fatalf("defaultSyncEndpoints() returned incomplete endpoints: %+v", defEP)
	}

	keys := generateTestCAKeys(t)
	fx1, certs := buildValidSyncFixture(t, keys)

	// Build a second fixture reusing the exact same generated certificates & CIDRs in reversed order.
	fx2 := fx1
	fx2.v5CSV = reverseCSVBody(t, fx1.v5CSV, true)
	fx2.decade1CSV = reverseCSVBody(t, fx1.decade1CSV, false)
	fx2.decade2CSV = reverseCSVBody(t, fx1.decade2CSV, false)
	fx2.intsCSV = reverseCSVBody(t, fx1.intsCSV, false)
	fx2.cfV4, fx2.cfV6, fx2.awsJSON, fx2.fastlyJSON = buildCDNPayloads(t, true)

	srv, ep, fxPtr, userAgents, uaMu := startSyncMockServer(t, fx1)

	tmpDir := t.TempDir()
	ccadbOut1 := filepath.Join(tmpDir, "ccadb1.json")
	cdnOut1 := filepath.Join(tmpDir, "cdn1.json")
	ccadbOut2 := filepath.Join(tmpDir, "ccadb2.json")
	cdnOut2 := filepath.Join(tmpDir, "cdn2.json")

	// Pre-populate output files to verify atomic overwrite replaces existing targets cleanly.
	if err := os.WriteFile(ccadbOut1, []byte("stale-ccadb"), 0o644); err != nil {
		t.Fatalf("WriteFile stale ccadbOut1: %v", err)
	}
	if err := os.WriteFile(cdnOut1, []byte("stale-cdn"), 0o644); err != nil {
		t.Fatalf("WriteFile stale cdnOut1: %v", err)
	}

	now1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now2 := time.Date(2026, 6, 2, 18, 45, 0, 0, time.UTC)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	ccadb1, cdn1, err := syncAll(ctx, ep, srv.Client(), now1, ccadbOut1, cdnOut1)
	if err != nil {
		t.Fatalf("syncAll(run1) failed: %v", err)
	}

	// Verify custom User-Agent sent on every HTTP request.
	uaMu.Lock()
	uas := slices.Clone(*userAgents)
	uaMu.Unlock()
	if len(uas) < 7 {
		t.Fatalf("expected >= 7 HTTP requests during syncAll, got %d", len(uas))
	}
	firstUA := uas[0]
	if firstUA == "" || strings.HasPrefix(firstUA, "Go-http-client/") {
		t.Fatalf("syncAll User-Agent = %q, want non-empty custom User-Agent", firstUA)
	}
	for i, ua := range uas {
		if ua != firstUA {
			t.Fatalf("request %d User-Agent = %q, want consistent %q", i, ua, firstUA)
		}
	}

	// Verify CCADB root store filtering & intermediate inclusion/exclusions.
	wantChromeApple := []string{certs["rootChromeApple"].sha256Hex}
	wantMSMozilla := []string{certs["rootMSMozilla"].sha256Hex}
	wantInts := []string{certs["intValid"].sha256Hex}

	assertEntrySHA256Set(t, "ChromeRoots", ccadb1.ChromeRoots, wantChromeApple)
	assertEntrySHA256Set(t, "AppleRoots", ccadb1.AppleRoots, wantChromeApple)
	assertEntrySHA256Set(t, "MicrosoftRoots", ccadb1.MicrosoftRoots, wantMSMozilla)
	assertEntrySHA256Set(t, "MozillaRoots", ccadb1.MozillaRoots, wantMSMozilla)
	assertEntrySHA256Set(t, "Intermediates", ccadb1.Intermediates, wantInts)

	if gotPEM := ccadb1.Intermediates[0].PEM; !strings.HasPrefix(gotPEM, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("intermediate PEM not stripped cleanly: %q", gotPEM)
	}
	if ccadb1.ChromeRoots[0].CAOwner != "P384 Test Authority" || ccadb1.ChromeRoots[0].SubjectCN != "Test Chrome Apple P384 Root" {
		t.Fatalf("ChromeRoots[0] metadata mismatch: %+v", ccadb1.ChromeRoots[0])
	}
	if ccadb1.ChromeRoots[0].NotBefore == "" || ccadb1.ChromeRoots[0].NotAfter == "" {
		t.Fatalf("ChromeRoots[0] missing validity timestamps: %+v", ccadb1.ChromeRoots[0])
	}
	if len(ccadb1.BundleSHA256) != 64 {
		t.Fatalf("BundleSHA256 = %q, want 64-char hex digest", ccadb1.BundleSHA256)
	}
	if len(ccadb1.SourceURLs) == 0 || len(cdn1.SourceURLs) == 0 {
		t.Fatalf("SourceURLs must be populated (ccadb=%v cdn=%v)", ccadb1.SourceURLs, cdn1.SourceURLs)
	}

	// Verify CDN filtering (CloudFront included, EC2 excluded) & deterministic sorting.
	if len(cdn1.Providers) != 3 {
		t.Fatalf("len(cdn1.Providers) = %d, want 3 (%v)", len(cdn1.Providers), cdn1.Providers)
	}
	for provName, prov := range cdn1.Providers {
		if slices.Contains(prov.IPv4, "52.94.76.0/22") {
			t.Fatalf("provider %q leaked AWS EC2 IPv4 prefix", provName)
		}
		if slices.Contains(prov.IPv6, "2600:1f18::/32") {
			t.Fatalf("provider %q leaked AWS EC2 IPv6 prefix", provName)
		}
	}
	cfProv, ok := cdn1.Providers["cloudflare"]
	if !ok {
		t.Fatalf("missing cloudflare provider in %v", cdn1.Providers)
	}
	if !slices.Equal(cfProv.IPv4, []string{"103.21.244.0/22", "173.245.48.0/20"}) {
		t.Fatalf("cloudflare IPv4 = %v, want sorted [103.21.244.0/22 173.245.48.0/20]", cfProv.IPv4)
	}
	if !slices.Equal(cfProv.IPv6, []string{"2400:cb00::/32", "2606:4700::/32"}) {
		t.Fatalf("cloudflare IPv6 = %v, want sorted [2400:cb00::/32 2606:4700::/32]", cfProv.IPv6)
	}
	fastlyProv, ok := cdn1.Providers["fastly"]
	if !ok {
		t.Fatalf("missing fastly provider in %v", cdn1.Providers)
	}
	if !slices.Equal(fastlyProv.IPv4, []string{"23.235.32.0/20", "43.249.72.0/22"}) {
		t.Fatalf("fastly IPv4 = %v, want sorted [23.235.32.0/20 43.249.72.0/22]", fastlyProv.IPv4)
	}
	if !slices.Equal(fastlyProv.IPv6, []string{"2a04:4e40::/32", "2a04:4e42::/32"}) {
		t.Fatalf("fastly IPv6 = %v, want sorted [2a04:4e40::/32 2a04:4e42::/32]", fastlyProv.IPv6)
	}
	var awsCF CDNProviderCIDRs
	foundCF := false
	for _, k := range []string{"cloudfront", "aws_cloudfront", "aws"} {
		if p, exists := cdn1.Providers[k]; exists {
			awsCF = p
			foundCF = true
			break
		}
	}
	if !foundCF {
		t.Fatalf("missing CloudFront provider in %v", cdn1.Providers)
	}
	if !slices.Equal(awsCF.IPv4, []string{"13.32.0.0/15", "54.192.0.0/16"}) {
		t.Fatalf("cloudfront IPv4 = %v, want sorted [13.32.0.0/15 54.192.0.0/16]", awsCF.IPv4)
	}
	if !slices.Equal(awsCF.IPv6, []string{"2600:9000:5300::/48", "2600:9000:fff0::/48"}) {
		t.Fatalf("cloudfront IPv6 = %v, want sorted [2600:9000:5300::/48 2600:9000:fff0::/48]", awsCF.IPv6)
	}

	// Verify output JSON files on disk parse cleanly and match returned bundles.
	rawCCADB, err := os.ReadFile(ccadbOut1)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", ccadbOut1, err)
	}
	var diskCCADB CCADBBundle
	if err := json.Unmarshal(rawCCADB, &diskCCADB); err != nil {
		t.Fatalf("Unmarshal ccadb1.json: %v", err)
	}
	if diskCCADB.BundleSHA256 != ccadb1.BundleSHA256 || len(diskCCADB.Intermediates) != 1 {
		t.Fatalf("disk CCADB mismatch: %+v vs %+v", diskCCADB, ccadb1)
	}

	rawCDN, err := os.ReadFile(cdnOut1)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", cdnOut1, err)
	}
	var diskCDN CDNCIDRsBundle
	if err := json.Unmarshal(rawCDN, &diskCDN); err != nil {
		t.Fatalf("Unmarshal cdn1.json: %v", err)
	}
	if diskCDN.SHA256 != cdn1.SHA256 || len(diskCDN.Providers) != 3 {
		t.Fatalf("disk CDN mismatch: %+v vs %+v", diskCDN, cdn1)
	}

	// Run 2 with reversed CSV/JSON input order and different now timestamp -> identical BundleSHA256 and CDN SHA256.
	fxPtr.Store(&fx2)
	ccadb2, cdn2, err := syncAll(ctx, ep, srv.Client(), now2, ccadbOut2, cdnOut2)
	if err != nil {
		t.Fatalf("syncAll(run2) failed: %v", err)
	}
	if ccadb1.FetchedUTC == ccadb2.FetchedUTC {
		t.Fatalf("expected FetchedUTC to reflect different now timestamps (%q vs %q)", ccadb1.FetchedUTC, ccadb2.FetchedUTC)
	}
	if ccadb1.BundleSHA256 != ccadb2.BundleSHA256 {
		t.Fatalf("CCADB BundleSHA256 changed across timestamps/ordering: %q vs %q", ccadb1.BundleSHA256, ccadb2.BundleSHA256)
	}
	if cdn1.SHA256 != cdn2.SHA256 {
		t.Fatalf("CDN SHA256 changed across timestamps/ordering: %q vs %q", cdn1.SHA256, cdn2.SHA256)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", tmpDir, err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("leftover atomic temp file in %s: %s", tmpDir, entry.Name())
		}
	}
}

func TestSyncAllFailureModes(t *testing.T) {
	t.Parallel()
	keys := generateTestCAKeys(t)

	cases := []struct {
		name   string
		mutate func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert)
	}{
		{
			name: "missing_pem_for_included_root",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				// Empty decade PEM CSVs while V5 still has Included roots -> must NOT silently skip.
				fx.decade1CSV = encodeCSVRows(t, false, []string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)", "PEM Info"}, nil)
				fx.decade2CSV = encodeCSVRows(t, false, []string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)", "PEM Info"}, nil)
			},
		},
		{
			name: "mismatched_sha256_fingerprint_pem",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				// Pair rootChromeApple's fingerprint with rootMSMozilla's PEM -> hash mismatch error.
				pemHeader := []string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)", "PEM Info"}
				fx.decade1CSV = encodeCSVRows(t, false, pemHeader, [][]string{
					{certs["rootChromeApple"].sha256Hex, certs["rootMSMozilla"].pemText, certs["rootMSMozilla"].pemText},
				})
			},
		},
		{
			name: "corrupt_pem_data",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				pemHeader := []string{"SHA-256 Fingerprint", "X.509 Certificate (PEM)", "PEM Info"}
				badPEM := "-----BEGIN CERTIFICATE-----\nNOTVALIDBASE64!!!\n-----END CERTIFICATE-----\n"
				fx.decade1CSV = encodeCSVRows(t, false, pemHeader, [][]string{
					{certs["rootChromeApple"].sha256Hex, badPEM, badPEM},
				})
			},
		},
		{
			name: "http_403_from_ccadb",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.v5Status = http.StatusForbidden
			},
		},
		{
			name: "http_500_from_aws_cdn",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.awsStatus = http.StatusInternalServerError
			},
		},
		{
			name: "malformed_cidr_in_aws",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.awsJSON = `{"prefixes":[{"ip_prefix":"not-a-cidr","service":"CLOUDFRONT"}],"ipv6_prefixes":[]}`
			},
		},
		{
			name: "malformed_cidr_in_cloudflare",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.cfV4 = "999.999.999.999/24\n"
			},
		},
		{
			name: "empty_cloudflare_ipv4_list",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.cfV4 = "   \n\n"
			},
		},
		{
			name: "empty_cloudflare_ipv6_list",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.cfV6 = "\n"
			},
		},
		{
			name: "wrong_ip_family_v4_in_cloudflare_v6",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.cfV6 = "1.1.1.0/24\n"
			},
		},
		{
			name: "zero_cloudfront_prefixes_in_aws",
			mutate: func(_ *testing.T, fx *syncFixture, _ map[string]testSyntheticCert) {
				fx.awsJSON = `{"prefixes":[{"ip_prefix":"52.94.76.0/22","service":"EC2"}],"ipv6_prefixes":[]}`
			},
		},
		{
			name: "missing_required_v5_sha256_column",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				badHeader := []string{"CA Owner", "Certificate Name", "Certificate Record Type", "Revocation Status", "Chrome Status", "TLS Capable"}
				fx.v5CSV = encodeCSVRows(t, true, badHeader, [][]string{
					{certs["rootChromeApple"].caOwner, certs["rootChromeApple"].cn, "Root Certificate", "", "Included", "True"},
				})
			},
		},
		{
			name: "missing_required_v5_ca_owner_column",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				badHeader := []string{"Certificate Name", "Certificate Record Type", "Revocation Status", "SHA-256 Fingerprint", "Chrome Status", "TLS Capable"}
				fx.v5CSV = encodeCSVRows(t, true, badHeader, [][]string{
					{certs["rootChromeApple"].cn, "Root Certificate", "", certs["rootChromeApple"].sha256Hex, "Included", "True"},
				})
			},
		},
		{
			name: "missing_required_intermediates_pem_column",
			mutate: func(t *testing.T, fx *syncFixture, certs map[string]testSyntheticCert) {
				badHeader := []string{"CA Owner", "Certificate Name", "SHA-256 Fingerprint", "Revocation Status", "TLS Capable"}
				fx.intsCSV = encodeCSVRows(t, false, badHeader, [][]string{
					{certs["intValid"].caOwner, certs["intValid"].cn, certs["intValid"].sha256Hex, "Not Revoked", "True"},
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx, certs := buildValidSyncFixture(t, keys)
			tc.mutate(t, &fx, certs)

			srv, ep, _, _, _ := startSyncMockServer(t, fx)
			tmpDir := t.TempDir()
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, _, err := syncAll(ctx, ep, srv.Client(), now, filepath.Join(tmpDir, "ccadb.json"), filepath.Join(tmpDir, "cdn.json"))
			if err == nil {
				t.Fatalf("syncAll(%s) succeeded unexpectedly, want explicit error", tc.name)
			}
		})
	}
}

func TestCheckAndCLIRouting(t *testing.T) {
	t.Parallel()

	t.Run("run_help", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"--help"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run(--help) = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if stdout.Len() == 0 {
			t.Fatalf("run(--help) wrote empty stdout")
		}
	})

	t.Run("run_scan_missing_targets", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"scan"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run(scan) = %d, want 2", code)
		}
		errMsg := strings.ToLower(stderr.String())
		if !strings.Contains(errMsg, "--targets") {
			t.Fatalf("run(scan) stderr = %q, want --targets validation message", stderr.String())
		}
	})

	t.Run("run_unknown_subcommand", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"unknown"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run(unknown) = %d, want 2", code)
		}
		if stderr.Len() == 0 {
			t.Fatalf("run(unknown) wrote empty stderr")
		}
	})

	t.Run("sync_ccadb_cli_flags_and_collisions", func(t *testing.T) {
		t.Parallel()

		t.Run("help", func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{"sync-ccadb", "--help"}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("run(sync-ccadb --help) = %d, want 0 (stderr=%q)", code, stderr.String())
			}
		})

		tmpDir := t.TempDir()
		outPath := filepath.Join(tmpDir, "ccadb.json")
		cdnPath := filepath.Join(tmpDir, "cdn.json")
		sameLower := filepath.Join(tmpDir, "same.json")
		sameMixed := filepath.Join(tmpDir, "Same.json")

		errCases := []struct {
			name string
			args []string
		}{
			{name: "missing_out", args: []string{"sync-ccadb", "--cdn-out", cdnPath}},
			{name: "missing_cdn_out", args: []string{"sync-ccadb", "--out", outPath}},
			{name: "zero_timeout", args: []string{"sync-ccadb", "--out", outPath, "--cdn-out", cdnPath, "--timeout", "0s"}},
			{name: "extra_positional_arg", args: []string{"sync-ccadb", "--out", outPath, "--cdn-out", cdnPath, "extra"}},
			{name: "identical_out_and_cdn_out", args: []string{"sync-ccadb", "--out", sameLower, "--cdn-out", sameLower}},
			{name: "case_collision_out_and_cdn_out", args: []string{"sync-ccadb", "--out", sameMixed, "--cdn-out", sameLower}},
		}

		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var stdout, stderr bytes.Buffer
				code := run(t.Context(), tc.args, &stdout, &stderr)
				if code != 2 {
					t.Fatalf("run(%v) = %d, want 2 (stdout=%q stderr=%q)", tc.args, code, stdout.String(), stderr.String())
				}
			})
		}
	})

	t.Run("run_check_flags_after_domain", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"check", "example.com", "--fast"}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run(check example.com --fast) = %d, want 2 (stderr=%q)", code, stderr.String())
		}
	})

	t.Run("runCheck_rejects_invalid_inputs", func(t *testing.T) {
		t.Parallel()
		invalidCases := []struct {
			name string
			args []string
		}{
			{name: "host_with_port", args: []string{"example.com:8443"}},
			{name: "url_scheme", args: []string{"https://example.com"}},
			{name: "cidr_notation", args: []string{"1.2.3.4/24"}},
			{name: "missing_domain", args: []string{}},
			{name: "extra_positional_args", args: []string{"example.com", "extra.com"}},
			{name: "flags_after_domain", args: []string{"example.com", "--fast"}},
			{name: "literal_ipv4_public", args: []string{"1.1.1.1"}},
			{name: "literal_ipv4_loopback", args: []string{"127.0.0.1"}},
			{name: "literal_ipv6_loopback", args: []string{"::1"}},
			{name: "literal_ipv6_bracketed", args: []string{"[2606:4700:4700::1111]"}},
			{name: "localhost_domain", args: []string{"localhost"}},
			{name: "leading_whitespace_domain", args: []string{" example.com"}},
			{name: "userinfo_at_domain", args: []string{"user@example.com"}},
			{name: "query_in_domain", args: []string{"example.com?x=1"}},
			{name: "zero_timeout", args: []string{"--timeout", "0s", "example.com"}},
			{name: "trailing_comma_alpn", args: []string{"--alpn", "h2,", "example.com"}},
			{name: "leading_comma_alpn", args: []string{"--alpn", ",h2", "example.com"}},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var stdout, stderr bytes.Buffer
				called := false
				code := runCheck(t.Context(), tc.args, &stdout, &stderr, func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
					called = true
					return nil, nil
				})
				if code != 2 {
					t.Fatalf("runCheck(%v) = %d, want 2 (stdout=%q stderr=%q)", tc.args, code, stdout.String(), stderr.String())
				}
				if called {
					t.Fatalf("runCheck(%v) invoked prober despite invalid arguments", tc.args)
				}
			})
		}
	})

	t.Run("runCheck_empty_alpn_passes_nil", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		var gotCfg ProbeConfig
		code := runCheck(t.Context(), []string{"--alpn", "", "example.com"}, &stdout, &stderr, func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
			gotCfg = cfg
			return &ProbeResult{Host: cfg.TargetHost, Port: cfg.Port, PQCStatus: StatusPQCHybridPreferred}, nil
		})
		if code != 0 {
			t.Fatalf("runCheck(--alpn '') = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if gotCfg.ALPN != nil {
			t.Fatalf("ProbeConfig.ALPN = %#v, want nil", gotCfg.ALPN)
		}
	})

	t.Run("runCheck_prober_error_and_nil_result", func(t *testing.T) {
		t.Parallel()

		var stdout1, stderr1 bytes.Buffer
		code1 := runCheck(t.Context(), []string{"example.com"}, &stdout1, &stderr1, func(_ context.Context, _ ProbeConfig) (*ProbeResult, error) {
			return nil, errors.New("probe failure")
		})
		if code1 != 2 {
			t.Fatalf("runCheck(prober error) = %d, want 2", code1)
		}

		var stdout2, stderr2 bytes.Buffer
		code2 := runCheck(t.Context(), []string{"example.com"}, &stdout2, &stderr2, func(_ context.Context, _ ProbeConfig) (*ProbeResult, error) {
			return nil, nil
		})
		if code2 != 1 {
			t.Fatalf("runCheck(nil result) = %d, want 1", code2)
		}
	})

	t.Run("runCheck_valid_flags_and_json_output", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		var gotCfg ProbeConfig
		called := 0

		args := []string{"--fast", "--ipv6", "--timeout", "5s", "--alpn", "h2,http/1.1", "example.com"}
		code := runCheck(t.Context(), args, &stdout, &stderr, func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
			called++
			gotCfg = cfg
			return &ProbeResult{
				Host:             cfg.TargetHost,
				Port:             cfg.Port,
				PinnedIP:         "2606:4700:4700::1111",
				IPFamily:         "ipv6",
				HasIPv6:          true,
				PQCStatus:        StatusPQCHybridPreferred,
				DowngradeSurface: DowngradeNotTestedFast,
				FastMode:         cfg.Fast,
			}, nil
		})
		if code != 0 {
			t.Fatalf("runCheck(valid) = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if called != 1 {
			t.Fatalf("prober call count = %d, want 1", called)
		}
		if gotCfg.TargetHost != "example.com" {
			t.Fatalf("ProbeConfig.TargetHost = %q, want example.com", gotCfg.TargetHost)
		}
		if gotCfg.Port != 443 {
			t.Fatalf("ProbeConfig.Port = %d, want 443", gotCfg.Port)
		}
		if !gotCfg.Fast {
			t.Fatalf("ProbeConfig.Fast = false, want true")
		}
		if !gotCfg.UseIPv6 {
			t.Fatalf("ProbeConfig.UseIPv6 = false, want true")
		}
		if gotCfg.Timeout != 5*time.Second {
			t.Fatalf("ProbeConfig.Timeout = %v, want 5s", gotCfg.Timeout)
		}
		if !slices.Equal(gotCfg.ALPN, []string{"h2", "http/1.1"}) {
			t.Fatalf("ProbeConfig.ALPN = %v, want [h2 http/1.1]", gotCfg.ALPN)
		}

		var out ProbeResult
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("runCheck stdout is invalid JSON: %v (raw=%q)", err, stdout.String())
		}
		if out.Host != "example.com" || out.Port != 443 || out.PQCStatus != StatusPQCHybridPreferred || !out.FastMode {
			t.Fatalf("parsed ProbeResult mismatch: %+v", out)
		}
	})

	t.Run("runCheck_enrichment_ccadb_cdn_cbom_and_collisions", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		ccadbPath := filepath.Join(tmpDir, "ccadb.json")
		cdnPath := filepath.Join(tmpDir, "cdn.json")
		cbomPath := filepath.Join(tmpDir, "out", "cbom.json")

		rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(root): %v", err)
		}
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(leaf): %v", err)
		}
		now := time.Now().UTC()
		rootTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1001),
			Subject:               pkix.Name{CommonName: "Test Enrichment Root P384", Organization: []string{"Test Org"}},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate(root): %v", err)
		}
		rootCert, err := x509.ParseCertificate(rootDER)
		if err != nil {
			t.Fatalf("ParseCertificate(root): %v", err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1002),
			Subject:               pkix.Name{CommonName: "app.example.invalid"},
			DNSNames:              []string{"app.example.invalid"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(30 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate(leaf): %v", err)
		}
		leafCert, err := x509.ParseCertificate(leafDER)
		if err != nil {
			t.Fatalf("ParseCertificate(leaf): %v", err)
		}

		rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
		rootSum := sha256.Sum256(rootDER)
		rootEntry := CCADBEntry{
			SHA256:    strings.ToUpper(hex.EncodeToString(rootSum[:])),
			CAOwner:   "Test Org",
			SubjectCN: "Test Enrichment Root P384",
			NotBefore: rootCert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:  rootCert.NotAfter.UTC().Format(time.RFC3339),
			PEM:       rootPEM,
		}
		ccadbJSON, err := json.Marshal(CCADBBundle{
			FetchedUTC:     now.Format(time.RFC3339),
			BundleSHA256:   strings.Repeat("a", 64),
			ChromeRoots:    []CCADBEntry{rootEntry},
			AppleRoots:     []CCADBEntry{rootEntry},
			MicrosoftRoots: []CCADBEntry{rootEntry},
			MozillaRoots:   []CCADBEntry{rootEntry},
		})
		if err != nil {
			t.Fatalf("marshal CCADB bundle: %v", err)
		}
		if err := os.WriteFile(ccadbPath, ccadbJSON, 0o600); err != nil {
			t.Fatalf("write CCADB bundle: %v", err)
		}

		cdnJSON, err := json.Marshal(CDNCIDRsBundle{
			FetchedUTC: now.Format(time.RFC3339),
			SHA256:     strings.Repeat("b", 64),
			Providers: map[string]CDNProviderCIDRs{
				"cloudflare": {IPv4: []string{"104.16.0.0/12"}},
			},
		})
		if err != nil {
			t.Fatalf("marshal CDN bundle: %v", err)
		}
		if err := os.WriteFile(cdnPath, cdnJSON, 0o600); err != nil {
			t.Fatalf("write CDN bundle: %v", err)
		}

		t.Run("cbom_path_collision_returns_2", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name string
				cbom string
			}{
				{name: "same_as_ccadb", cbom: ccadbPath},
				{name: "case_variant_ccadb", cbom: filepath.Join(tmpDir, "CCADB.JSON")},
				{name: "same_as_cdn", cbom: cdnPath},
			} {
				var stdout, stderr bytes.Buffer
				called := false
				code := runCheck(t.Context(), []string{
					"--ccadb", ccadbPath,
					"--cdn-cidrs", cdnPath,
					"--cbom", tc.cbom,
					"app.example.invalid",
				}, &stdout, &stderr, func(_ context.Context, _ ProbeConfig) (*ProbeResult, error) {
					called = true
					return nil, nil
				})
				if code != 2 {
					t.Fatalf("runCheck(%s) = %d, want 2 (stderr=%q)", tc.name, code, stderr.String())
				}
				if called {
					t.Fatalf("runCheck(%s) called prober on colliding path", tc.name)
				}
			}
		})

		t.Run("missing_ccadb_file_returns_1", func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := runCheck(t.Context(), []string{
				"--ccadb", filepath.Join(tmpDir, "does-not-exist.json"),
				"app.example.invalid",
			}, &stdout, &stderr, func(_ context.Context, _ ProbeConfig) (*ProbeResult, error) {
				t.Fatal("prober should not run when --ccadb fails to load")
				return nil, nil
			})
			if code != 1 {
				t.Fatalf("runCheck(missing ccadb) = %d, want 1 (stderr=%q)", code, stderr.String())
			}
		})

		t.Run("enriched_output_and_atomic_cbom", func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := runCheck(t.Context(), []string{
				"--fast",
				"--no-http",
				"--timeout", "150ms",
				"--cohort", "edge_cohort",
				"--ccadb", ccadbPath,
				"--cdn-cidrs", cdnPath,
				"--cbom", cbomPath,
				"app.example.invalid",
			}, &stdout, &stderr, func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
				return &ProbeResult{
					Host:               cfg.TargetHost,
					Port:               443,
					PinnedIP:           "104.16.1.10",
					IPFamily:           "ipv4",
					PQCStatus:          StatusPQCHybridPreferred,
					DowngradeSurface:   DowngradeTLS13Enforced,
					FastMode:           true,
					NegotiatedTLS:      "TLS 1.3",
					CipherSuite:        "TLS_AES_128_GCM_SHA256",
					NegotiatedCurve:    "X25519MLKEM768",
					NegotiatedCurveHex: "0x11ec",
					ProbeA: ProbeAttempt{
						Name:        "probe_a",
						Status:      "OK",
						TLSVersion:  "TLS 1.3",
						VersionCode: tls.VersionTLS13,
						CipherSuite: "TLS_AES_128_GCM_SHA256",
						CurveID:     uint16(tls.X25519MLKEM768),
						CurveHex:    "0x11ec",
						CurveName:   "X25519MLKEM768",
						IsPQC:       true,
					},
					ProbeB: ProbeAttempt{
						Name:        "probe_b",
						Status:      "OK",
						TLSVersion:  "TLS 1.3",
						VersionCode: tls.VersionTLS13,
						CipherSuite: "TLS_AES_128_GCM_SHA256",
						CurveID:     uint16(tls.X25519MLKEM768),
						CurveHex:    "0x11ec",
						CurveName:   "X25519MLKEM768",
						IsPQC:       true,
					},
					PeerCerts: []*x509.Certificate{leafCert, rootCert},
				}, nil
			})
			if code != 0 {
				t.Fatalf("runCheck(enriched) = %d, want 0 (stderr=%q)", code, stderr.String())
			}

			var out checkOutput
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatalf("unmarshal checkOutput: %v (raw=%q)", err, stdout.String())
			}
			if out.Cohort != "edge_cohort" {
				t.Fatalf("checkOutput.Cohort = %q, want edge_cohort", out.Cohort)
			}
			if out.PKI == nil || !out.PKI.PubliclyTrusted || !out.PKI.HostnameMatch {
				t.Fatalf("checkOutput.PKI unexpected: %+v", out.PKI)
			}
			if out.PKI.Chrome20270315 != VerdictCleanNonP256CA {
				t.Fatalf("checkOutput.PKI.Chrome20270315 = %s, want %s", out.PKI.Chrome20270315, VerdictCleanNonP256CA)
			}
			if out.CDN == nil || out.CDN.TerminationLayer != TerminationEdgeCDN || out.CDN.AttributedProvider != "cloudflare" {
				t.Fatalf("checkOutput.CDN unexpected: %+v", out.CDN)
			}
			if out.CDN.MatchedCIDR != "104.16.0.0/12" {
				t.Fatalf("checkOutput.CDN.MatchedCIDR = %q, want 104.16.0.0/12", out.CDN.MatchedCIDR)
			}

			cbomRaw, err := os.ReadFile(cbomPath)
			if err != nil {
				t.Fatalf("read written CBOM %s: %v", cbomPath, err)
			}
			var bom CycloneDXBOM
			if err := json.Unmarshal(cbomRaw, &bom); err != nil {
				t.Fatalf("unmarshal CBOM: %v", err)
			}
			if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.7" || len(bom.Components) == 0 {
				t.Fatalf("invalid CBOM header/components: format=%q spec=%q count=%d", bom.BOMFormat, bom.SpecVersion, len(bom.Components))
			}

			entries, err := os.ReadDir(filepath.Dir(cbomPath))
			if err != nil {
				t.Fatalf("ReadDir(cbom dir): %v", err)
			}
			for _, ent := range entries {
				if strings.HasPrefix(ent.Name(), ".tmp-") {
					t.Fatalf("leftover atomic temp file in CBOM dir: %s", ent.Name())
				}
			}
		})
	})
}

func TestReadLimitedBodyCap(t *testing.T) {
	t.Parallel()

	if _, err := readLimitedBody(strings.NewReader(strings.Repeat("a", 128)), 64, "http://test"); err == nil {
		t.Fatalf("readLimitedBody(128B, limit=64) = nil, want explicit limit error")
	}

	exact := strings.Repeat("b", 64)
	got, err := readLimitedBody(strings.NewReader(exact), 64, "http://test")
	if err != nil {
		t.Fatalf("readLimitedBody(64B, limit=64) failed: %v", err)
	}
	if string(got) != exact {
		t.Fatalf("readLimitedBody(64B, limit=64) mismatch: got %d bytes", len(got))
	}
}
