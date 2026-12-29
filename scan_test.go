package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scanTestEnv struct {
	dir          string
	ccadbPath    string
	cdnPath      string
	ccadbSHA     string
	cdnSHA       string
	rootCert     *x509.Certificate
	sharedLeaf   *x509.Certificate
	distinctLeaf *x509.Certificate
}

func newScanTestEnv(t *testing.T) *scanTestEnv {
	t.Helper()

	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(root): %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf): %v", err)
	}

	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Scan Test Root P384", Organization: []string{"Test Trust"}},
		NotBefore:             now.Add(-72 * time.Hour),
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

	makeLeaf := func(serial int64, cn string, sans []string) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			DNSNames:              sans,
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(60 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &leafKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate(leaf %s): %v", cn, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate(leaf %s): %v", cn, err)
		}
		return cert
	}

	sharedLeaf := makeLeaf(2, "z-bank-edge.example", []string{"z-bank-edge.example", "m-saas-lb.example"})
	distinctLeaf := makeLeaf(3, "a-bank-origin.example", []string{"a-bank-origin.example"})

	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	rootSum := sha256.Sum256(rootDER)
	rootEntry := CCADBEntry{
		SHA256:    strings.ToUpper(hex.EncodeToString(rootSum[:])),
		CAOwner:   "Test Trust",
		SubjectCN: rootCert.Subject.CommonName,
		NotBefore: rootCert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  rootCert.NotAfter.UTC().Format(time.RFC3339),
		PEM:       rootPEM,
	}

	ccadbSHA := strings.Repeat("1", 64)
	cdnSHA := strings.Repeat("2", 64)

	ccadbPath := filepath.Join(dir, "ccadb.json")
	ccadbRaw, err := json.Marshal(CCADBBundle{
		FetchedUTC:     "2026-06-01T00:00:00Z",
		BundleSHA256:   ccadbSHA,
		ChromeRoots:    []CCADBEntry{rootEntry},
		AppleRoots:     []CCADBEntry{rootEntry},
		MicrosoftRoots: []CCADBEntry{rootEntry},
		MozillaRoots:   []CCADBEntry{rootEntry},
	})
	if err != nil {
		t.Fatalf("marshal ccadb: %v", err)
	}
	if err := os.WriteFile(ccadbPath, ccadbRaw, 0o600); err != nil {
		t.Fatalf("write ccadb: %v", err)
	}

	cdnPath := filepath.Join(dir, "cdn.json")
	cdnRaw, err := json.Marshal(CDNCIDRsBundle{
		FetchedUTC: "2026-06-01T00:00:00Z",
		SHA256:     cdnSHA,
		Providers: map[string]CDNProviderCIDRs{
			"cloudflare": {IPv4: []string{"104.16.0.0/12"}},
		},
	})
	if err != nil {
		t.Fatalf("marshal cdn: %v", err)
	}
	if err := os.WriteFile(cdnPath, cdnRaw, 0o600); err != nil {
		t.Fatalf("write cdn: %v", err)
	}

	return &scanTestEnv{
		dir:          dir,
		ccadbPath:    ccadbPath,
		cdnPath:      cdnPath,
		ccadbSHA:     ccadbSHA,
		cdnSHA:       cdnSHA,
		rootCert:     rootCert,
		sharedLeaf:   sharedLeaf,
		distinctLeaf: distinctLeaf,
	}
}

func assertNoTmpFilesInTree(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), ".tmp-") {
			t.Fatalf("found leftover temporary file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
}

func scanTestVerifyCBOMRefs(t *testing.T, bom *CycloneDXBOM) map[string]CBOMComponent {
	t.Helper()
	byRef := make(map[string]CBOMComponent, len(bom.Components))
	for _, c := range bom.Components {
		if c.BOMRef == "" {
			t.Fatalf("CBOM component %q has empty bom-ref", c.Name)
		}
		if _, dup := byRef[c.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %q in CBOM", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	for _, c := range bom.Components {
		if c.CryptoProperties == nil {
			continue
		}
		if cp := c.CryptoProperties.CertificateProperties; cp != nil {
			for _, ref := range cp.RelatedCryptographicAssets {
				if _, ok := byRef[ref.Ref]; !ok {
					t.Fatalf("certificate %q references unknown bom-ref %q", c.BOMRef, ref.Ref)
				}
			}
		}
		if mp := c.CryptoProperties.RelatedCryptoMaterialProps; mp != nil {
			for _, ref := range mp.RelatedCryptographicAssets {
				if _, ok := byRef[ref.Ref]; !ok {
					t.Fatalf("material %q references unknown bom-ref %q", c.BOMRef, ref.Ref)
				}
			}
		}
		if pp := c.CryptoProperties.ProtocolProperties; pp != nil {
			for _, ref := range pp.RelatedCryptographicAssets {
				if _, ok := byRef[ref.Ref]; !ok {
					t.Fatalf("protocol %q references unknown bom-ref %q", c.BOMRef, ref.Ref)
				}
			}
			for _, cs := range pp.CipherSuites {
				for _, alg := range cs.Algorithms {
					if _, ok := byRef[alg]; !ok {
						t.Fatalf("protocol %q suite %q references unknown alg %q", c.BOMRef, cs.Name, alg)
					}
				}
			}
		}
	}
	for _, dep := range bom.Dependencies {
		if _, ok := byRef[dep.Ref]; !ok {
			t.Fatalf("dependency ref %q does not resolve to component", dep.Ref)
		}
		for _, child := range dep.DependsOn {
			if _, ok := byRef[child]; !ok {
				t.Fatalf("dependency %q dependsOn unknown bom-ref %q", dep.Ref, child)
			}
		}
	}
	return byRef
}

func TestLoadTargetsCSV(t *testing.T) {
	t.Parallel()

	t.Run("bom_whitespace_normalization_and_dedup", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "targets.csv")
		content := "\xef\xbb\xbf  Domain , COHORT , Notes \r\n" +
			"  ALPHA.EXAMPLE.COM. , first_cohort , primary row \r\n" +
			"alpha.example.com, duplicate_cohort , should be ignored \r\n" +
			"  beta.example.com , second_cohort , \r\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		got, err := loadTargetsCSV(path)
		if err != nil {
			t.Fatalf("loadTargetsCSV unexpected error: %v", err)
		}
		want := []scanTarget{
			{Domain: "alpha.example.com", Cohort: "first_cohort"},
			{Domain: "beta.example.com", Cohort: "second_cohort"},
		}
		if len(got) != len(want) {
			t.Fatalf("len(loadTargetsCSV) = %d, want %d (%+v)", len(got), len(want), got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("target[%d] = %+v, want %+v", i, got[i], want[i])
			}
		}
	})

	t.Run("rejects_invalid_csv_inputs", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name    string
			content string
		}{
			{
				name:    "missing_domain_column",
				content: "host,cohort\nexample.com,banks\n",
			},
			{
				name:    "missing_cohort_column",
				content: "domain,group\nexample.com,banks\n",
			},
			{
				name:    "url_domain",
				content: "domain,cohort\nhttps://example.com,banks\n",
			},
			{
				name:    "literal_ip_domain",
				content: "domain,cohort\n1.1.1.1,banks\n",
			},
			{
				name:    "localhost_domain",
				content: "domain,cohort\nlocalhost,banks\n",
			},
			{
				name:    "empty_cohort",
				content: "domain,cohort\nexample.com,   \n",
			},
			{
				name:    "header_only_empty_rows",
				content: "domain,cohort\n",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				path := filepath.Join(t.TempDir(), "targets.csv")
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if got, err := loadTargetsCSV(path); err == nil {
					t.Fatalf("loadTargetsCSV(%s) = %+v, want error", tc.name, got)
				}
			})
		}

		t.Run("header_only_csv_returns_cli_exit_2", func(t *testing.T) {
			t.Parallel()
			env := newScanTestEnv(t)
			emptyCSV := filepath.Join(env.dir, "empty.csv")
			if err := os.WriteFile(emptyCSV, []byte("domain,cohort\n"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{
				"scan",
				"--targets", emptyCSV,
				"--ccadb", env.ccadbPath,
				"--cdn-cidrs", env.cdnPath,
				"--out-jsonl", filepath.Join(env.dir, "out.jsonl"),
				"--out-json", filepath.Join(env.dir, "out.json"),
				"--out-cbom", filepath.Join(env.dir, "cbom.json"),
			}, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("run(scan empty csv) = %d, want 2 (stderr=%q)", code, stderr.String())
			}
		})
	})
}

func TestExcludeRulesAndMatching(t *testing.T) {
	t.Parallel()

	t.Run("comments_normalization_and_label_boundary", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "exclude.txt")
		content := "\xef\xbb\xbf# Full line comment\n" +
			"\n" +
			"   BLOCKED.EXAMPLE.   # inline opt-out reason\n" +
			"  .optout.example \n" +
			"blocked.example\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		rules, err := loadExcludeRules(path, true)
		if err != nil {
			t.Fatalf("loadExcludeRules unexpected error: %v", err)
		}
		if len(rules) != 2 {
			t.Fatalf("len(rules) = %d, want 2 (%+v)", len(rules), rules)
		}

		checks := []struct {
			domain string
			want   bool
		}{
			{domain: "blocked.example", want: true},
			{domain: "BLOCKED.EXAMPLE.", want: true},
			{domain: "sub.blocked.example", want: false}, // exact rule (no leading dot) must NOT exclude subdomains
			{domain: "optout.example", want: true},
			{domain: "sub.optout.example", want: true},
			{domain: "SUB.OPTOUT.EXAMPLE.", want: true},
			{domain: "notoptout.example", want: false},
			{domain: "notblocked.example", want: false},
			{domain: "clean.example", want: false},
		}
		for _, chk := range checks {
			if got := isDomainExcluded(chk.domain, rules); got != chk.want {
				t.Fatalf("isDomainExcluded(%q, %v) = %v, want %v", chk.domain, rules, got, chk.want)
			}
		}
	})

	t.Run("missing_implicit_vs_explicit_exclude", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "nonexistent-exclude.txt")

		rules, err := loadExcludeRules(missing, false)
		if err != nil || rules != nil {
			t.Fatalf("loadExcludeRules(implicit missing) = (%v, %v), want (nil, nil)", rules, err)
		}

		if _, err := loadExcludeRules(missing, true); err == nil {
			t.Fatal("loadExcludeRules(explicit missing) = nil, want error")
		}

		env := newScanTestEnv(t)
		csvPath := filepath.Join(env.dir, "targets.csv")
		if err := os.WriteFile(csvPath, []byte("domain,cohort\nalpha.example,banks\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{
			"scan",
			"--targets", csvPath,
			"--exclude", missing,
			"--ccadb", env.ccadbPath,
			"--cdn-cidrs", env.cdnPath,
			"--out-jsonl", filepath.Join(env.dir, "out.jsonl"),
			"--out-json", filepath.Join(env.dir, "out.json"),
			"--out-cbom", filepath.Join(env.dir, "cbom.json"),
		}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run(scan explicit missing exclude) = %d, want 2 (stderr=%q)", code, stderr.String())
		}
	})
}

func TestScanFlagValidationAndCLIRouting(t *testing.T) {
	t.Parallel()

	t.Run("scan_help_returns_0", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"scan", "--help"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run(scan --help) = %d, want 0 (stderr=%q)", code, stderr.String())
		}
	})

	env := newScanTestEnv(t)
	csvPath := filepath.Join(env.dir, "targets.csv")
	if err := os.WriteFile(csvPath, []byte("domain,cohort\nalpha.example,banks\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(csv): %v", err)
	}
	excPath := filepath.Join(env.dir, "exclude.txt")
	if err := os.WriteFile(excPath, []byte("# none\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(exclude): %v", err)
	}

	outJSONL := filepath.Join(env.dir, "runs", "latest.jsonl")
	outJSON := filepath.Join(env.dir, "web", "data", "latest.json")
	outCBOM := filepath.Join(env.dir, "web", "data", "cbom.json")

	exit2Cases := []struct {
		name string
		args []string
	}{
		{
			name: "missing_targets",
			args: []string{"scan", "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath},
		},
		{
			name: "workers_zero",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--workers", "0"},
		},
		{
			name: "workers_above_32",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--workers", "33"},
		},
		{
			name: "timeout_zero",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--timeout", "0s"},
		},
		{
			name: "spacing_negative",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--spacing", "-1s"},
		},
		{
			name: "retry_wait_negative",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--retry-wait", "-1s"},
		},
		{
			name: "empty_ccadb_flag",
			args: []string{"scan", "--targets", csvPath, "--ccadb", "", "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM},
		},
		{
			name: "empty_cdn_cidrs_flag",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", "", "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM},
		},
		{
			name: "empty_out_jsonl_flag",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", "", "--out-json", outJSON, "--out-cbom", outCBOM},
		},
		{
			name: "empty_out_json_flag",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", "", "--out-cbom", outCBOM},
		},
		{
			name: "empty_out_cbom_flag",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", ""},
		},
		{
			name: "unexpected_positional_arg",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "extra.example"},
		},
		{
			name: "collision_out_json_and_out_cbom",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outJSON},
		},
		{
			name: "collision_out_json_and_out_jsonl",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSONL, "--out-cbom", outCBOM},
		},
		{
			name: "collision_out_cbom_and_ccadb_case",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", filepath.Join(env.dir, "CCADB.JSON")},
		},
		{
			name: "collision_out_json_and_targets",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", csvPath, "--out-cbom", outCBOM},
		},
		{
			name: "collision_out_json_and_explicit_exclude",
			args: []string{"scan", "--targets", csvPath, "--exclude", excPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", excPath, "--out-cbom", outCBOM},
		},
		{
			name: "invalid_alpn_trailing_comma",
			args: []string{"scan", "--targets", csvPath, "--ccadb", env.ccadbPath, "--cdn-cidrs", env.cdnPath, "--out-jsonl", outJSONL, "--out-json", outJSON, "--out-cbom", outCBOM, "--alpn", "h2,"},
		},
	}

	for _, tc := range exit2Cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("run(%v) = %d, want 2 (stdout=%q stderr=%q)", tc.args, code, stdout.String(), stderr.String())
			}
		})
	}

	t.Run("missing_ccadb_or_cdn_returns_exit_1", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			ccadb   string
			cdn     string
			outPref string
		}{
			{
				name:    "missing_ccadb",
				ccadb:   filepath.Join(env.dir, "missing-ccadb.json"),
				cdn:     env.cdnPath,
				outPref: "out-missing-ccadb",
			},
			{
				name:    "missing_cdn_cidrs",
				ccadb:   env.ccadbPath,
				cdn:     filepath.Join(env.dir, "missing-cdn.json"),
				outPref: "out-missing-cdn",
			},
		} {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{
				"scan",
				"--targets", csvPath,
				"--exclude", excPath,
				"--ccadb", tc.ccadb,
				"--cdn-cidrs", tc.cdn,
				"--out-jsonl", filepath.Join(env.dir, tc.outPref+".jsonl"),
				"--out-json", filepath.Join(env.dir, tc.outPref+".json"),
				"--out-cbom", filepath.Join(env.dir, tc.outPref+"-cbom.json"),
			}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("run(%s) = %d, want 1 (stderr=%q)", tc.name, code, stderr.String())
			}
		}
	})
}

func TestExecuteScan_ConcurrencyAndRetry(t *testing.T) {
	t.Parallel()

	t.Run("bounded_concurrency_and_per_host_exclusivity", func(t *testing.T) {
		t.Parallel()
		env := newScanTestEnv(t)

		var csvBuf strings.Builder
		csvBuf.WriteString("domain,cohort\n")
		for i := 1; i <= 12; i++ {
			cohort := "cohort_a"
			if i > 6 {
				cohort = "cohort_b"
			}
			fmt.Fprintf(&csvBuf, "host-%02d.example,%s\n", i, cohort)
		}
		csvPath := filepath.Join(env.dir, "targets.csv")
		if err := os.WriteFile(csvPath, []byte(csvBuf.String()), 0o600); err != nil {
			t.Fatalf("WriteFile(csv): %v", err)
		}

		var activeGlobal atomic.Int64
		var maxGlobal atomic.Int64
		var hostViolation atomic.Bool
		var hostMu sync.Mutex
		hostInFlight := make(map[string]*atomic.Int64)

		const wantWorkers = 3
		deps := scanDeps{
			NowFn: func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) },
			ProbeFn: func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
				cur := activeGlobal.Add(1)
				for {
					prev := maxGlobal.Load()
					if cur <= prev || maxGlobal.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer activeGlobal.Add(-1)

				hostMu.Lock()
				hc, ok := hostInFlight[cfg.TargetHost]
				if !ok {
					hc = &atomic.Int64{}
					hostInFlight[cfg.TargetHost] = hc
				}
				hostMu.Unlock()

				if hc.Add(1) > 1 {
					hostViolation.Store(true)
				}
				defer hc.Add(-1)

				time.Sleep(15 * time.Millisecond)
				return &ProbeResult{
					Host:               cfg.TargetHost,
					Port:               443,
					PinnedIP:           "198.51.100.1",
					IPFamily:           "ipv4",
					PQCStatus:          StatusPQCHybridPreferred,
					DowngradeSurface:   DowngradeTLS13Enforced,
					NegotiatedTLS:      "TLS 1.3",
					CipherSuite:        "TLS_AES_128_GCM_SHA256",
					NegotiatedCurve:    "X25519MLKEM768",
					NegotiatedCurveHex: "0x11ec",
					PeerCerts:          []*x509.Certificate{env.sharedLeaf, env.rootCert},
				}, nil
			},
			PKIFn: func(_ context.Context, _ []*x509.Certificate, cfg PKIConfig) (*PKIResult, error) {
				return &PKIResult{
					HostnameMatch:       true,
					PubliclyTrusted:     true,
					Windows20270223:     VerdictCleanNonP256CA,
					Chrome20270315:      VerdictCleanNonP256CA,
					Edge20270315:        VerdictCleanNonP256CA,
					Firefox20270315:     VerdictCleanNonP256CA,
					Apple20270315:       VerdictCleanNonP256CA,
					SC081Compliance:     SC081CompliantWithTier,
					CCASec34TLS13Status: CCANotApplicable,
				}, nil
			},
			CDNFn: func(_ context.Context, _ CDNConfig) (*CDNResult, error) {
				return &CDNResult{
					TerminationLayer:    TerminationOriginDirect,
					OriginPQCVisibility: VisibilityDirectOrigin,
				}, nil
			},
		}

		cfg := scanConfig{
			TargetsPath:  csvPath,
			ExcludePath:  filepath.Join(env.dir, "missing-exclude.txt"),
			CCADBPath:    env.ccadbPath,
			CDNCIDRsPath: env.cdnPath,
			OutJSONL:     filepath.Join(env.dir, "runs", "latest.jsonl"),
			OutJSON:      filepath.Join(env.dir, "web", "data", "latest.json"),
			OutCBOM:      filepath.Join(env.dir, "web", "data", "cbom.json"),
			Workers:      wantWorkers,
			Timeout:      2 * time.Second,
			Spacing:      0,
			RetryWait:    0,
		}

		report, _, err := executeScan(t.Context(), cfg, deps)
		if err != nil {
			t.Fatalf("executeScan failed: %v", err)
		}
		if report.Provenance.TargetsTotal != 12 || report.Provenance.TargetsScanned != 12 {
			t.Fatalf("provenance counts mismatch: %+v", report.Provenance)
		}
		if maxGlobal.Load() > wantWorkers {
			t.Fatalf("concurrency high watermark = %d, exceeded --workers %d", maxGlobal.Load(), wantWorkers)
		}
		if maxGlobal.Load() < 2 {
			t.Fatalf("concurrency high watermark = %d, expected concurrent worker overlap >= 2", maxGlobal.Load())
		}
		if hostViolation.Load() {
			t.Fatal("detected >1 concurrent probe in flight for the same host")
		}
	})

	t.Run("automatic_confirmation_retry_matrix", func(t *testing.T) {
		t.Parallel()
		env := newScanTestEnv(t)

		csvPath := filepath.Join(env.dir, "targets.csv")
		csvBody := "domain,cohort\nalpha.example,c1\nbravo.example,c1\ncharlie.example,c2\ndelta.example,c2\n"
		if err := os.WriteFile(csvPath, []byte(csvBody), 0o600); err != nil {
			t.Fatalf("WriteFile(csv): %v", err)
		}

		var mu sync.Mutex
		calls := make(map[string]int)

		deps := scanDeps{
			NowFn: func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) },
			ProbeFn: func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
				mu.Lock()
				calls[cfg.TargetHost]++
				attempt := calls[cfg.TargetHost]
				mu.Unlock()

				switch cfg.TargetHost {
				case "alpha.example":
					if attempt == 1 {
						return &ProbeResult{
							Host:             cfg.TargetHost,
							Port:             443,
							PQCStatus:        StatusUnreachableControlFailed,
							DowngradeSurface: DowngradeUnknown,
						}, nil
					}
					return &ProbeResult{
						Host:               cfg.TargetHost,
						Port:               443,
						PinnedIP:           "198.51.100.10",
						IPFamily:           "ipv4",
						PQCStatus:          StatusPQCHybridPreferred,
						DowngradeSurface:   DowngradeTLS13Enforced,
						NegotiatedTLS:      "TLS 1.3",
						CipherSuite:        "TLS_AES_128_GCM_SHA256",
						NegotiatedCurve:    "X25519MLKEM768",
						NegotiatedCurveHex: "0x11ec",
						PeerCerts:          []*x509.Certificate{env.sharedLeaf, env.rootCert},
					}, nil
				case "bravo.example":
					return &ProbeResult{
						Host:             cfg.TargetHost,
						Port:             443,
						PinnedIP:         "198.51.100.20",
						IPFamily:         "ipv4",
						PQCStatus:        StatusPQCMiddleboxOrMTUDrop,
						DowngradeSurface: DowngradeUnknown,
						PeerCerts:        []*x509.Certificate{env.distinctLeaf, env.rootCert},
					}, nil
				case "charlie.example":
					return &ProbeResult{
						Host:             cfg.TargetHost,
						Port:             443,
						PinnedIP:         "198.51.100.30",
						IPFamily:         "ipv4",
						PQCStatus:        StatusClassicalTLS13Only,
						DowngradeSurface: DowngradeTLS13Enforced,
						NegotiatedTLS:    "TLS 1.3",
						CipherSuite:      "TLS_AES_128_GCM_SHA256",
						NegotiatedCurve:  "X25519",
						PeerCerts:        []*x509.Certificate{env.distinctLeaf, env.rootCert},
					}, nil
				case "delta.example":
					return &ProbeResult{
						Host:               cfg.TargetHost,
						Port:               443,
						PinnedIP:           "198.51.100.40",
						IPFamily:           "ipv4",
						PQCStatus:          StatusPQCHybridPreferred,
						DowngradeSurface:   DowngradeTLS13Enforced,
						NegotiatedTLS:      "TLS 1.3",
						CipherSuite:        "TLS_AES_128_GCM_SHA256",
						NegotiatedCurve:    "X25519MLKEM768",
						NegotiatedCurveHex: "0x11ec",
						PeerCerts:          []*x509.Certificate{env.sharedLeaf, env.rootCert},
					}, nil
				default:
					return nil, fmt.Errorf("unexpected host %s", cfg.TargetHost)
				}
			},
			PKIFn: func(_ context.Context, _ []*x509.Certificate, cfg PKIConfig) (*PKIResult, error) {
				if cfg.DNSName == "charlie.example" {
					return &PKIResult{
						PubliclyTrusted: true,
						HostnameMatch:   true,
						Windows20270223: VerdictCleanNonP256CA,
						Chrome20270315:  VerdictBlockedP256CA,
						Edge20270315:    VerdictBlockedP256CA,
						Firefox20270315: VerdictBlockedP256CA,
						Apple20270315:   VerdictBlockedP256CA,
						P256AnyBlocked:  true,
						SC081Compliance: SC081CompliantWithTier,
					}, nil
				}
				return &PKIResult{
					PubliclyTrusted: true,
					HostnameMatch:   true,
					Windows20270223: VerdictCleanNonP256CA,
					Chrome20270315:  VerdictCleanNonP256CA,
					Edge20270315:    VerdictCleanNonP256CA,
					Firefox20270315: VerdictCleanNonP256CA,
					Apple20270315:   VerdictCleanNonP256CA,
					SC081Compliance: SC081CompliantWithTier,
				}, nil
			},
			CDNFn: func(_ context.Context, _ CDNConfig) (*CDNResult, error) {
				return &CDNResult{
					TerminationLayer:    TerminationOriginDirect,
					OriginPQCVisibility: VisibilityDirectOrigin,
				}, nil
			},
		}

		report, _, err := executeScan(t.Context(), scanConfig{
			TargetsPath:  csvPath,
			ExcludePath:  filepath.Join(env.dir, "missing.txt"),
			CCADBPath:    env.ccadbPath,
			CDNCIDRsPath: env.cdnPath,
			OutJSONL:     filepath.Join(env.dir, "runs", "latest.jsonl"),
			OutJSON:      filepath.Join(env.dir, "web", "data", "latest.json"),
			OutCBOM:      filepath.Join(env.dir, "web", "data", "cbom.json"),
			Workers:      2,
			Timeout:      2 * time.Second,
			Spacing:      0,
			RetryWait:    1 * time.Millisecond,
		}, deps)
		if err != nil {
			t.Fatalf("executeScan failed: %v", err)
		}

		byHost := make(map[string]ScanTargetRecord, len(report.Results))
		for _, rec := range report.Results {
			byHost[rec.Host] = rec
		}

		alpha := byHost["alpha.example"]
		if !alpha.RetryAttempted || alpha.RetryConfirmed || alpha.RetryReason != "UNREACHABLE_CONTROL_FAILED" {
			t.Fatalf("alpha retry fields = (%v, %v, %q), want (true, false, UNREACHABLE_CONTROL_FAILED)",
				alpha.RetryAttempted, alpha.RetryConfirmed, alpha.RetryReason)
		}
		if alpha.Probe == nil || alpha.Probe.PQCStatus != StatusPQCHybridPreferred || alpha.PKI == nil || alpha.CDN == nil {
			t.Fatalf("alpha healthy Pass 2 results were not preserved: probe=%+v pki=%+v cdn=%+v", alpha.Probe, alpha.PKI, alpha.CDN)
		}

		bravo := byHost["bravo.example"]
		if !bravo.RetryAttempted || !bravo.RetryConfirmed || bravo.RetryReason != "PQC_MIDDLEBOX_OR_MTU_DROP" {
			t.Fatalf("bravo retry fields = (%v, %v, %q), want (true, true, PQC_MIDDLEBOX_OR_MTU_DROP)",
				bravo.RetryAttempted, bravo.RetryConfirmed, bravo.RetryReason)
		}

		charlie := byHost["charlie.example"]
		if !charlie.RetryAttempted || !charlie.RetryConfirmed || charlie.RetryReason != "BLOCKED_P256_CA" {
			t.Fatalf("charlie retry fields = (%v, %v, %q), want (true, true, BLOCKED_P256_CA)",
				charlie.RetryAttempted, charlie.RetryConfirmed, charlie.RetryReason)
		}

		delta := byHost["delta.example"]
		if delta.RetryAttempted || delta.RetryConfirmed || delta.RetryReason != "" {
			t.Fatalf("delta retry fields = (%v, %v, %q), want (false, false, '')",
				delta.RetryAttempted, delta.RetryConfirmed, delta.RetryReason)
		}

		if calls["alpha.example"] != 2 || calls["bravo.example"] != 2 || calls["charlie.example"] != 2 || calls["delta.example"] != 1 {
			t.Fatalf("unexpected probe call counts: %+v", calls)
		}
		if report.Summary.Overall.RetryConfirmedCount != 2 {
			t.Fatalf("RetryConfirmedCount = %d, want 2", report.Summary.Overall.RetryConfirmedCount)
		}
	})

	t.Run("pass2_transient_unreachability_preserves_pass1_pki", func(t *testing.T) {
		t.Parallel()
		env := newScanTestEnv(t)

		csvPath := filepath.Join(env.dir, "targets.csv")
		if err := os.WriteFile(csvPath, []byte("domain,cohort\np256.example,banks\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		var attempt atomic.Int64
		report, _, err := executeScan(t.Context(), scanConfig{
			TargetsPath:  csvPath,
			ExcludePath:  filepath.Join(env.dir, "missing.txt"),
			CCADBPath:    env.ccadbPath,
			CDNCIDRsPath: env.cdnPath,
			OutJSONL:     filepath.Join(env.dir, "runs", "latest.jsonl"),
			OutJSON:      filepath.Join(env.dir, "web", "data", "latest.json"),
			OutCBOM:      filepath.Join(env.dir, "web", "data", "cbom.json"),
			Workers:      1,
			Timeout:      2 * time.Second,
			RetryWait:    1 * time.Millisecond,
		}, scanDeps{
			ProbeFn: func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
				if attempt.Add(1) == 1 {
					return &ProbeResult{
						Host:             cfg.TargetHost,
						Port:             443,
						PinnedIP:         "198.51.100.55",
						IPFamily:         "ipv4",
						PQCStatus:        StatusClassicalTLS13Only,
						DowngradeSurface: DowngradeTLS13Enforced,
						NegotiatedTLS:    "TLS 1.3",
						CipherSuite:      "TLS_AES_128_GCM_SHA256",
						NegotiatedCurve:  "X25519",
						PeerCerts:        []*x509.Certificate{env.distinctLeaf, env.rootCert},
					}, nil
				}
				return &ProbeResult{
					Host:             cfg.TargetHost,
					Port:             443,
					PQCStatus:        StatusUnreachableControlFailed,
					DowngradeSurface: DowngradeUnknown,
				}, nil
			},
			PKIFn: func(_ context.Context, _ []*x509.Certificate, _ PKIConfig) (*PKIResult, error) {
				return &PKIResult{
					PubliclyTrusted: true,
					HostnameMatch:   true,
					Windows20270223: VerdictCleanNonP256CA,
					Chrome20270315:  VerdictBlockedP256CA,
					Edge20270315:    VerdictBlockedP256CA,
					Firefox20270315: VerdictBlockedP256CA,
					Apple20270315:   VerdictBlockedP256CA,
					P256AnyBlocked:  true,
					SC081Compliance: SC081CompliantWithTier,
				}, nil
			},
			CDNFn: func(_ context.Context, _ CDNConfig) (*CDNResult, error) {
				return &CDNResult{TerminationLayer: TerminationOriginDirect, OriginPQCVisibility: VisibilityDirectOrigin}, nil
			},
		})
		if err != nil {
			t.Fatalf("executeScan failed: %v", err)
		}
		rec := report.Results[0]
		if !rec.RetryAttempted || rec.RetryConfirmed || rec.RetryReason != "BLOCKED_P256_CA" {
			t.Fatalf("retry = (%v, %v, %q), want (true, false, BLOCKED_P256_CA)",
				rec.RetryAttempted, rec.RetryConfirmed, rec.RetryReason)
		}
		if rec.PKI == nil || !rec.PKI.P256AnyBlocked || rec.Probe == nil || !slices.Contains(rec.Probe.Anomalies, "RETRY_PASS2_UNREACHABLE") {
			t.Fatalf("Pass 1 PKI or RETRY_PASS2_UNREACHABLE anomaly not preserved: probe=%+v pki=%+v", rec.Probe, rec.PKI)
		}
		if report.Summary.Overall.RetryConfirmedCount != 0 {
			t.Fatalf("RetryConfirmedCount = %d, want 0", report.Summary.Overall.RetryConfirmedCount)
		}
	})

	t.Run("parent_context_cancelled_during_retry_wait", func(t *testing.T) {
		t.Parallel()
		env := newScanTestEnv(t)

		csvPath := filepath.Join(env.dir, "targets.csv")
		if err := os.WriteFile(csvPath, []byte("domain,cohort\nalpha.example,c1\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		outJSONL := filepath.Join(env.dir, "runs", "latest.jsonl")
		outJSON := filepath.Join(env.dir, "web", "data", "latest.json")
		outCBOM := filepath.Join(env.dir, "web", "data", "cbom.json")

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		_, _, err := executeScan(ctx, scanConfig{
			TargetsPath:  csvPath,
			ExcludePath:  filepath.Join(env.dir, "missing.txt"),
			CCADBPath:    env.ccadbPath,
			CDNCIDRsPath: env.cdnPath,
			OutJSONL:     outJSONL,
			OutJSON:      outJSON,
			OutCBOM:      outCBOM,
			Workers:      1,
			Timeout:      2 * time.Second,
			RetryWait:    5 * time.Second,
		}, scanDeps{
			ProbeFn: func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
				return &ProbeResult{
					Host:      cfg.TargetHost,
					Port:      443,
					PQCStatus: StatusUnreachableControlFailed,
				}, nil
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("executeScan err = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("executeScan took %v to abort on cancelled retry wait, expected < 1s", elapsed)
		}
		for _, p := range []string{outJSONL, outJSON, outCBOM} {
			if _, statErr := os.Stat(p); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s not to exist on canceled scan, stat err=%v", p, statErr)
			}
		}
		assertNoTmpFilesInTree(t, env.dir)
	})
}

func TestExecuteScan_SplitSummaryAndArtifacts(t *testing.T) {
	t.Parallel()
	env := newScanTestEnv(t)

	csvPath := filepath.Join(env.dir, "targets.csv")
	csvContent := "domain,cohort\n" +
		"z-bank-edge.example,banks\n" +
		"a-bank-origin.example,banks\n" +
		"m-saas-lb.example,saas\n" +
		"b-optout.example,saas\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatalf("WriteFile(csv): %v", err)
	}

	excPath := filepath.Join(env.dir, "exclude.txt")
	if err := os.WriteFile(excPath, []byte("# opt out\nb-optout.example\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(exclude): %v", err)
	}

	var mu sync.Mutex
	var probedHosts []string

	fixedNow := time.Date(2026, 6, 1, 15, 30, 0, 0, time.UTC)
	deps := scanDeps{
		NowFn: func() time.Time { return fixedNow },
		ProbeFn: func(_ context.Context, cfg ProbeConfig) (*ProbeResult, error) {
			mu.Lock()
			probedHosts = append(probedHosts, cfg.TargetHost)
			mu.Unlock()

			switch cfg.TargetHost {
			case "z-bank-edge.example":
				return &ProbeResult{
					Host:               cfg.TargetHost,
					Port:               443,
					PinnedIP:           "104.16.1.1",
					IPFamily:           "ipv4",
					PQCStatus:          StatusPQCHybridPreferred,
					DowngradeSurface:   DowngradeTLS13Enforced,
					NegotiatedTLS:      "TLS 1.3",
					CipherSuite:        "TLS_AES_128_GCM_SHA256",
					NegotiatedCurve:    "X25519MLKEM768",
					NegotiatedCurveHex: "0x11ec",
					ProbeA: ProbeAttempt{
						Name: "probe_a", Status: "OK", TLSVersion: "TLS 1.3", VersionCode: tls.VersionTLS13,
						CipherSuite: "TLS_AES_128_GCM_SHA256", CurveID: uint16(tls.X25519MLKEM768), CurveName: "X25519MLKEM768", IsPQC: true,
					},
					PeerCerts: []*x509.Certificate{env.sharedLeaf, env.rootCert},
				}, nil
			case "a-bank-origin.example":
				return &ProbeResult{
					Host:             cfg.TargetHost,
					Port:             443,
					PinnedIP:         "198.51.100.5",
					IPFamily:         "ipv4",
					PQCStatus:        StatusPQCMiddleboxOrMTUDrop,
					DowngradeSurface: DowngradeTLS12Accepted,
					LegacyTLS12:      true,
					NegotiatedTLS:    "TLS 1.2",
					CipherSuite:      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
					NegotiatedCurve:  "X25519",
					ProbeA: ProbeAttempt{
						Name: "probe_a", Status: "OK", TLSVersion: "TLS 1.2", VersionCode: tls.VersionTLS12,
						CipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", CurveID: uint16(tls.X25519), CurveName: "X25519",
					},
					PeerCerts: []*x509.Certificate{env.distinctLeaf, env.rootCert},
				}, nil
			case "m-saas-lb.example":
				return &ProbeResult{
					Host:             cfg.TargetHost,
					Port:             443,
					PinnedIP:         "198.51.100.9",
					IPFamily:         "ipv4",
					PQCStatus:        StatusClassicalTLS12Only,
					DowngradeSurface: DowngradeTLS12Accepted,
					LegacyTLS12:      true,
					NegotiatedTLS:    "TLS 1.2",
					CipherSuite:      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
					NegotiatedCurve:  "X25519",
					ProbeA: ProbeAttempt{
						Name: "probe_a", Status: "OK", TLSVersion: "TLS 1.2", VersionCode: tls.VersionTLS12,
						CipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", CurveID: uint16(tls.X25519), CurveName: "X25519",
					},
					PeerCerts: []*x509.Certificate{env.sharedLeaf, env.rootCert},
				}, nil
			default:
				return nil, fmt.Errorf("unexpected host probed: %s", cfg.TargetHost)
			}
		},
		PKIFn: func(_ context.Context, _ []*x509.Certificate, cfg PKIConfig) (*PKIResult, error) {
			switch cfg.DNSName {
			case "a-bank-origin.example":
				return &PKIResult{
					PubliclyTrusted:       true,
					HostnameMatch:         true,
					Windows20270223:       VerdictBlockedP256CA,
					Chrome20270315:        VerdictBlockedP256CA,
					Edge20270315:          VerdictBlockedP256CA,
					Firefox20270315:       VerdictBlockedP256CA,
					Apple20270315:         VerdictBlockedP256CA,
					AppleJan15SigningViol: true,
					P256AnyBlocked:        true,
					SC081Compliance:       SC081ViolatesMustCap,
					CCASec34TLS13Status:   CCANonCompliantNoTLS13,
				}, nil
			case "m-saas-lb.example":
				return &PKIResult{
					PubliclyTrusted:     true,
					HostnameMatch:       true,
					Windows20270223:     VerdictCleanNonP256CA,
					Chrome20270315:      VerdictCrossSignMixedPaths,
					Edge20270315:        VerdictCrossSignMixedPaths,
					Firefox20270315:     VerdictCleanNonP256CA,
					Apple20270315:       VerdictCleanNonP256CA,
					SC081Compliance:     SC081CompliantWithTier,
					CCASec34TLS13Status: CCANotApplicable,
				}, nil
			default:
				return &PKIResult{
					PubliclyTrusted:     true,
					HostnameMatch:       true,
					Windows20270223:     VerdictCleanNonP256CA,
					Chrome20270315:      VerdictCleanNonP256CA,
					Edge20270315:        VerdictCleanNonP256CA,
					Firefox20270315:     VerdictCleanNonP256CA,
					Apple20270315:       VerdictCleanNonP256CA,
					SC081Compliance:     SC081CompliantWithTier,
					CCASec34TLS13Status: CCANotApplicable,
				}, nil
			}
		},
		CDNFn: func(_ context.Context, cfg CDNConfig) (*CDNResult, error) {
			switch cfg.Domain {
			case "z-bank-edge.example":
				return &CDNResult{
					TerminationLayer:    TerminationEdgeCDN,
					OriginPQCVisibility: VisibilityMaskedByCDNEdge,
					AttributedProvider:  "cloudflare",
					MatchedCIDR:         "104.16.0.0/12",
				}, nil
			case "m-saas-lb.example":
				return &CDNResult{
					TerminationLayer:    TerminationCloudLB,
					OriginPQCVisibility: VisibilityCloudLBTerminated,
					AttributedProvider:  "aws",
				}, nil
			default:
				return &CDNResult{
					TerminationLayer:    TerminationOriginDirect,
					OriginPQCVisibility: VisibilityDirectOrigin,
				}, nil
			}
		},
	}

	outJSONL := filepath.Join(env.dir, "runs", "latest.jsonl")
	outJSON := filepath.Join(env.dir, "web", "data", "latest.json")
	outCBOM := filepath.Join(env.dir, "web", "data", "cbom.json")

	report, bom, err := executeScan(t.Context(), scanConfig{
		TargetsPath:     csvPath,
		ExcludePath:     excPath,
		ExcludeExplicit: true,
		CCADBPath:       env.ccadbPath,
		CDNCIDRsPath:    env.cdnPath,
		OutJSONL:        outJSONL,
		OutJSON:         outJSON,
		OutCBOM:         outCBOM,
		Workers:         2,
		Timeout:         2 * time.Second,
		Spacing:         0,
		RetryWait:       0,
		Fast:            true,
		NoHTTP:          true,
		ALPN:            []string{"h2"},
	}, deps)
	if err != nil {
		t.Fatalf("executeScan failed: %v", err)
	}

	for _, host := range probedHosts {
		if host == "b-optout.example" {
			t.Fatal("excluded host b-optout.example was passed to ProbeFn")
		}
	}

	if report.SchemaVersion != "1.0" || report.ToolVersion != "0.1.0" || report.GeneratedUTC != "2026-06-01T15:30:00Z" {
		t.Fatalf("report header mismatch: schema=%q tool=%q gen=%q", report.SchemaVersion, report.ToolVersion, report.GeneratedUTC)
	}
	if report.Provenance.CCADBSHA256 != env.ccadbSHA || report.Provenance.CDNCIDRsSHA256 != env.cdnSHA ||
		report.Provenance.TargetsTotal != 4 || report.Provenance.TargetsExcluded != 1 || report.Provenance.TargetsScanned != 3 {
		t.Fatalf("provenance mismatch: %+v", report.Provenance)
	}

	wantOrder := []string{"a-bank-origin.example", "m-saas-lb.example", "z-bank-edge.example"}
	if len(report.Results) != 3 {
		t.Fatalf("len(Results) = %d, want 3", len(report.Results))
	}
	for i, w := range wantOrder {
		if report.Results[i].Host != w {
			t.Fatalf("Results[%d].Host = %q, want %q", i, report.Results[i].Host, w)
		}
	}

	overall := report.Summary.Overall
	if overall.Total != 3 || overall.Reachable != 3 || overall.PQCHybridPreferred != 1 ||
		overall.PQCMiddleboxOrMTUDrop != 1 || overall.ClassicalTLS12Only != 1 ||
		overall.TLS12FallbackAccepted != 2 || overall.Chrome20270315Blocked != 1 ||
		overall.Windows20270223Blocked != 1 || overall.CrossSignSurvivesAny != 1 ||
		overall.AppleJan15SigningViolation != 1 || overall.SC081Violations != 1 ||
		overall.CCASec34NonCompliant != 1 || overall.RetryConfirmedCount != 1 {
		t.Fatalf("Overall summary mismatch: %+v", overall)
	}

	nonCDN := report.Summary.NonCDNOrigin
	if nonCDN.Total != 2 || nonCDN.PQCHybridPreferred != 0 ||
		nonCDN.PQCMiddleboxOrMTUDrop != 1 || nonCDN.ClassicalTLS12Only != 1 ||
		nonCDN.TLS12FallbackAccepted != 2 || nonCDN.Chrome20270315Blocked != 1 ||
		nonCDN.CrossSignSurvivesAny != 1 || nonCDN.RetryConfirmedCount != 1 {
		t.Fatalf("NonCDNOrigin summary mismatch: %+v", nonCDN)
	}

	banksSplit := report.Summary.ByCohort["banks"]
	if banksSplit.Overall.Total != 2 || banksSplit.Overall.PQCHybridPreferred != 1 ||
		banksSplit.NonCDNOrigin.Total != 1 || banksSplit.NonCDNOrigin.PQCHybridPreferred != 0 ||
		banksSplit.NonCDNOrigin.PQCMiddleboxOrMTUDrop != 1 {
		t.Fatalf("banks split summary mismatch: %+v", banksSplit)
	}
	saasSplit := report.Summary.ByCohort["saas"]
	if saasSplit.Overall.Total != 1 || saasSplit.NonCDNOrigin.Total != 1 ||
		saasSplit.NonCDNOrigin.ClassicalTLS12Only != 1 || saasSplit.NonCDNOrigin.CrossSignSurvivesAny != 1 {
		t.Fatalf("saas split summary mismatch: %+v", saasSplit)
	}

	// Verify runs/latest.jsonl on disk.
	jsonlRaw, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatalf("ReadFile(outJSONL): %v", err)
	}
	jsonlLines := strings.Split(strings.TrimSpace(string(jsonlRaw)), "\n")
	if len(jsonlLines) != 3 {
		t.Fatalf("JSONL line count = %d, want 3", len(jsonlLines))
	}
	for i, line := range jsonlLines {
		var rec ScanTargetRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("JSONL line %d invalid JSON: %v", i, err)
		}
		if rec.Host != wantOrder[i] {
			t.Fatalf("JSONL line %d host = %q, want %q", i, rec.Host, wantOrder[i])
		}
	}

	// Verify web/data/latest.json on disk.
	jsonRaw, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("ReadFile(outJSON): %v", err)
	}
	var diskReport ScanReport
	if err := json.Unmarshal(jsonRaw, &diskReport); err != nil {
		t.Fatalf("unmarshal outJSON: %v", err)
	}
	if diskReport.SchemaVersion != "1.0" || len(diskReport.Results) != 3 || diskReport.Summary.NonCDNOrigin.Total != 2 {
		t.Fatalf("disk ScanReport mismatch: %+v", diskReport)
	}

	// Verify web/data/cbom.json on disk and closed bom-ref graph + shared-cert deduplication.
	cbomRaw, err := os.ReadFile(outCBOM)
	if err != nil {
		t.Fatalf("ReadFile(outCBOM): %v", err)
	}
	var diskBOM CycloneDXBOM
	if err := json.Unmarshal(cbomRaw, &diskBOM); err != nil {
		t.Fatalf("unmarshal outCBOM: %v", err)
	}
	if diskBOM.Schema != "https://cyclonedx.org/schema/bom-1.7.schema.json" || diskBOM.BOMFormat != "CycloneDX" || diskBOM.SpecVersion != "1.7" {
		t.Fatalf("CBOM metadata mismatch: schema=%q format=%q spec=%q", diskBOM.Schema, diskBOM.BOMFormat, diskBOM.SpecVersion)
	}
	if len(bom.Components) != len(diskBOM.Components) {
		t.Fatalf("returned BOM components (%d) != disk BOM (%d)", len(bom.Components), len(diskBOM.Components))
	}

	if len(diskBOM.Metadata.Tools.Components) == 0 || diskBOM.Metadata.Tools.Components[0].Type != "application" {
		t.Fatalf("CBOM metadata.tools.components missing application tool component: %+v", diskBOM.Metadata.Tools.Components)
	}
	byRef := scanTestVerifyCBOMRefs(t, &diskBOM)
	sharedLeafSum := sha256.Sum256(env.sharedLeaf.Raw)
	sharedLeafHex := hex.EncodeToString(sharedLeafSum[:])
	sharedLeafCount := 0
	targetHostsSeen := map[string]bool{}
	for _, c := range byRef {
		if c.Type == "cryptographic-asset" && c.CryptoProperties != nil && c.CryptoProperties.AssetType == "protocol" {
			for _, h := range wantOrder {
				if strings.Contains(c.Name, h) {
					targetHostsSeen[h] = true
				}
			}
		}
		for _, h := range c.Hashes {
			if h.Alg == "SHA-256" && strings.EqualFold(h.Content, sharedLeafHex) {
				sharedLeafCount++
			}
		}
	}
	if len(targetHostsSeen) != 3 {
		t.Fatalf("CBOM missing target components; seen=%v", targetHostsSeen)
	}
	if sharedLeafCount != 1 {
		t.Fatalf("expected deduplicated shared leaf cert count == 1 in CBOM, got %d", sharedLeafCount)
	}

	assertNoTmpFilesInTree(t, env.dir)
}
