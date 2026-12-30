package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const (
	userAgent           = "pqc-pki-obs/0.1 (+https://github.com/pushkarreddyy/pqc-pki-obs)"
	maxHTTPBodyBytes    = 64 << 20 // 64 MiB
	defaultSyncTimeout  = 120 * time.Second
	defaultCheckTimeout = 8 * time.Second
	utf8BOM             = "\ufeff"
)

// CCADBEntry represents a verified X.509 certificate record extracted from CCADB.
type CCADBEntry struct {
	SHA256    string `json:"sha256"`
	CAOwner   string `json:"ca_owner"`
	SubjectCN string `json:"subject_cn"`
	NotBefore string `json:"not_before_utc"`
	NotAfter  string `json:"not_after_utc"`
	PEM       string `json:"pem"`
}

// CCADBBundle contains root and intermediate certificate pools synchronized from CCADB.
type CCADBBundle struct {
	FetchedUTC     string       `json:"fetched_utc"`
	SourceURLs     []string     `json:"source_urls"`
	BundleSHA256   string       `json:"sha256"`
	ChromeRoots    []CCADBEntry `json:"chrome_roots"`
	AppleRoots     []CCADBEntry `json:"apple_roots"`
	MicrosoftRoots []CCADBEntry `json:"microsoft_roots"`
	MozillaRoots   []CCADBEntry `json:"mozilla_roots"`
	Intermediates  []CCADBEntry `json:"intermediates"`
}

// CDNProviderCIDRs stores normalized IPv4 and IPv6 CIDR prefixes for a CDN provider.
type CDNProviderCIDRs struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

// CDNCIDRsBundle aggregates CDN edge CIDR lists across supported providers.
type CDNCIDRsBundle struct {
	FetchedUTC string                      `json:"fetched_utc"`
	SourceURLs []string                    `json:"source_urls"`
	SHA256     string                      `json:"sha256"`
	Providers  map[string]CDNProviderCIDRs `json:"providers"` // "cloudflare", "cloudfront", "fastly"
}

type syncEndpoints struct {
	ccadbV5          string
	ccadbDecadeURLs  []string
	ccadbMozillaInts string
	cloudflareV4     string
	cloudflareV6     string
	awsIPRanges      string
	fastlyIPs        string
}

func defaultSyncEndpoints() syncEndpoints {
	return syncEndpoints{
		ccadbV5: "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5",
		ccadbDecadeURLs: []string{
			"https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=1990",
			"https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2000",
			"https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010",
			"https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2020",
		},
		ccadbMozillaInts: "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV",
		cloudflareV4:     "https://www.cloudflare.com/ips-v4",
		cloudflareV6:     "https://www.cloudflare.com/ips-v6",
		awsIPRanges:      "https://ip-ranges.amazonaws.com/ip-ranges.json",
		fastlyIPs:        "https://api.fastly.com/public-ip-list",
	}
}

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	usage := "Usage: pqc-pki-obs <sync-ccadb|check|scan> [flags] [args]\n" +
		"  sync-ccadb --out <path> --cdn-out <path> [--timeout 120s]\n" +
		"  check [--timeout 8s] [--fast] [--ipv6] [--alpn h2,http/1.1] [--ccadb <path>] [--cdn-cidrs <path>] [--cbom <path>] [--aia-fetch] [--no-http] [--redact-edge-pop] [--cohort <name>] <domain>\n" +
		"  scan --targets <csv> [--exclude <path>] [--ccadb data/ccadb-bundle.json] [--cdn-cidrs data/cdn-cidrs.json] [--out-jsonl runs/latest.jsonl] [--out-json web/data/latest.json] [--out-cbom web/data/cbom.json] [--workers 10] [--timeout 8s] [--spacing 500ms] [--retry-wait 30s] [--fast] [--ipv6] [--aia-fetch] [--no-http] [--redact-edge-pop] [--alpn h2,http/1.1]\n"
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "sync-ccadb":
		return runSyncCCADB(ctx, args[1:], stdout, stderr)
	case "check":
		return runCheck(ctx, args[1:], stdout, stderr, RunProbe)
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n%s", args[0], usage)
		return 2
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	return 0, true
}

func runSyncCCADB(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var outPath, cdnOutPath string
	var timeout time.Duration
	fs := flag.NewFlagSet("sync-ccadb", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&outPath, "out", "", "CCADB bundle output path")
	fs.StringVar(&cdnOutPath, "cdn-out", "", "CDN CIDRs bundle output path")
	fs.DurationVar(&timeout, "timeout", defaultSyncTimeout, "overall sync timeout")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 || timeout <= 0 {
		fmt.Fprintln(stderr, "sync-ccadb: positive --timeout and no positional arguments required")
		return 2
	}
	if err := ensureDistinctPaths(outPath, cdnOutPath); err != nil {
		fmt.Fprintf(stderr, "sync-ccadb: %v\n", err)
		return 2
	}
	syncCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ccadb, cdn, err := syncAll(syncCtx, defaultSyncEndpoints(), &http.Client{Timeout: timeout, CheckRedirect: rejectHTTPSDowngrade}, time.Now().UTC(), outPath, cdnOutPath)
	if err != nil {
		fmt.Fprintf(stderr, "sync-ccadb: %v\n", err)
		return 1
	}
	cdnCounts := make(map[string]map[string]int, len(cdn.Providers))
	for name, p := range cdn.Providers {
		cdnCounts[name] = map[string]int{"ipv4": len(p.IPv4), "ipv6": len(p.IPv6)}
	}
	if err := writeJSON(stdout, map[string]any{
		"fetched_utc": ccadb.FetchedUTC, "ccadb_out": outPath, "ccadb_sha256": ccadb.BundleSHA256,
		"chrome_roots": len(ccadb.ChromeRoots), "apple_roots": len(ccadb.AppleRoots),
		"microsoft_roots": len(ccadb.MicrosoftRoots), "mozilla_roots": len(ccadb.MozillaRoots),
		"intermediates": len(ccadb.Intermediates), "cdn_out": cdnOutPath, "cdn_sha256": cdn.SHA256, "cdn_providers": cdnCounts,
	}); err != nil {
		fmt.Fprintf(stderr, "sync-ccadb: %v\n", err)
		return 1
	}
	return 0
}

type checkOutput struct {
	*ProbeResult
	Cohort string     `json:"cohort,omitempty"`
	PKI    *PKIResult `json:"pki,omitempty"`
	CDN    *CDNResult `json:"cdn,omitempty"`
}

func runCheck(ctx context.Context, args []string, stdout, stderr io.Writer, prober func(context.Context, ProbeConfig) (*ProbeResult, error)) int {
	if prober == nil {
		prober = RunProbe
	}
	var timeout time.Duration
	var fast, useIPv6, aiaFetch, noHTTP, redactEdgePoP bool
	var alpnRaw, ccadbPath, cdnPath, cbomPath, cohort string
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.DurationVar(&timeout, "timeout", defaultCheckTimeout, "per-probe TLS timeout")
	fs.BoolVar(&fast, "fast", false, "skip Probes C and D")
	fs.BoolVar(&useIPv6, "ipv6", false, "probe IPv6 address")
	fs.StringVar(&alpnRaw, "alpn", "h2,http/1.1", "comma-separated ALPN list")
	fs.StringVar(&ccadbPath, "ccadb", "", "CCADB JSON bundle path for PKI analysis")
	fs.StringVar(&cdnPath, "cdn-cidrs", "", "CDN CIDRs JSON bundle path for CDN attribution")
	fs.StringVar(&cbomPath, "cbom", "", "output CycloneDX 1.7 CBOM JSON path")
	fs.BoolVar(&aiaFetch, "aia-fetch", false, "enable bounded AIA intermediate fetching")
	fs.BoolVar(&noHTTP, "no-http", false, "skip HTTP HEAD probe during CDN attribution")
	fs.BoolVar(&redactEdgePoP, "redact-edge-pop", false, "redact Anycast edge PoP codes from HTTP header evidence")
	fs.StringVar(&cohort, "cohort", "", "optional cohort label for PKI evaluation")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if timeout <= 0 || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "check: usage: check [--timeout 8s] [--fast] [--ipv6] [--alpn h2,http/1.1] [--ccadb <path>] [--cdn-cidrs <path>] [--cbom <path>] [--aia-fetch] [--no-http] [--redact-edge-pop] [--cohort <name>] <domain>")
		return 2
	}
	domain := fs.Arg(0)
	if err := validateCheckDomain(domain); err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 2
	}
	alpn, err := parseALPNList(alpnRaw)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 2
	}
	if cbomPath != "" {
		if err := ensureAllDistinctPaths(cbomPath, ccadbPath, cdnPath); err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return 2
		}
	}

	var ccadbBundle *CCADBBundle
	var pools *StorePools
	if ccadbPath != "" {
		if ccadbBundle, err = loadJSONFile[CCADBBundle](ccadbPath, "CCADB bundle"); err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return 1
		}
		if pools, err = BuildStorePools(ccadbBundle); err != nil {
			fmt.Fprintf(stderr, "check: build store pools: %v\n", err)
			return 1
		}
	}

	var matcher *CDNMatcher
	if cdnPath != "" {
		cdnBundle, err := loadJSONFile[CDNCIDRsBundle](cdnPath, "CDN CIDRs bundle")
		if err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return 1
		}
		if matcher, err = NewCDNMatcher(cdnBundle); err != nil {
			fmt.Fprintf(stderr, "check: build CDN matcher: %v\n", err)
			return 1
		}
	}

	res, err := prober(ctx, ProbeConfig{TargetHost: domain, Port: 443, Timeout: timeout, Fast: fast, UseIPv6: useIPv6, ALPN: alpn})
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 2
	}
	if res == nil {
		fmt.Fprintln(stderr, "check: prober returned nil result")
		return 1
	}

	now := time.Now().UTC()
	out := checkOutput{ProbeResult: res, Cohort: strings.TrimSpace(cohort)}
	if pools != nil && len(res.PeerCerts) > 0 {
		pkiRes, err := AnalyzePKI(ctx, res.PeerCerts, PKIConfig{
			DNSName:        domain,
			Cohort:         out.Cohort,
			TLSReachable:   res.PQCStatus != StatusUnreachableControlFailed,
			TLS13Supported: probeTLS13Supported(res),
			LegacyTLS12:    res.LegacyTLS12,
			PQCStatus:      res.PQCStatus,
			Pools:          pools,
			Bundle:         ccadbBundle,
			AIAFetch:       aiaFetch,
			Timeout:        timeout,
			Now:            now,
		})
		if err != nil {
			fmt.Fprintf(stderr, "check: PKI analysis: %v\n", err)
			return 1
		}
		out.PKI = pkiRes
	}
	if matcher != nil {
		if ip, parseErr := netip.ParseAddr(strings.TrimSpace(res.PinnedIP)); parseErr == nil && ip.IsValid() {
			port := res.Port
			if port == 0 {
				port = 443
			}
			cdnRes, err := AnalyzeCDN(ctx, CDNConfig{
				Domain:        domain,
				PinnedIP:      ip,
				Port:          port,
				Matcher:       matcher,
				PeerCerts:     res.PeerCerts,
				NoHTTP:        noHTTP,
				RedactEdgePoP: redactEdgePoP,
				Timeout:       timeout,
			})
			if err != nil {
				fmt.Fprintf(stderr, "check: CDN analysis: %v\n", err)
				return 1
			}
			out.CDN = cdnRes
		}
	}
	if cbomPath != "" {
		host := res.Host
		if host == "" {
			host = domain
		}
		port := res.Port
		if port == 0 {
			port = 443
		}
		bom, err := GenerateCBOM([]CBOMTargetInput{{
			Host:      host,
			Port:      port,
			Probe:     res,
			PKI:       out.PKI,
			CDN:       out.CDN,
			PeerCerts: res.PeerCerts,
		}}, CBOMOptions{ToolVersion: toolVersion, Timestamp: now})
		if err != nil {
			fmt.Fprintf(stderr, "check: generate CBOM: %v\n", err)
			return 1
		}
		if err := writeJSONAtomic(cbomPath, bom); err != nil {
			fmt.Fprintf(stderr, "check: write CBOM %q: %v\n", cbomPath, err)
			return 1
		}
	}
	if err := writeJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 1
	}
	return 0
}

func validateCheckDomain(domain string) error {
	if domain == "" || strings.TrimSpace(domain) != domain || strings.IndexFunc(domain, unicode.IsSpace) >= 0 {
		return fmt.Errorf("invalid domain %q: empty or whitespace not allowed", domain)
	}
	if strings.Contains(domain, "://") || strings.ContainsAny(domain, "/:?#\\@[]") {
		return fmt.Errorf("invalid domain %q: scheme, path, CIDR, port, or URL delimiters not allowed", domain)
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return fmt.Errorf("invalid domain %q: literal IP not allowed", domain)
	}
	if norm := strings.TrimSuffix(strings.ToLower(domain), "."); norm == "localhost" || strings.HasSuffix(norm, ".localhost") {
		return fmt.Errorf("invalid domain %q: localhost not allowed", domain)
	}
	return nil
}

func parseALPNList(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		s := strings.TrimSpace(p)
		if s == "" {
			return nil, fmt.Errorf("invalid --alpn %q: empty entry", raw)
		}
		out = append(out, s)
	}
	return out, nil
}

func ensureDistinctPaths(a, b string) error {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return errors.New("output paths cannot be empty")
	}
	return ensureAllDistinctPaths(a, b)
}

func ensureAllDistinctPaths(paths ...string) error {
	seen := make(map[string]string, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("resolve path %q: %w", p, err)
		}
		clean := filepath.Clean(abs)
		key := strings.ToLower(clean)
		if prev, exists := seen[key]; exists {
			return fmt.Errorf("paths must be distinct (%q vs %q)", prev, clean)
		}
		seen[key] = clean
	}
	return nil
}

func rejectHTTPSDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	for _, prev := range via {
		if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing https->%s redirect downgrade to %s", req.URL.Scheme, req.URL)
		}
	}
	return nil
}

func syncAll(ctx context.Context, ep syncEndpoints, client *http.Client, now time.Time, ccadbOut, cdnOut string) (*CCADBBundle, *CDNCIDRsBundle, error) {
	if err := ensureDistinctPaths(ccadbOut, cdnOut); err != nil {
		return nil, nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: defaultSyncTimeout, CheckRedirect: rejectHTTPSDowngrade}
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowUTC := now.UTC()
	ccadb, err := syncCCADB(ctx, ep, client, nowUTC)
	if err != nil {
		return nil, nil, err
	}
	cdn, err := syncCDNCIDRs(ctx, ep, client, nowUTC)
	if err != nil {
		return nil, nil, err
	}
	if err := writeJSONAtomic(ccadbOut, ccadb); err != nil {
		return nil, nil, fmt.Errorf("write CCADB bundle %q: %w", ccadbOut, err)
	}
	if err := writeJSONAtomic(cdnOut, cdn); err != nil {
		return nil, nil, fmt.Errorf("write CDN bundle %q: %w", cdnOut, err)
	}
	return ccadb, cdn, nil
}

func fetchBytes(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, errors.New("fetch URL cannot be empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d (%s)", rawURL, resp.StatusCode, resp.Status)
	}
	return readLimitedBody(resp.Body, maxHTTPBodyBytes, rawURL)
}

func readLimitedBody(r io.Reader, limit int64, rawURL string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rawURL, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("read %s: exceeds %d bytes", rawURL, limit)
	}
	return data, nil
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}
	return writeBytesAtomic(path, append(data, '\n'))
}

func writeBytesAtomic(path string, payload []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp %q: %w", path, err)
	}
	tmpName, remove := tmp.Name(), true
	defer func() {
		if remove {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(payload); err == nil {
		if err = tmp.Chmod(0o644); err == nil {
			if err = tmp.Sync(); errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported) {
				err = nil
			}
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("write %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, path, err)
	}
	remove = false
	return nil
}

type parsedPEMCert struct {
	sha256   string
	cert     *x509.Certificate
	pem      string
	parseErr error
}

func syncCCADB(ctx context.Context, ep syncEndpoints, client *http.Client, nowUTC time.Time) (*CCADBBundle, error) {
	v5Bytes, err := fetchBytes(ctx, client, ep.ccadbV5)
	if err != nil {
		return nil, fmt.Errorf("fetch CCADB V5: %w", err)
	}
	pemMap := make(map[string]parsedPEMCert)
	sourceURLs := append(append([]string{ep.ccadbV5}, ep.ccadbDecadeURLs...), ep.ccadbMozillaInts)
	loadURL := func(u, col string, allowInline bool) ([]CCADBEntry, error) {
		raw, err := fetchBytes(ctx, client, u)
		if err != nil {
			return nil, fmt.Errorf("fetch PEM CSV: %w", err)
		}
		return loadPEMCSV(raw, col, u, pemMap, allowInline, nowUTC)
	}
	for _, u := range ep.ccadbDecadeURLs {
		if _, err := loadURL(u, "X.509 Certificate (PEM)", false); err != nil {
			return nil, err
		}
	}
	directInts, err := loadURL(ep.ccadbMozillaInts, "PEM Info", true)
	if err != nil {
		return nil, err
	}
	return parseV5Records(v5Bytes, pemMap, nowUTC, sourceURLs, directInts)
}

func walkCSV(data []byte, required []string, fn func(row int, rec []string, idx map[string]int) error) error {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})))
	hdr, err := r.Read()
	if err != nil {
		return fmt.Errorf("read CSV header: %w", err)
	}
	idx := make(map[string]int, len(hdr))
	for i, col := range hdr {
		if name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(col), utf8BOM)); name != "" {
			if _, ok := idx[name]; !ok {
				idx[name] = i
			}
		}
	}
	for _, req := range required {
		if _, ok := idx[req]; !ok {
			return fmt.Errorf("missing required CSV column %q", req)
		}
	}
	for row := 2; ; row++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read CSV row %d: %w", row, err)
		}
		if err := fn(row, rec, idx); err != nil {
			return err
		}
	}
}

func cell(rec []string, idx map[string]int, name string) string {
	if i, ok := idx[name]; ok && i < len(rec) {
		return strings.TrimSpace(rec[i])
	}
	return ""
}

func loadPEMCSV(data []byte, pemCol, srcURL string, pemMap map[string]parsedPEMCert, allowInline bool, nowUTC time.Time) ([]CCADBEntry, error) {
	var directInts []CCADBEntry
	err := walkCSV(data, []string{"SHA-256 Fingerprint", pemCol}, func(row int, rec []string, idx map[string]int) error {
		fp := strings.ToUpper(cell(rec, idx, "SHA-256 Fingerprint"))
		parsed, err := parseAndVerifyPEMCert(fp, rec[idx[pemCol]])
		if err != nil {
			return fmt.Errorf("PEM CSV %s row %d: %w", srcURL, row, err)
		}
		if prev, ok := pemMap[fp]; !ok || prev.parseErr != nil {
			pemMap[fp] = parsed
		}
		if _, hasTLS := idx["TLS Capable"]; !allowInline || !hasTLS {
			return nil
		}
		statuses := []string{cell(rec, idx, "Mozilla Status"), cell(rec, idx, "Trust Status"), cell(rec, idx, "Trust"), cell(rec, idx, "Validation Status")}
		entry, keep, err := filterIntermediate(parsed, cell(rec, idx, "CA Owner"), nowUTC, cell(rec, idx, "Revocation Status"), cell(rec, idx, "TLS Capable") == "True", cell(rec, idx, "Derived Trust Bits"), statuses)
		if err != nil {
			return fmt.Errorf("PEM CSV %s row %d: %w", srcURL, row, err)
		}
		if keep {
			directInts = append(directInts, entry)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse PEM CSV %s: %w", srcURL, err)
	}
	return directInts, nil
}

func parseAndVerifyPEMCert(expectedFP, rawPEM string) (parsedPEMCert, error) {
	if expectedFP == "" {
		return parsedPEMCert{}, errors.New("empty SHA-256 Fingerprint")
	}
	cleaned := strings.TrimSpace(strings.Trim(strings.TrimSpace(rawPEM), "'"))
	if cleaned == "" {
		return parsedPEMCert{sha256: expectedFP, parseErr: fmt.Errorf("empty PEM for fingerprint %s", expectedFP)}, nil
	}
	block, _ := pem.Decode([]byte(cleaned))
	if block == nil || block.Type != "CERTIFICATE" {
		return parsedPEMCert{sha256: expectedFP, parseErr: fmt.Errorf("invalid certificate PEM block for %s", expectedFP)}, nil
	}
	if gotFP := fmt.Sprintf("%064X", sha256.Sum256(block.Bytes)); gotFP != expectedFP {
		return parsedPEMCert{sha256: expectedFP, parseErr: fmt.Errorf("SHA-256 mismatch: CSV has %s, DER hashes to %s", expectedFP, gotFP)}, nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return parsedPEMCert{sha256: expectedFP, parseErr: fmt.Errorf("parse X.509 cert %s: %w", expectedFP, err)}, nil
	}
	pemText := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
	return parsedPEMCert{sha256: expectedFP, cert: cert, pem: pemText}, nil
}

func parseV5Records(data []byte, pemMap map[string]parsedPEMCert, nowUTC time.Time, sourceURLs []string, directInts []CCADBEntry) (*CCADBBundle, error) {
	required := []string{"SHA-256 Fingerprint", "CA Owner", "Certificate Record Type", "Revocation Status", "TLS Capable", "Chrome Status", "Apple Status", "Microsoft Status", "Mozilla Status"}
	bundle := &CCADBBundle{
		FetchedUTC: nowUTC.Format(time.RFC3339), SourceURLs: slices.Clone(sourceURLs),
		ChromeRoots: make([]CCADBEntry, 0), AppleRoots: make([]CCADBEntry, 0),
		MicrosoftRoots: make([]CCADBEntry, 0), MozillaRoots: make([]CCADBEntry, 0), Intermediates: slices.Clone(directInts),
	}
	storeCols := []string{"Chrome Status", "Apple Status", "Microsoft Status", "Mozilla Status"}
	storeDsts := []*[]CCADBEntry{&bundle.ChromeRoots, &bundle.AppleRoots, &bundle.MicrosoftRoots, &bundle.MozillaRoots}
	err := walkCSV(data, required, func(row int, rec []string, idx map[string]int) error {
		rev := cell(rec, idx, "Revocation Status")
		if rev == "Revoked" || rev == "Parent Cert Revoked" {
			return nil
		}
		fp, recType := strings.ToUpper(cell(rec, idx, "SHA-256 Fingerprint")), cell(rec, idx, "Certificate Record Type")
		tlsCapable, caOwner := cell(rec, idx, "TLS Capable") == "True", cell(rec, idx, "CA Owner")
		statuses := []string{cell(rec, idx, storeCols[0]), cell(rec, idx, storeCols[1]), cell(rec, idx, storeCols[2]), cell(rec, idx, storeCols[3])}
		switch recType {
		case "Root Certificate":
			if !tlsCapable || !slices.Contains(statuses, "Included") {
				return nil
			}
			pc, ok := pemMap[fp]
			if !ok {
				return fmt.Errorf("CCADB V5 row %d: included TLS root %s (%s) missing PEM", row, fp, caOwner)
			}
			if pc.parseErr != nil {
				return fmt.Errorf("CCADB V5 row %d: included TLS root %s (%s): %w", row, fp, caOwner, pc.parseErr)
			}
			if pc.cert.NotAfter.Before(nowUTC) {
				return nil
			}
			entry := buildCCADBEntry(pc, caOwner)
			for i, dst := range storeDsts {
				if statuses[i] == "Included" {
					*dst = append(*dst, entry)
				}
			}
		case "Intermediate Certificate":
			pc, ok := pemMap[fp]
			if !ok {
				return nil
			}
			entry, keep, err := filterIntermediate(pc, caOwner, nowUTC, rev, tlsCapable, cell(rec, idx, "Derived Trust Bits"), statuses)
			if err != nil {
				return fmt.Errorf("CCADB V5 row %d: trusted TLS intermediate %s (%s): %w", row, fp, caOwner, err)
			}
			if keep {
				bundle.Intermediates = append(bundle.Intermediates, entry)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse CCADB V5 CSV: %w", err)
	}
	for _, dst := range []*[]CCADBEntry{&bundle.ChromeRoots, &bundle.AppleRoots, &bundle.MicrosoftRoots, &bundle.MozillaRoots, &bundle.Intermediates} {
		slices.SortFunc(*dst, func(a, b CCADBEntry) int { return strings.Compare(a.SHA256, b.SHA256) })
		*dst = slices.CompactFunc(*dst, func(a, b CCADBEntry) bool { return a.SHA256 == b.SHA256 })
	}
	bundle.BundleSHA256 = computeCCADBBundleSHA256(bundle)
	return bundle, nil
}

func filterIntermediate(pc parsedPEMCert, caOwner string, nowUTC time.Time, revStatus string, tlsCapable bool, derivedTrustBits string, statuses []string) (CCADBEntry, bool, error) {
	if revStatus == "Revoked" || revStatus == "Parent Cert Revoked" || (!tlsCapable && !strings.Contains(derivedTrustBits, "Server Authentication")) || !slices.Contains(statuses, "Trusted") {
		return CCADBEntry{}, false, nil
	}
	if pc.parseErr != nil {
		return CCADBEntry{}, false, pc.parseErr
	}
	if pc.cert.NotAfter.Before(nowUTC) {
		return CCADBEntry{}, false, nil
	}
	return buildCCADBEntry(pc, caOwner), true, nil
}

func buildCCADBEntry(pc parsedPEMCert, caOwner string) CCADBEntry {
	cn := strings.TrimSpace(pc.cert.Subject.CommonName)
	if cn == "" {
		cn = pc.cert.Subject.String()
	}
	return CCADBEntry{
		SHA256: pc.sha256, CAOwner: caOwner, SubjectCN: cn,
		NotBefore: pc.cert.NotBefore.UTC().Format(time.RFC3339), NotAfter: pc.cert.NotAfter.UTC().Format(time.RFC3339), PEM: pc.pem,
	}
}

func computeCCADBBundleSHA256(b *CCADBBundle) string {
	h := sha256.New()
	for _, p := range []struct {
		name    string
		entries []CCADBEntry
	}{
		{"chrome_roots", b.ChromeRoots}, {"apple_roots", b.AppleRoots},
		{"microsoft_roots", b.MicrosoftRoots}, {"mozilla_roots", b.MozillaRoots}, {"intermediates", b.Intermediates},
	} {
		fmt.Fprintf(h, "[%s]\n", p.name)
		for _, e := range p.entries {
			fmt.Fprintf(h, "%s\n", e.SHA256)
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func syncCDNCIDRs(ctx context.Context, ep syncEndpoints, client *http.Client, nowUTC time.Time) (*CDNCIDRsBundle, error) {
	urls := []string{ep.cloudflareV4, ep.cloudflareV6, ep.awsIPRanges, ep.fastlyIPs}
	bodies := make([][]byte, len(urls))
	for i, u := range urls {
		var err error
		if bodies[i], err = fetchBytes(ctx, client, u); err != nil {
			return nil, err
		}
	}
	var awsRaw struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(bodies[2], &awsRaw); err != nil {
		return nil, fmt.Errorf("decode AWS ip-ranges JSON: %w", err)
	}
	var awsV4, awsV6 []string
	for _, p := range awsRaw.Prefixes {
		if p.Service == "CLOUDFRONT" {
			awsV4 = append(awsV4, p.IPPrefix)
		}
	}
	for _, p := range awsRaw.IPv6Prefixes {
		if p.Service == "CLOUDFRONT" {
			awsV6 = append(awsV6, p.IPv6Prefix)
		}
	}
	var fastly struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(bodies[3], &fastly); err != nil {
		return nil, fmt.Errorf("decode Fastly public-ip-list JSON: %w", err)
	}
	providers := make(map[string]CDNProviderCIDRs, 3)
	for _, rp := range []struct {
		name      string
		v4, v6    []string
		skipBlank bool
	}{
		{"cloudflare", strings.Split(string(bodies[0]), "\n"), strings.Split(string(bodies[1]), "\n"), true},
		{"cloudfront", awsV4, awsV6, false},
		{"fastly", fastly.Addresses, fastly.IPv6Addresses, false},
	} {
		v4, err := cleanCIDRs(rp.v4, false, rp.skipBlank)
		if err != nil {
			return nil, fmt.Errorf("%s ipv4: %w", rp.name, err)
		}
		v6, err := cleanCIDRs(rp.v6, true, rp.skipBlank)
		if err != nil {
			return nil, fmt.Errorf("%s ipv6: %w", rp.name, err)
		}
		providers[rp.name] = CDNProviderCIDRs{IPv4: v4, IPv6: v6}
	}
	return &CDNCIDRsBundle{FetchedUTC: nowUTC.Format(time.RFC3339), SourceURLs: urls, SHA256: computeCDNBundleSHA256(providers), Providers: providers}, nil
}

func cleanCIDRs(raw []string, wantV6, skipBlank bool) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if skipBlank && s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
		}
		if !p.IsValid() || p.Addr().Is6() != wantV6 {
			return nil, fmt.Errorf("invalid CIDR %q (wantIPv6=%v)", item, wantV6)
		}
		out = append(out, p.Masked().String())
	}
	if len(out) == 0 {
		return nil, errors.New("CIDR list is empty")
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func computeCDNBundleSHA256(providers map[string]CDNProviderCIDRs) string {
	h := sha256.New()
	for _, name := range []string{"cloudflare", "cloudfront", "fastly"} {
		p := providers[name]
		for _, fam := range []struct {
			label string
			cidrs []string
		}{{"ipv4", p.IPv4}, {"ipv6", p.IPv6}} {
			fmt.Fprintf(h, "[%s:%s]\n", name, fam.label)
			for _, c := range fam.cidrs {
				fmt.Fprintf(h, "%s\n", c)
			}
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
