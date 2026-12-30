package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	toolVersion          = "0.1.0"
	scanSchemaVersion    = "1.0"
	defaultCCADBPath     = "data/ccadb-bundle.json"
	defaultCDNCIDRsPath  = "data/cdn-cidrs.json"
	defaultOutJSONLPath  = "runs/latest.jsonl"
	defaultOutJSONPath   = "web/data/latest.json"
	defaultOutCBOMPath   = "web/data/cbom.json"
	defaultExcludePath   = "exclude.txt"
	defaultScanWorkers   = 10
	maxScanWorkers       = 32
	defaultScanSpacing   = 500 * time.Millisecond
	defaultScanRetryWait = 30 * time.Second
)

type scanTarget struct {
	Domain string
	Cohort string
}

type scanConfig struct {
	TargetsPath     string
	ExcludePath     string
	ExcludeExplicit bool
	CCADBPath       string
	CDNCIDRsPath    string
	OutJSONL        string
	OutJSON         string
	OutCBOM         string
	Workers         int
	Timeout         time.Duration
	Spacing         time.Duration
	RetryWait       time.Duration
	Fast            bool
	UseIPv6         bool
	AIAFetch        bool
	NoHTTP          bool
	RedactEdgePoP   bool
	ALPN            []string
}

type scanDeps struct {
	ProbeFn func(context.Context, ProbeConfig) (*ProbeResult, error)
	PKIFn   func(context.Context, []*x509.Certificate, PKIConfig) (*PKIResult, error)
	CDNFn   func(context.Context, CDNConfig) (*CDNResult, error)
	NowFn   func() time.Time
}

// ScanConfigSummary records the scan configuration embedded in web/data/latest.json.
type ScanConfigSummary struct {
	Workers     int    `json:"workers"`
	TimeoutMs   int64  `json:"timeout_ms"`
	RetryWaitMs int64  `json:"retry_wait_ms"`
	FastMode    bool   `json:"fast_mode"`
	IPFamily    string `json:"ip_family"`
	AIAFetch    bool   `json:"aia_fetch"`
	NoHTTP      bool   `json:"no_http"`
}

// ScanProvenance captures input data bundle metadata and target funnel counts.
type ScanProvenance struct {
	CCADBFetchedUTC    string `json:"ccadb_fetched_utc"`
	CCADBSHA256        string `json:"ccadb_sha256"`
	CDNCIDRsFetchedUTC string `json:"cdn_cidrs_fetched_utc"`
	CDNCIDRsSHA256     string `json:"cdn_cidrs_sha256"`
	TargetsTotal       int    `json:"targets_total"`
	TargetsExcluded    int    `json:"targets_excluded"`
	TargetsScanned     int    `json:"targets_scanned"`
}

// CohortSummary aggregates PQC, downgrade, 2027 P-256 CA, SC-081v3, and retry counts.
type CohortSummary struct {
	Total                      int `json:"total"`
	Reachable                  int `json:"reachable"`
	Unreachable                int `json:"unreachable"`
	PQCHybridPreferred         int `json:"pqc_hybrid_preferred"`
	PQCSupportedNotPreferred   int `json:"pqc_supported_not_preferred"`
	PQCMiddleboxOrMTUDrop      int `json:"pqc_middlebox_or_mtu_drop"`
	ClassicalTLS13Only         int `json:"classical_tls13_only"`
	ClassicalTLS12Only         int `json:"classical_tls12_only"`
	TLS12FallbackAccepted      int `json:"tls12_fallback_accepted"`
	Windows20270223Blocked     int `json:"windows_2027_02_23_blocked"`
	Chrome20270315Blocked      int `json:"chrome_2027_03_15_blocked"`
	Edge20270315Blocked        int `json:"edge_2027_03_15_blocked"`
	Firefox20270315Blocked     int `json:"firefox_2027_03_15_blocked"`
	Apple20270315Blocked       int `json:"apple_2027_03_15_blocked"`
	CrossSignSurvivesAny       int `json:"cross_sign_survives_any"`
	AppleJan15SigningViolation int `json:"apple_jan15_signing_violations"`
	SC081Violations            int `json:"sc081_violations"`
	CCASec34NonCompliant       int `json:"cca_sec34_non_compliant"`
	RetryConfirmedCount        int `json:"retry_confirmed_count"`
}

// SplitCohortSummary separates all targets in a cohort from non-CDN origin targets.
type SplitCohortSummary struct {
	Overall      CohortSummary `json:"overall"`
	NonCDNOrigin CohortSummary `json:"non_cdn_origin"`
}

// ScanSummary holds overall, non-CDN origin, and per-cohort posture aggregations.
type ScanSummary struct {
	Overall      CohortSummary                 `json:"overall"`
	NonCDNOrigin CohortSummary                 `json:"non_cdn_origin"`
	ByCohort     map[string]SplitCohortSummary `json:"by_cohort"`
}

// ScanTargetRecord captures the full probe, PKI, CDN, and retry outcome for one host.
type ScanTargetRecord struct {
	Host           string       `json:"host"`
	Cohort         string       `json:"cohort"`
	Port           uint16       `json:"port"`
	ScannedUTC     string       `json:"scanned_utc"`
	RetryAttempted bool         `json:"retry_attempted"`
	RetryConfirmed bool         `json:"retry_confirmed"`
	RetryReason    string       `json:"retry_reason,omitempty"`
	Probe          *ProbeResult `json:"probe,omitempty"`
	PKI            *PKIResult   `json:"pki,omitempty"`
	CDN            *CDNResult   `json:"cdn,omitempty"`
}

// ScanReport is the top-level schema emitted to web/data/latest.json.
type ScanReport struct {
	SchemaVersion string             `json:"schema_version"`
	GeneratedUTC  string             `json:"generated_utc"`
	ToolVersion   string             `json:"tool_version"`
	ScanConfig    ScanConfigSummary  `json:"scan_config"`
	Provenance    ScanProvenance     `json:"provenance"`
	Summary       ScanSummary        `json:"summary"`
	Results       []ScanTargetRecord `json:"results"`
}

type targetOutcome struct {
	record    ScanTargetRecord
	peerCerts []*x509.Certificate
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfg scanConfig
	var alpnRaw string
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.TargetsPath, "targets", "", "target cohorts CSV path (required)")
	fs.StringVar(&cfg.ExcludePath, "exclude", defaultExcludePath, "domain exclusion list path")
	fs.StringVar(&cfg.CCADBPath, "ccadb", defaultCCADBPath, "CCADB JSON bundle path")
	fs.StringVar(&cfg.CDNCIDRsPath, "cdn-cidrs", defaultCDNCIDRsPath, "CDN CIDRs JSON bundle path")
	fs.StringVar(&cfg.OutJSONL, "out-jsonl", defaultOutJSONLPath, "streaming JSONL results output path")
	fs.StringVar(&cfg.OutJSON, "out-json", defaultOutJSONPath, "aggregate dashboard JSON output path")
	fs.StringVar(&cfg.OutCBOM, "out-cbom", defaultOutCBOMPath, "CycloneDX 1.7 CBOM output path")
	fs.IntVar(&cfg.Workers, "workers", defaultScanWorkers, "concurrent worker count (1..32)")
	fs.DurationVar(&cfg.Timeout, "timeout", defaultCheckTimeout, "per-probe timeout")
	fs.DurationVar(&cfg.Spacing, "spacing", defaultScanSpacing, "inter-probe delay per host")
	fs.DurationVar(&cfg.RetryWait, "retry-wait", defaultScanRetryWait, "delay before confirmation retry pass")
	fs.BoolVar(&cfg.Fast, "fast", false, "skip Probes C and D")
	fs.BoolVar(&cfg.UseIPv6, "ipv6", false, "probe IPv6 addresses")
	fs.BoolVar(&cfg.AIAFetch, "aia-fetch", false, "enable bounded AIA intermediate fetching")
	fs.BoolVar(&cfg.NoHTTP, "no-http", false, "skip HTTP HEAD probe during CDN attribution")
	fs.BoolVar(&cfg.RedactEdgePoP, "redact-edge-pop", false, "redact Anycast edge PoP codes from HTTP header evidence")
	fs.StringVar(&alpnRaw, "alpn", "h2,http/1.1", "comma-separated ALPN list")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "exclude" {
			cfg.ExcludeExplicit = true
		}
	})
	if err := validateScanFlags(fs, &cfg, alpnRaw); err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return 2
	}

	report, _, err := executeScan(ctx, cfg, scanDeps{})
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		if errors.Is(err, errScanInput) {
			return 2
		}
		return 1
	}

	if err := writeJSON(stdout, map[string]any{
		"generated_utc":         report.GeneratedUTC,
		"targets_total":         report.Provenance.TargetsTotal,
		"targets_excluded":      report.Provenance.TargetsExcluded,
		"targets_scanned":       report.Provenance.TargetsScanned,
		"retry_confirmed_count": report.Summary.Overall.RetryConfirmedCount,
		"out_jsonl":             cfg.OutJSONL,
		"out_json":              cfg.OutJSON,
		"out_cbom":              cfg.OutCBOM,
	}); err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return 1
	}
	return 0
}

var errScanInput = errors.New("invalid scan input")

func validateScanFlags(fs *flag.FlagSet, cfg *scanConfig, alpnRaw string) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(cfg.TargetsPath) == "" {
		return errors.New("--targets is required")
	}
	for _, req := range []struct {
		name, val string
	}{
		{"--ccadb", cfg.CCADBPath},
		{"--cdn-cidrs", cfg.CDNCIDRsPath},
		{"--out-jsonl", cfg.OutJSONL},
		{"--out-json", cfg.OutJSON},
		{"--out-cbom", cfg.OutCBOM},
	} {
		if strings.TrimSpace(req.val) == "" {
			return fmt.Errorf("%s cannot be empty", req.name)
		}
	}
	if err := ensureAllDistinctPaths(cfg.OutJSONL, cfg.OutJSON, cfg.OutCBOM, cfg.TargetsPath, cfg.CCADBPath, cfg.CDNCIDRsPath); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.ExcludePath) != "" {
		if err := ensureAllDistinctPaths(cfg.ExcludePath, cfg.OutJSONL, cfg.OutJSON, cfg.OutCBOM); err != nil {
			return err
		}
	}
	if cfg.Workers < 1 || cfg.Workers > maxScanWorkers {
		return fmt.Errorf("--workers must be between 1 and %d (got %d)", maxScanWorkers, cfg.Workers)
	}
	if cfg.Timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	if cfg.Spacing < 0 {
		return errors.New("--spacing cannot be negative")
	}
	if cfg.RetryWait < 0 {
		return errors.New("--retry-wait cannot be negative")
	}
	alpn, err := parseALPNList(alpnRaw)
	if err != nil {
		return err
	}
	cfg.ALPN = alpn
	return nil
}

func executeScan(ctx context.Context, cfg scanConfig, deps scanDeps) (*ScanReport, *CycloneDXBOM, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if deps.ProbeFn == nil {
		deps.ProbeFn = RunProbe
	}
	if deps.PKIFn == nil {
		deps.PKIFn = AnalyzePKI
	}
	if deps.CDNFn == nil {
		deps.CDNFn = AnalyzeCDN
	}
	if deps.NowFn == nil {
		deps.NowFn = func() time.Time { return time.Now().UTC() }
	}

	allTargets, err := loadTargetsCSV(cfg.TargetsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errScanInput, err)
	}
	excludeRules, err := loadExcludeRules(cfg.ExcludePath, cfg.ExcludeExplicit)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errScanInput, err)
	}

	var activeTargets []scanTarget
	excludedCount := 0
	for _, t := range allTargets {
		if isDomainExcluded(t.Domain, excludeRules) {
			excludedCount++
			continue
		}
		activeTargets = append(activeTargets, t)
	}

	ccadb, err := loadJSONFile[CCADBBundle](cfg.CCADBPath, "CCADB bundle")
	if err != nil {
		return nil, nil, err
	}
	pools, err := BuildStorePools(ccadb)
	if err != nil {
		return nil, nil, fmt.Errorf("build store pools from %q: %w", cfg.CCADBPath, err)
	}
	cdnBundle, err := loadJSONFile[CDNCIDRsBundle](cfg.CDNCIDRsPath, "CDN CIDRs bundle")
	if err != nil {
		return nil, nil, err
	}
	matcher, err := NewCDNMatcher(cdnBundle)
	if err != nil {
		return nil, nil, fmt.Errorf("build CDN matcher from %q: %w", cfg.CDNCIDRsPath, err)
	}

	outcomes := make([]targetOutcome, len(activeTargets))
	if err := runTargetPass(ctx, cfg, deps, activeTargets, nil, ccadb, pools, matcher, outcomes); err != nil {
		return nil, nil, err
	}

	var retryIndices []int
	pass1Reasons := make([]string, len(activeTargets))
	for i := range outcomes {
		if trig, reason := evalRetryTrigger(outcomes[i].record.Probe, outcomes[i].record.PKI); trig {
			retryIndices = append(retryIndices, i)
			pass1Reasons[i] = reason
		}
	}

	if len(retryIndices) > 0 {
		if err := waitWithContext(ctx, cfg.RetryWait); err != nil {
			return nil, nil, err
		}
		pass1Saved := make(map[int]targetOutcome, len(retryIndices))
		retryTargets := make([]scanTarget, len(retryIndices))
		for k, idx := range retryIndices {
			pass1Saved[idx] = outcomes[idx]
			retryTargets[k] = activeTargets[idx]
		}
		if err := runTargetPass(ctx, cfg, deps, retryTargets, retryIndices, ccadb, pools, matcher, outcomes); err != nil {
			return nil, nil, err
		}
		for _, idx := range retryIndices {
			p1 := pass1Saved[idx]
			p2 := outcomes[idx]
			if p1.record.Probe != nil && p1.record.Probe.PQCStatus != StatusUnreachableControlFailed &&
				p1.record.PKI != nil && p1.record.PKI.P256AnyBlocked &&
				(p2.record.Probe == nil || p2.record.Probe.PQCStatus == StatusUnreachableControlFailed) {
				// Preserve reachable Pass 1 PKI evidence instead of letting a transient Pass 2 dial failure wipe it out.
				probeCopy := *p1.record.Probe
				probeCopy.Anomalies = append(slices.Clone(p1.record.Probe.Anomalies), "RETRY_PASS2_UNREACHABLE")
				p1.record.Probe = &probeCopy
				p1.record.RetryAttempted = true
				p1.record.RetryConfirmed = false
				p1.record.RetryReason = pass1Reasons[idx]
				outcomes[idx] = p1
				continue
			}

			outcomes[idx].record.RetryAttempted = true
			confirmed, reason2 := evalRetryTrigger(outcomes[idx].record.Probe, outcomes[idx].record.PKI)
			outcomes[idx].record.RetryConfirmed = confirmed
			if confirmed {
				outcomes[idx].record.RetryReason = reason2
			} else {
				outcomes[idx].record.RetryReason = pass1Reasons[idx]
			}
		}
	}

	slices.SortFunc(outcomes, func(a, b targetOutcome) int {
		return strings.Compare(a.record.Host, b.record.Host)
	})

	results := make([]ScanTargetRecord, len(outcomes))
	cbomTargets := make([]CBOMTargetInput, len(outcomes))
	for i, out := range outcomes {
		results[i] = out.record
		cbomTargets[i] = CBOMTargetInput{
			Host:      out.record.Host,
			Port:      443,
			Probe:     out.record.Probe,
			PKI:       out.record.PKI,
			CDN:       out.record.CDN,
			PeerCerts: out.peerCerts,
		}
	}

	generatedAt := deps.NowFn().UTC()
	ipFamily := "ipv4"
	if cfg.UseIPv6 {
		ipFamily = "ipv6"
	}
	report := &ScanReport{
		SchemaVersion: scanSchemaVersion,
		GeneratedUTC:  generatedAt.Format(time.RFC3339),
		ToolVersion:   toolVersion,
		ScanConfig: ScanConfigSummary{
			Workers:     cfg.Workers,
			TimeoutMs:   cfg.Timeout.Milliseconds(),
			RetryWaitMs: cfg.RetryWait.Milliseconds(),
			FastMode:    cfg.Fast,
			IPFamily:    ipFamily,
			AIAFetch:    cfg.AIAFetch,
			NoHTTP:      cfg.NoHTTP,
		},
		Provenance: ScanProvenance{
			CCADBFetchedUTC:    ccadb.FetchedUTC,
			CCADBSHA256:        ccadb.BundleSHA256,
			CDNCIDRsFetchedUTC: cdnBundle.FetchedUTC,
			CDNCIDRsSHA256:     cdnBundle.SHA256,
			TargetsTotal:       len(allTargets),
			TargetsExcluded:    excludedCount,
			TargetsScanned:     len(results),
		},
		Summary: buildScanSummary(results),
		Results: results,
	}

	bom, err := GenerateCBOM(cbomTargets, CBOMOptions{
		ToolVersion: toolVersion,
		Timestamp:   generatedAt,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("generate CBOM: %w", err)
	}

	if err := writeJSONLAtomic(cfg.OutJSONL, results); err != nil {
		return nil, nil, fmt.Errorf("write JSONL %q: %w", cfg.OutJSONL, err)
	}
	if err := writeJSONAtomic(cfg.OutJSON, report); err != nil {
		return nil, nil, fmt.Errorf("write JSON %q: %w", cfg.OutJSON, err)
	}
	if err := writeJSONAtomic(cfg.OutCBOM, bom); err != nil {
		return nil, nil, fmt.Errorf("write CBOM %q: %w", cfg.OutCBOM, err)
	}
	return report, bom, nil
}

func runTargetPass(
	ctx context.Context,
	cfg scanConfig,
	deps scanDeps,
	targets []scanTarget,
	destIndices []int,
	ccadb *CCADBBundle,
	pools *StorePools,
	matcher *CDNMatcher,
	outcomes []targetOutcome,
) error {
	if len(targets) == 0 {
		return nil
	}
	workers := cfg.Workers
	if workers > len(targets) {
		workers = len(targets)
	}

	type job struct {
		destIdx int
		target  scanTarget
	}
	jobs := make(chan job, len(targets))
	for i, t := range targets {
		dest := i
		if destIndices != nil {
			dest = destIndices[i]
		}
		jobs <- job{destIdx: dest, target: t}
	}
	close(jobs)

	var (
		wg      sync.WaitGroup
		errOnce sync.Once
		firstEr error
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					errOnce.Do(func() { firstEr = ctx.Err() })
					return
				}
				out, err := scanOneTarget(ctx, cfg, deps, j.target, ccadb, pools, matcher)
				if err != nil {
					errOnce.Do(func() { firstEr = err })
					return
				}
				outcomes[j.destIdx] = out
			}
		}()
	}
	wg.Wait()
	return firstEr
}

func scanOneTarget(
	ctx context.Context,
	cfg scanConfig,
	deps scanDeps,
	target scanTarget,
	ccadb *CCADBBundle,
	pools *StorePools,
	matcher *CDNMatcher,
) (targetOutcome, error) {
	probeRes, err := deps.ProbeFn(ctx, ProbeConfig{
		TargetHost:     target.Domain,
		Port:           443,
		Timeout:        cfg.Timeout,
		ProbeSpacing:   cfg.Spacing,
		DisableSpacing: cfg.Spacing == 0,
		Fast:           cfg.Fast,
		UseIPv6:        cfg.UseIPv6,
		ALPN:           cfg.ALPN,
	})
	if err != nil {
		if ctx.Err() != nil {
			return targetOutcome{}, ctx.Err()
		}
		probeRes = &ProbeResult{
			Host:             target.Domain,
			Port:             443,
			PQCStatus:        StatusUnreachableControlFailed,
			DowngradeSurface: DowngradeUnknown,
			FastMode:         cfg.Fast,
			ProbeA:           ProbeAttempt{Name: "probe_a", Status: "FAILED", Error: err.Error()},
			ProbeB:           ProbeAttempt{Name: "probe_b", Status: "FAILED", Error: err.Error()},
			Anomalies:        []string{"PROBE_ERROR: " + err.Error()},
		}
	}
	if probeRes == nil {
		probeRes = &ProbeResult{
			Host:             target.Domain,
			Port:             443,
			PQCStatus:        StatusUnreachableControlFailed,
			DowngradeSurface: DowngradeUnknown,
			FastMode:         cfg.Fast,
		}
	}
	if probeRes.Host == "" {
		probeRes.Host = target.Domain
	}
	if probeRes.Port == 0 {
		probeRes.Port = 443
	}

	now := deps.NowFn().UTC()
	var pkiRes *PKIResult
	if len(probeRes.PeerCerts) > 0 && pools != nil {
		pkiRes, err = deps.PKIFn(ctx, probeRes.PeerCerts, PKIConfig{
			DNSName:        target.Domain,
			Cohort:         target.Cohort,
			TLSReachable:   probeRes.PQCStatus != StatusUnreachableControlFailed,
			TLS13Supported: probeTLS13Supported(probeRes),
			LegacyTLS12:    probeRes.LegacyTLS12,
			PQCStatus:      probeRes.PQCStatus,
			Pools:          pools,
			Bundle:         ccadb,
			AIAFetch:       cfg.AIAFetch,
			Timeout:        cfg.Timeout,
			Now:            now,
		})
		if err != nil {
			if ctx.Err() != nil {
				return targetOutcome{}, ctx.Err()
			}
			probeRes.Anomalies = append(probeRes.Anomalies, "PKI_ERROR: "+err.Error())
		}
	}

	var cdnRes *CDNResult
	if matcher != nil {
		if ip, parseErr := netip.ParseAddr(strings.TrimSpace(probeRes.PinnedIP)); parseErr == nil && ip.IsValid() {
			cdnRes, err = deps.CDNFn(ctx, CDNConfig{
				Domain:        target.Domain,
				PinnedIP:      ip,
				Port:          443,
				Matcher:       matcher,
				PeerCerts:     probeRes.PeerCerts,
				NoHTTP:        cfg.NoHTTP,
				RedactEdgePoP: cfg.RedactEdgePoP,
				Timeout:       cfg.Timeout,
			})
			if err != nil {
				if ctx.Err() != nil {
					return targetOutcome{}, ctx.Err()
				}
				probeRes.Anomalies = append(probeRes.Anomalies, "CDN_ERROR: "+err.Error())
			}
		}
	}

	return targetOutcome{
		record: ScanTargetRecord{
			Host:       target.Domain,
			Cohort:     target.Cohort,
			Port:       443,
			ScannedUTC: now.Format(time.RFC3339),
			Probe:      probeRes,
			PKI:        pkiRes,
			CDN:        cdnRes,
		},
		peerCerts: probeRes.PeerCerts,
	}, nil
}

func probeTLS13Supported(r *ProbeResult) bool {
	if r == nil {
		return false
	}
	return r.ProbeA.VersionCode == tls.VersionTLS13 ||
		r.ProbeB.VersionCode == tls.VersionTLS13 ||
		r.ProbeC.VersionCode == tls.VersionTLS13 ||
		r.NegotiatedTLS == "TLS 1.3"
}

func evalRetryTrigger(probe *ProbeResult, pki *PKIResult) (bool, string) {
	var reasons []string
	if probe != nil {
		switch probe.PQCStatus {
		case StatusUnreachableControlFailed:
			reasons = append(reasons, string(StatusUnreachableControlFailed))
		case StatusPQCMiddleboxOrMTUDrop:
			reasons = append(reasons, string(StatusPQCMiddleboxOrMTUDrop))
		}
	}
	if pki != nil && pki.P256AnyBlocked {
		reasons = append(reasons, string(VerdictBlockedP256CA))
	}
	if len(reasons) == 0 {
		return false, ""
	}
	return true, strings.Join(reasons, ",")
}

func waitWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func buildScanSummary(records []ScanTargetRecord) ScanSummary {
	out := ScanSummary{
		ByCohort: make(map[string]SplitCohortSummary),
	}
	for _, rec := range records {
		accumulateSummary(&out.Overall, rec)
		split := out.ByCohort[rec.Cohort]
		accumulateSummary(&split.Overall, rec)

		if rec.CDN == nil || rec.CDN.TerminationLayer != TerminationEdgeCDN {
			accumulateSummary(&out.NonCDNOrigin, rec)
			accumulateSummary(&split.NonCDNOrigin, rec)
		}
		out.ByCohort[rec.Cohort] = split
	}
	return out
}

func accumulateSummary(s *CohortSummary, rec ScanTargetRecord) {
	s.Total++
	if rec.RetryConfirmed {
		s.RetryConfirmedCount++
	}
	if rec.Probe != nil {
		if rec.Probe.PQCStatus == StatusUnreachableControlFailed {
			s.Unreachable++
		} else {
			s.Reachable++
		}
		switch rec.Probe.PQCStatus {
		case StatusPQCHybridPreferred:
			s.PQCHybridPreferred++
		case StatusPQCSupportedNotPreferred:
			s.PQCSupportedNotPreferred++
		case StatusPQCMiddleboxOrMTUDrop:
			s.PQCMiddleboxOrMTUDrop++
		case StatusClassicalTLS13Only:
			s.ClassicalTLS13Only++
		case StatusClassicalTLS12Only:
			s.ClassicalTLS12Only++
		}
		if rec.Probe.PQCStatus != StatusUnreachableControlFailed &&
			(rec.Probe.DowngradeSurface == DowngradeTLS12Accepted || rec.Probe.LegacyTLS12) {
			s.TLS12FallbackAccepted++
		}
	} else {
		s.Unreachable++
	}
	if rec.PKI != nil {
		if rec.PKI.Windows20270223 == VerdictBlockedP256CA {
			s.Windows20270223Blocked++
		}
		if rec.PKI.Chrome20270315 == VerdictBlockedP256CA {
			s.Chrome20270315Blocked++
		}
		if rec.PKI.Edge20270315 == VerdictBlockedP256CA {
			s.Edge20270315Blocked++
		}
		if rec.PKI.Firefox20270315 == VerdictBlockedP256CA {
			s.Firefox20270315Blocked++
		}
		if rec.PKI.Apple20270315 == VerdictBlockedP256CA {
			s.Apple20270315Blocked++
		}
		if rec.PKI.Windows20270223 == VerdictCrossSignMixedPaths ||
			rec.PKI.Chrome20270315 == VerdictCrossSignMixedPaths ||
			rec.PKI.Edge20270315 == VerdictCrossSignMixedPaths ||
			rec.PKI.Firefox20270315 == VerdictCrossSignMixedPaths ||
			rec.PKI.Apple20270315 == VerdictCrossSignMixedPaths {
			s.CrossSignSurvivesAny++
		}
		if rec.PKI.AppleJan15SigningViol {
			s.AppleJan15SigningViolation++
		}
		if rec.PKI.SC081Compliance == SC081ViolatesMustCap {
			s.SC081Violations++
		}
		if rec.PKI.CCASec34TLS13Status == CCANonCompliantNoTLS13 {
			s.CCASec34NonCompliant++
		}
	}
}

func loadTargetsCSV(path string) ([]scanTarget, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read targets CSV %q: %w", path, err)
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})))
	hdr, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("read targets CSV header %q: %w", path, err)
	}
	idx := make(map[string]int, len(hdr))
	for i, col := range hdr {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(col), utf8BOM)))
		if name != "" {
			if _, ok := idx[name]; !ok {
				idx[name] = i
			}
		}
	}
	domIdx, okDom := idx["domain"]
	if !okDom {
		return nil, fmt.Errorf("targets CSV %q missing required column %q", path, "domain")
	}
	cohortIdx, okCoh := idx["cohort"]
	if !okCoh {
		return nil, fmt.Errorf("targets CSV %q missing required column %q", path, "cohort")
	}

	seen := make(map[string]struct{})
	var targets []scanTarget
	for row := 2; ; row++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read targets CSV %q row %d: %w", path, row, err)
		}
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec[domIdx])), ".")
		cohort := strings.TrimSpace(rec[cohortIdx])
		if err := validateCheckDomain(domain); err != nil {
			return nil, fmt.Errorf("targets CSV %q row %d: %w", path, row, err)
		}
		if cohort == "" {
			return nil, fmt.Errorf("targets CSV %q row %d (%s): empty cohort", path, row, domain)
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		targets = append(targets, scanTarget{Domain: domain, Cohort: cohort})
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("targets CSV %q contains no target rows", path)
	}
	return targets, nil
}

type excludeRule struct {
	domain          string
	matchSubdomains bool
}

func loadExcludeRules(path string, explicit bool) ([]excludeRule, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read exclude file %q: %w", path, err)
	}
	text := strings.TrimPrefix(string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})), utf8BOM)
	var rules []excludeRule
	seen := make(map[excludeRule]struct{})
	for _, line := range strings.Split(text, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
		if clean == "" {
			continue
		}
		matchSub := strings.HasPrefix(clean, ".")
		dom := strings.TrimPrefix(clean, ".")
		if dom == "" {
			continue
		}
		r := excludeRule{domain: dom, matchSubdomains: matchSub}
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			rules = append(rules, r)
		}
	}
	return rules, nil
}

func isDomainExcluded(domain string, rules []excludeRule) bool {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	for _, rule := range rules {
		if norm == rule.domain {
			return true
		}
		if rule.matchSubdomains && strings.HasSuffix(norm, "."+rule.domain) {
			return true
		}
	}
	return false
}

func loadJSONFile[T any](path, kind string) (*T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s %q not found (run \"pqc-pki-obs sync-ccadb\" first): %w", kind, path, err)
		}
		return nil, fmt.Errorf("read %s %q: %w", kind, path, err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode %s %q: %w", kind, path, err)
	}
	return &out, nil
}

func writeJSONLAtomic(path string, records []ScanTargetRecord) error {
	var buf bytes.Buffer
	for _, rec := range records {
		line, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("marshal JSONL record %q: %w", rec.Host, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return writeBytesAtomic(path, buf.Bytes())
}
