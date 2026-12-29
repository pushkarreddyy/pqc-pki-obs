package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// P256ProgramVerdict classifies certificate chain trust under the 2027 P-256 CA distrust programs.
type P256ProgramVerdict string

const (
	VerdictUntrustedPrivatePKI P256ProgramVerdict = "UNTRUSTED_OR_PRIVATE_PKI"
	VerdictCleanNonP256CA      P256ProgramVerdict = "CLEAN_NON_P256_CA"
	VerdictCrossSignMixedPaths P256ProgramVerdict = "CROSS_SIGN_SURVIVES_MIXED_PATHS"
	VerdictBlockedP256CA       P256ProgramVerdict = "BLOCKED_P256_CA"
)

// SC081Compliance classifies certificate validity against CA/Browser Forum Ballot SC-081v3 tiers.
type SC081Compliance string

const (
	SC081NotApplicablePrivatePKI SC081Compliance = "NOT_APPLICABLE_PRIVATE_PKI"
	SC081CompliantWithTier       SC081Compliance = "COMPLIANT_WITH_ISSUANCE_TIER"
	SC081ExceedsShouldBuffer     SC081Compliance = "EXCEEDS_SHOULD_BUFFER"
	SC081ViolatesMustCap         SC081Compliance = "VIOLATES_MUST_CAP"
)

// LifecycleAgilityTier classifies operational renewal readiness for shorter SC-081v3 certificate lifetimes.
type LifecycleAgilityTier string

const (
	AgilityNotApplicablePrivatePKI LifecycleAgilityTier = "NOT_APPLICABLE_PRIVATE_PKI"
	AgilityReadyFor47D             LifecycleAgilityTier = "READY_FOR_47D"
	AgilityReadyFor100D            LifecycleAgilityTier = "READY_FOR_100D"
	AgilityManualRiskGT100D        LifecycleAgilityTier = "MANUAL_RISK_GT_100D"
)

// CCATLS13Status classifies India CCA Guideline §3.4 TLS 1.3 compliance for licensed CAs.
type CCATLS13Status string

const (
	CCANotApplicable       CCATLS13Status = "NOT_APPLICABLE"
	CCACompliantTLS13      CCATLS13Status = "COMPLIANT_TLS13"
	CCANonCompliantNoTLS13 CCATLS13Status = "NON_COMPLIANT_NO_TLS13"
	CCAUnknownUnreachable  CCATLS13Status = "UNKNOWN"
)

// LeafKeyInfo describes an inspected X.509 public key and its quantum-resistance posture.
type LeafKeyInfo struct {
	Algorithm   string `json:"algorithm"`
	Detail      string `json:"detail"` // "RSA-2048", "ECDSA-P256", "ECDSA-P384", "Ed25519", "ML-DSA-44", etc.
	Bits        int    `json:"bits"`
	IsPQC       bool   `json:"is_pqc"`
	QuantumRisk string `json:"quantum_risk"` // "SHOR_BROKEN" | "QUANTUM_RESISTANT" | "UNKNOWN"
}

// CACertInfo summarizes an intermediate or root CA certificate observed along verified chains.
type CACertInfo struct {
	SubjectCN  string `json:"subject_cn"`
	SHA256     string `json:"sha256"`
	SPKISHA256 string `json:"spki_sha256"`
	KeyType    string `json:"key_type"`
	IsP256     bool   `json:"is_p256"`
	Role       string `json:"role"` // "intermediate" | "root"
}

// StoreTrustDetail records wire-only vs full-pool verification and P-256 chain taint for one store view.
type StoreTrustDetail struct {
	Verdict               P256ProgramVerdict `json:"verdict"`
	WireTrusted           bool               `json:"wire_trusted"`
	FullTrusted           bool               `json:"full_trusted"`
	ServerChainIncomplete bool               `json:"server_chain_incomplete"`
	TotalValidChains      int                `json:"total_valid_chains"`
	UntaintedChains       int                `json:"untainted_chains"`
	TaintedChains         int                `json:"tainted_chains"`
	BlockedScope          string             `json:"blocked_scope,omitempty"` // "P256_ROOT_ONLY" | "P256_INTERMEDIATE" | "P256_ROOT_AND_INTERMEDIATE"
	VerifiedRootCN        string             `json:"verified_root_cn,omitempty"`
	VerifyError           string             `json:"verify_error,omitempty"`
}

// StorePools holds offline CCADB root pools and known intermediate CA certificates.
type StorePools struct {
	Chrome            *x509.CertPool
	Apple             *x509.CertPool
	Microsoft         *x509.CertPool
	Mozilla           *x509.CertPool
	IntermediatePool  *x509.CertPool
	IntermediateCerts []*x509.Certificate
}

// PKIConfig configures offline CCADB verification, optional AIA fetching, and compliance evaluation.
type PKIConfig struct {
	DNSName        string
	Cohort         string
	TLSReachable   bool
	TLS13Supported bool
	LegacyTLS12    bool
	PQCStatus      PQCStatus
	Pools          *StorePools
	Bundle         *CCADBBundle
	AIAFetch       bool
	Timeout        time.Duration
	Now            time.Time
	allowLoopback  bool // unexported test-only loopback opt-in
}

// PKIResult captures leaf metadata, multi-store 2027 P-256 verdicts, SC-081v3 compliance, and cohort advisories.
type PKIResult struct {
	LeafSHA256               string                      `json:"leaf_sha256"`
	LeafSerialHex            string                      `json:"leaf_serial_hex"`
	LeafSubject              string                      `json:"leaf_subject"`
	LeafIssuer               string                      `json:"leaf_issuer"`
	LeafKeyType              string                      `json:"leaf_key_type"`
	LeafKey                  LeafKeyInfo                 `json:"leaf_key"`
	LeafSigAlg               string                      `json:"leaf_sig_alg"`
	LeafEKUs                 []string                    `json:"leaf_ekus,omitempty"`
	LeafIsCA                 bool                        `json:"leaf_is_ca"`
	LeafP256Advisory         bool                        `json:"leaf_p256_advisory"`
	NotBeforeUTC             string                      `json:"not_before_utc"`
	NotAfterUTC              string                      `json:"not_after_utc"`
	HostnameMatch            bool                        `json:"hostname_match"`
	IsExpired                bool                        `json:"is_expired"`
	PubliclyTrusted          bool                        `json:"publicly_trusted"`
	ServerChainIncomplete    bool                        `json:"server_chain_incomplete"`
	WireCertCount            int                         `json:"wire_cert_count"`
	AIAFetchedURLs           []string                    `json:"aia_fetched_urls,omitempty"`
	AIAErrors                []string                    `json:"aia_errors,omitempty"`
	Windows20270223          P256ProgramVerdict          `json:"windows_2027_02_23"`
	Chrome20270315           P256ProgramVerdict          `json:"chrome_2027_03_15"`
	Edge20270315             P256ProgramVerdict          `json:"edge_2027_03_15"`
	Firefox20270315          P256ProgramVerdict          `json:"firefox_2027_03_15"`
	Apple20270315            P256ProgramVerdict          `json:"apple_2027_03_15"`
	AppleJan15SigningViol    bool                        `json:"apple_jan15_signing_violation"`
	P256AnyBlocked           bool                        `json:"p256_any_blocked"`
	StoreDetails             map[string]StoreTrustDetail `json:"store_details"`
	CACerts                  []CACertInfo                `json:"ca_certs,omitempty"`
	ValidityInclusiveSeconds int64                       `json:"validity_inclusive_seconds"`
	ValidityDays             float64                     `json:"validity_days"`
	ApplicableCapDays        int                         `json:"applicable_cap_days"`
	SC081Compliance          SC081Compliance             `json:"sc081_compliance"`
	LifecycleAgilityTier     LifecycleAgilityTier        `json:"lifecycle_agility_tier"`
	NearCutoffBackdateNote   string                      `json:"near_cutoff_backdate_note,omitempty"`
	CCASec34TLS13Status      CCATLS13Status              `json:"cca_sec34_tls13_status"`
	CertInAdvisoryNotes      []string                    `json:"certin_ciad_2026_0063_notes,omitempty"`
	Anomalies                []string                    `json:"anomalies,omitempty"`
}

const (
	indiaCCACohort        = "india_cca_licensed_cas"
	maxAIADepth           = 2
	maxAIAFetches         = 4
	maxAIARedirectHops    = 3
	maxAIABodyBytes       = 65536
	maxAIACertsPerPayload = 8
	defaultAIAReqTimeout  = 3 * time.Second
)

var (
	appleJan15Cutoff = time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	sc081Cutoff200   = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Cutoff100   = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Cutoff47    = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

// BuildStorePools constructs isolated offline X.509 root and intermediate pools from a CCADB bundle.
func BuildStorePools(bundle *CCADBBundle) (*StorePools, error) {
	if bundle == nil {
		return nil, errors.New("ccadb bundle is nil")
	}
	pools := &StorePools{
		Chrome: x509.NewCertPool(), Apple: x509.NewCertPool(),
		Microsoft: x509.NewCertPool(), Mozilla: x509.NewCertPool(),
		IntermediatePool: x509.NewCertPool(),
	}
	for _, st := range []struct {
		name    string
		entries []CCADBEntry
		pool    *x509.CertPool
	}{
		{"chrome_roots", bundle.ChromeRoots, pools.Chrome},
		{"apple_roots", bundle.AppleRoots, pools.Apple},
		{"microsoft_roots", bundle.MicrosoftRoots, pools.Microsoft},
		{"mozilla_roots", bundle.MozillaRoots, pools.Mozilla},
	} {
		for i, e := range st.entries {
			cert, err := decodeCCADBCert(e.PEM)
			if err != nil {
				return nil, fmt.Errorf("%s[%d] (%s): %w", st.name, i, e.SHA256, err)
			}
			st.pool.AddCert(cert)
		}
	}
	seen := make(map[[32]byte]struct{}, len(bundle.Intermediates))
	for i, e := range bundle.Intermediates {
		cert, err := decodeCCADBCert(e.PEM)
		if err != nil {
			return nil, fmt.Errorf("intermediates[%d] (%s): %w", i, e.SHA256, err)
		}
		if addCertUnique(pools.IntermediatePool, seen, cert) {
			pools.IntermediateCerts = append(pools.IntermediateCerts, cert)
		}
	}
	return pools, nil
}

func decodeCCADBCert(rawPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(rawPEM)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid or missing CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	return cert, nil
}

func addCertUnique(pool *x509.CertPool, seen map[[32]byte]struct{}, c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	sum := sha256.Sum256(c.Raw)
	if _, ok := seen[sum]; ok {
		return false
	}
	seen[sum] = struct{}{}
	pool.AddCert(c)
	return true
}

// InspectLeafKey classifies a certificate public key and its quantum risk profile.
func InspectLeafKey(pub any) LeafKeyInfo {
	unknown := LeafKeyInfo{Algorithm: "UNKNOWN", Detail: "UNKNOWN", QuantumRisk: "UNKNOWN"}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return unknown
		}
		bits := k.N.BitLen()
		return LeafKeyInfo{Algorithm: "RSA", Detail: fmt.Sprintf("RSA-%d", bits), Bits: bits, QuantumRisk: "SHOR_BROKEN"}
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return unknown
		}
		bits := k.Curve.Params().BitSize
		return LeafKeyInfo{Algorithm: "ECDSA", Detail: ecdsaDetailName(k.Curve, bits), Bits: bits, QuantumRisk: "SHOR_BROKEN"}
	case ed25519.PublicKey:
		if len(k) == 0 {
			return unknown
		}
		return LeafKeyInfo{Algorithm: "Ed25519", Detail: "Ed25519", Bits: len(k) * 8, QuantumRisk: "SHOR_BROKEN"}
	case *ecdh.PublicKey:
		if k == nil {
			return unknown
		}
		detail, bits := ecdhDetailAndBits(k)
		return LeafKeyInfo{Algorithm: "ECDH", Detail: detail, Bits: bits, QuantumRisk: "SHOR_BROKEN"}
	case *mldsa.PublicKey:
		if k == nil {
			return unknown
		}
		p := k.Parameters()
		return LeafKeyInfo{Algorithm: "ML-DSA", Detail: p.String(), Bits: p.PublicKeySize() * 8, IsPQC: true, QuantumRisk: "QUANTUM_RESISTANT"}
	default:
		return unknown
	}
}

func ecdsaDetailName(curve elliptic.Curve, bits int) string {
	switch curve {
	case elliptic.P256():
		return "ECDSA-P256"
	case elliptic.P384():
		return "ECDSA-P384"
	case elliptic.P521():
		return "ECDSA-P521"
	case elliptic.P224():
		return "ECDSA-P224"
	default:
		if name := curve.Params().Name; name != "" {
			return "ECDSA-" + strings.ReplaceAll(name, "P-", "P")
		}
		return fmt.Sprintf("ECDSA-P%d", bits)
	}
}

func ecdhDetailAndBits(k *ecdh.PublicKey) (string, int) {
	switch k.Curve() {
	case ecdh.X25519():
		return "ECDH-X25519", 256
	case ecdh.P256():
		return "ECDH-P256", 256
	case ecdh.P384():
		return "ECDH-P384", 384
	case ecdh.P521():
		return "ECDH-P521", 521
	default:
		return "ECDH-UNKNOWN", len(k.Bytes()) * 8
	}
}

// IsECDSAP256Cert reports whether c uses an ECDSA P-256 public key.
func IsECDSAP256Cert(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	ec, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && ec != nil && ec.Curve == elliptic.P256()
}

// ChainHasAnyP256CA reports whether any CA certificate in chain uses an ECDSA P-256 key, ignoring non-CA leaves.
func ChainHasAnyP256CA(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	if len(chain) == 1 {
		return chain[0] != nil && chain[0].IsCA && IsECDSAP256Cert(chain[0])
	}
	return slices.ContainsFunc(chain[1:], IsECDSAP256Cert)
}

// ChainHasP256RootOnly models Windows Feb 23 root-only removal where the root anchor itself uses ECDSA P-256.
func ChainHasP256RootOnly(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	if len(chain) == 1 {
		return chain[0] != nil && chain[0].IsCA && IsECDSAP256Cert(chain[0])
	}
	return IsECDSAP256Cert(chain[len(chain)-1])
}

// EvalSC081v3 evaluates certificate lifetime against CA/B Forum SC-081v3 inclusive-second caps and agility tiers.
func EvalSC081v3(notBefore, notAfter time.Time, publiclyTrusted bool) (SC081Compliance, LifecycleAgilityTier, int64, float64, int, string, []string) {
	nb := notBefore.UTC()
	must, should := sc081TierForNotBefore(nb)
	backdateNote := sc081NearCutoffNote(nb)
	span := (notAfter.Unix() - notBefore.Unix()) + 1
	days := float64(span) / 86400.0

	var anomalies []string
	inverted := notAfter.Before(notBefore)
	if inverted {
		if span >= 0 {
			span = -1
		}
		days = 0
		anomalies = append(anomalies, "INVERTED_CERT_VALIDITY")
	}
	if !publiclyTrusted {
		return SC081NotApplicablePrivatePKI, AgilityNotApplicablePrivatePKI, span, days, must, backdateNote, anomalies
	}
	if inverted {
		return SC081ViolatesMustCap, AgilityManualRiskGT100D, span, 0, must, backdateNote, anomalies
	}

	compliance := SC081CompliantWithTier
	if span > int64(must)*86400 {
		compliance = SC081ViolatesMustCap
	} else if span > int64(should)*86400 {
		compliance = SC081ExceedsShouldBuffer
	}

	agility := AgilityManualRiskGT100D
	if span <= 47*86400 {
		agility = AgilityReadyFor47D
	} else if span <= 100*86400 {
		agility = AgilityReadyFor100D
	}
	return compliance, agility, span, days, must, backdateNote, anomalies
}

func sc081TierForNotBefore(nb time.Time) (must, should int) {
	switch {
	case nb.Before(sc081Cutoff200):
		return 398, 397
	case nb.Before(sc081Cutoff100):
		return 200, 199
	case nb.Before(sc081Cutoff47):
		return 100, 99
	default:
		return 47, 46
	}
}

func sc081NearCutoffNote(nb time.Time) string {
	for _, c := range []struct {
		at      time.Time
		nextCap int
	}{
		{sc081Cutoff200, 200},
		{sc081Cutoff100, 100},
		{sc081Cutoff47, 47},
	} {
		if !nb.Before(c.at.Add(-48*time.Hour)) && nb.Before(c.at) {
			return fmt.Sprintf("notBefore (%s) is within 48h before SC-081v3 %s cutoff (%dd cap); potential near-cutoff backdating", nb.Format(time.RFC3339), c.at.Format("2006-01-02"), c.nextCap)
		}
	}
	return ""
}

// EvalCCASec34AndCertIn evaluates India CCA §3.4 TLS 1.3 compliance (strictly scoped) and CERT-In advisories.
func EvalCCASec34AndCertIn(cohort string, tlsReachable, tls13Supported, legacyTLS12, leafP256Advisory bool, pqcStatus PQCStatus) (CCATLS13Status, []string) {
	cca := CCANotApplicable
	if cohort == indiaCCACohort {
		switch {
		case !tlsReachable:
			cca = CCAUnknownUnreachable
		case tls13Supported:
			cca = CCACompliantTLS13
		default:
			cca = CCANonCompliantNoTLS13
		}
	}

	var notes []string
	if tlsReachable && (pqcStatus == StatusClassicalTLS13Only || pqcStatus == StatusClassicalTLS12Only || pqcStatus == StatusPQCMiddleboxOrMTUDrop) {
		notes = append(notes, "Advisory (CERT-In CIAD-2026-0063): evaluate hybrid ML-KEM (X25519MLKEM768) transition for post-quantum key exchange.")
	}
	if tlsReachable && legacyTLS12 {
		notes = append(notes, "Advisory (CERT-In CIAD-2026-0063): TLS 1.2 fallback active; prioritize TLS 1.3-only hardening.")
	}
	if leafP256Advisory {
		notes = append(notes, "Advisory: P-256 leaf key detected (unaffected by Mar 2027 CA distrust; migrate toward P-384/RSA-3072+).")
	}
	return cca, notes
}

// AnalyzePKI performs offline CCADB multi-store chain verification, optional bounded AIA rescue, and compliance scoring.
func AnalyzePKI(ctx context.Context, peerCerts []*x509.Certificate, cfg PKIConfig) (*PKIResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.DNSName) == "" {
		return nil, errors.New("DNSName is required")
	}
	if len(peerCerts) == 0 || peerCerts[0] == nil {
		return nil, errors.New("no leaf peer certificate provided")
	}
	if cfg.Pools == nil && cfg.Bundle == nil {
		return nil, errors.New("neither trust pools nor CCADB bundle provided")
	}
	pools, err := resolveStorePools(cfg)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	leaf := peerCerts[0]
	res := initPKIResult(leaf, peerCerts, cfg.DNSName, now)

	wirePool, _ := clonePoolWith(nil, peerCerts[1:])
	wireRes := verifyAllStores(leaf, cfg.DNSName, now, wirePool, pools)

	fullPool, fullSeen := clonePoolWith(pools.IntermediatePool, pools.IntermediateCerts, peerCerts[1:])
	fullRes := wireRes
	if !fullPool.Equal(wirePool) {
		fullRes = verifyAllStores(leaf, cfg.DNSName, now, fullPool, pools)
	}

	if cfg.AIAFetch && anyStoreVerifyFailed(fullRes) && len(leaf.IssuingCertificateURL) > 0 {
		fetched, aiaErrs, addedCAs := fetchAIAIntermediates(ctx, cfg, leaf.IssuingCertificateURL, fullPool, fullSeen)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res.AIAFetchedURLs = fetched
		res.AIAErrors = aiaErrs
		if addedCAs > 0 {
			fullRes = verifyAllStores(leaf, cfg.DNSName, now, fullPool, pools)
		}
	}

	populateStoreVerdicts(res, leaf, wireRes, fullRes)
	res.CACerts = collectCACerts(fullRes)

	scComp, agility, span, days, capDays, backdateNote, scAnom := EvalSC081v3(leaf.NotBefore, leaf.NotAfter, res.PubliclyTrusted)
	res.SC081Compliance, res.LifecycleAgilityTier = scComp, agility
	res.ValidityInclusiveSeconds, res.ValidityDays, res.ApplicableCapDays = span, days, capDays
	res.NearCutoffBackdateNote = backdateNote
	res.Anomalies = append(res.Anomalies, scAnom...)

	res.CCASec34TLS13Status, res.CertInAdvisoryNotes = EvalCCASec34AndCertIn(
		cfg.Cohort, cfg.TLSReachable, cfg.TLS13Supported, cfg.LegacyTLS12, res.LeafP256Advisory, cfg.PQCStatus,
	)
	return res, nil
}

func resolveStorePools(cfg PKIConfig) (*StorePools, error) {
	p := cfg.Pools
	if p == nil {
		var err error
		if p, err = BuildStorePools(cfg.Bundle); err != nil {
			return nil, err
		}
	}
	nonNil := func(cp *x509.CertPool) *x509.CertPool {
		if cp == nil {
			return x509.NewCertPool()
		}
		return cp
	}
	return &StorePools{
		Chrome: nonNil(p.Chrome), Apple: nonNil(p.Apple),
		Microsoft: nonNil(p.Microsoft), Mozilla: nonNil(p.Mozilla),
		IntermediatePool: p.IntermediatePool, IntermediateCerts: p.IntermediateCerts,
	}, nil
}

func initPKIResult(leaf *x509.Certificate, peerCerts []*x509.Certificate, dnsName string, now time.Time) *PKIResult {
	leafKey := InspectLeafKey(leaf.PublicKey)
	ekus, ekuAnom := inspectLeafEKUs(leaf)
	var serialHex string
	if leaf.SerialNumber != nil {
		serialHex = fmt.Sprintf("%X", leaf.SerialNumber)
	}
	res := &PKIResult{
		LeafSHA256:       fmt.Sprintf("%064X", sha256.Sum256(leaf.Raw)),
		LeafSerialHex:    serialHex,
		LeafSubject:      leaf.Subject.String(),
		LeafIssuer:       leaf.Issuer.String(),
		LeafKeyType:      leafKey.Detail,
		LeafKey:          leafKey,
		LeafSigAlg:       leaf.SignatureAlgorithm.String(),
		LeafEKUs:         ekus,
		LeafIsCA:         leaf.IsCA,
		LeafP256Advisory: IsECDSAP256Cert(leaf),
		NotBeforeUTC:     leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfterUTC:      leaf.NotAfter.UTC().Format(time.RFC3339),
		HostnameMatch:    leaf.VerifyHostname(dnsName) == nil,
		IsExpired:        now.After(leaf.NotAfter),
		WireCertCount:    len(peerCerts),
		StoreDetails:     make(map[string]StoreTrustDetail, 5),
	}
	if leaf.IsCA {
		res.Anomalies = append(res.Anomalies, "LEAF_IS_CA")
	}
	res.Anomalies = append(res.Anomalies, ekuAnom...)
	if isWeakSignatureAlg(leaf.SignatureAlgorithm) {
		res.Anomalies = append(res.Anomalies, "WEAK_SIGNATURE_ALGORITHM")
	}
	if rsaPub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && rsaPub != nil && rsaPub.N != nil && rsaPub.N.BitLen() < 2048 {
		res.Anomalies = append(res.Anomalies, "WEAK_RSA_UNDER_2048")
	}
	if now.Before(leaf.NotBefore) {
		res.Anomalies = append(res.Anomalies, "CERT_NOT_YET_VALID")
	}
	return res
}

func inspectLeafEKUs(leaf *x509.Certificate) ([]string, []string) {
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return nil, []string{"EMPTY_LEAF_EKU"}
	}
	ekus := make([]string, 0, len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage))
	hasServerOrAny := false
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			hasServerOrAny = true
		}
		ekus = append(ekus, u.String())
	}
	for _, oid := range leaf.UnknownExtKeyUsage {
		ekus = append(ekus, oid.String())
	}
	if !hasServerOrAny {
		return ekus, []string{"MISSING_SERVER_AUTH_EKU"}
	}
	return ekus, nil
}

func isWeakSignatureAlg(alg x509.SignatureAlgorithm) bool {
	return alg == x509.MD2WithRSA || alg == x509.MD5WithRSA || alg == x509.SHA1WithRSA ||
		alg == x509.DSAWithSHA1 || alg == x509.DSAWithSHA256 || alg == x509.ECDSAWithSHA1
}

func clonePoolWith(base *x509.CertPool, batches ...[]*x509.Certificate) (*x509.CertPool, map[[32]byte]struct{}) {
	pool := x509.NewCertPool()
	if base != nil {
		pool = base.Clone()
	}
	seen := make(map[[32]byte]struct{})
	for _, batch := range batches {
		for _, c := range batch {
			addCertUnique(pool, seen, c)
		}
	}
	return pool, seen
}

type storeVerifyOutcome struct {
	chains [][]*x509.Certificate
	err    error
}

type allStoreOutcomes struct {
	chrome, apple, microsoft, mozilla storeVerifyOutcome
}

func verifyAllStores(leaf *x509.Certificate, dnsName string, now time.Time, intermediates *x509.CertPool, pools *StorePools) allStoreOutcomes {
	verify := func(roots *x509.CertPool) storeVerifyOutcome {
		chains, err := leaf.Verify(x509.VerifyOptions{DNSName: dnsName, Intermediates: intermediates, Roots: roots, CurrentTime: now})
		return storeVerifyOutcome{chains: chains, err: err}
	}
	return allStoreOutcomes{
		chrome: verify(pools.Chrome), apple: verify(pools.Apple),
		microsoft: verify(pools.Microsoft), mozilla: verify(pools.Mozilla),
	}
}

func anyStoreVerifyFailed(out allStoreOutcomes) bool {
	return len(out.chrome.chains) == 0 || len(out.apple.chains) == 0 ||
		len(out.microsoft.chains) == 0 || len(out.mozilla.chains) == 0
}

func populateStoreVerdicts(res *PKIResult, leaf *x509.Certificate, wire, full allStoreOutcomes) {
	specs := []struct {
		key      string
		wire     storeVerifyOutcome
		full     storeVerifyOutcome
		taintFn  func([]*x509.Certificate) bool
		rootOnly bool
		target   *P256ProgramVerdict
	}{
		{"windows", wire.microsoft, full.microsoft, ChainHasP256RootOnly, true, &res.Windows20270223},
		{"chrome", wire.chrome, full.chrome, ChainHasAnyP256CA, false, &res.Chrome20270315},
		{"edge", wire.microsoft, full.microsoft, ChainHasAnyP256CA, false, &res.Edge20270315},
		{"firefox", wire.mozilla, full.mozilla, ChainHasAnyP256CA, false, &res.Firefox20270315},
		{"apple", wire.apple, full.apple, ChainHasAnyP256CA, false, &res.Apple20270315},
	}
	for _, s := range specs {
		d := evaluateStoreDetail(s.wire, s.full, s.taintFn, s.rootOnly)
		res.StoreDetails[s.key] = d
		*s.target = d.Verdict
		res.PubliclyTrusted = res.PubliclyTrusted || d.FullTrusted
		res.ServerChainIncomplete = res.ServerChainIncomplete || d.ServerChainIncomplete
		res.P256AnyBlocked = res.P256AnyBlocked || d.Verdict == VerdictBlockedP256CA
	}
	res.AppleJan15SigningViol = hasAppleJan15Violation(leaf, full.apple.chains)
}

func evaluateStoreDetail(wire, full storeVerifyOutcome, taintFn func([]*x509.Certificate) bool, rootOnly bool) StoreTrustDetail {
	detail := StoreTrustDetail{
		WireTrusted:           len(wire.chains) > 0,
		FullTrusted:           len(full.chains) > 0,
		ServerChainIncomplete: len(wire.chains) == 0 && len(full.chains) > 0,
		TotalValidChains:      len(full.chains),
	}
	if len(full.chains) == 0 {
		detail.Verdict = VerdictUntrustedPrivatePKI
		if full.err != nil {
			detail.VerifyError = full.err.Error()
		}
		return detail
	}

	var firstUntainted, firstTainted []*x509.Certificate
	var taintedChains [][]*x509.Certificate
	for _, c := range full.chains {
		if taintFn(c) {
			detail.TaintedChains++
			taintedChains = append(taintedChains, c)
			if firstTainted == nil {
				firstTainted = c
			}
		} else {
			detail.UntaintedChains++
			if firstUntainted == nil {
				firstUntainted = c
			}
		}
	}

	switch {
	case detail.TaintedChains == 0:
		detail.Verdict = VerdictCleanNonP256CA
	case detail.UntaintedChains > 0:
		detail.Verdict = VerdictCrossSignMixedPaths
	default:
		detail.Verdict = VerdictBlockedP256CA
	}
	if detail.TaintedChains > 0 {
		detail.BlockedScope = blockedScopeForChains(taintedChains, rootOnly)
	}
	chosen := firstUntainted
	if chosen == nil {
		chosen = firstTainted
	}
	if len(chosen) > 0 {
		detail.VerifiedRootCN = certDisplayCN(chosen[len(chosen)-1])
	}
	return detail
}

func blockedScopeForChains(taintedChains [][]*x509.Certificate, rootOnly bool) string {
	if rootOnly {
		return "P256_ROOT_ONLY"
	}
	var hasRoot, hasInt bool
	for _, c := range taintedChains {
		if len(c) == 0 {
			continue
		}
		if IsECDSAP256Cert(c[len(c)-1]) {
			hasRoot = true
		}
		if len(c) > 2 && slices.ContainsFunc(c[1:len(c)-1], IsECDSAP256Cert) {
			hasInt = true
		}
	}
	switch {
	case hasRoot && hasInt:
		return "P256_ROOT_AND_INTERMEDIATE"
	case hasRoot:
		return "P256_ROOT_ONLY"
	case hasInt:
		return "P256_INTERMEDIATE"
	default:
		return ""
	}
}

func hasAppleJan15Violation(leaf *x509.Certificate, appleChains [][]*x509.Certificate) bool {
	if len(appleChains) == 0 || leaf.NotBefore.Before(appleJan15Cutoff) {
		return false
	}
	return slices.ContainsFunc(appleChains, func(c []*x509.Certificate) bool {
		return len(c) > 1 && IsECDSAP256Cert(c[1])
	})
}

func collectCACerts(out allStoreOutcomes) []CACertInfo {
	type caRec struct {
		cert *x509.Certificate
		role string
	}
	seen := make(map[[32]byte]caRec)
	record := func(c *x509.Certificate, role string) {
		if c == nil {
			return
		}
		sum := sha256.Sum256(c.Raw)
		if prev, ok := seen[sum]; !ok || (prev.role != "root" && role == "root") {
			seen[sum] = caRec{cert: c, role: role}
		}
	}
	for _, chains := range [][][]*x509.Certificate{out.chrome.chains, out.apple.chains, out.microsoft.chains, out.mozilla.chains} {
		for _, chain := range chains {
			if len(chain) == 1 {
				if chain[0] != nil && chain[0].IsCA {
					record(chain[0], "root")
				}
				continue
			}
			for i := 1; i < len(chain); i++ {
				role := "intermediate"
				if i == len(chain)-1 {
					role = "root"
				}
				record(chain[i], role)
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	certs := make([]CACertInfo, 0, len(seen))
	for sum, rec := range seen {
		certs = append(certs, CACertInfo{
			SubjectCN:  certDisplayCN(rec.cert),
			SHA256:     fmt.Sprintf("%064X", sum),
			SPKISHA256: fmt.Sprintf("%064X", sha256.Sum256(rec.cert.RawSubjectPublicKeyInfo)),
			KeyType:    InspectLeafKey(rec.cert.PublicKey).Detail,
			IsP256:     IsECDSAP256Cert(rec.cert),
			Role:       rec.role,
		})
	}
	slices.SortFunc(certs, func(a, b CACertInfo) int { return strings.Compare(a.SHA256, b.SHA256) })
	return certs
}

func certDisplayCN(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" {
		return cn
	}
	return c.Subject.String()
}

type aiaQueueItem struct {
	rawURL string
	depth  int
	urlErr error
}

func fetchAIAIntermediates(ctx context.Context, cfg PKIConfig, rootURLs []string, fullPool *x509.CertPool, fullSeen map[[32]byte]struct{}) ([]string, []string, int) {
	reqTimeout := defaultAIAReqTimeout
	if cfg.Timeout > 0 && cfg.Timeout < reqTimeout {
		reqTimeout = cfg.Timeout
	}
	client := newAIAClient(cfg, reqTimeout)
	visited := make(map[string]struct{}, len(rootURLs))
	queue := make([]aiaQueueItem, 0, len(rootURLs))
	enqueue := func(urls []string, depth int) {
		for _, raw := range urls {
			key := strings.TrimSpace(raw)
			if key == "" {
				continue
			}
			norm, err := normalizeAIAURL(key)
			if err == nil {
				key = norm
			}
			if _, ok := visited[key]; ok {
				continue
			}
			visited[key] = struct{}{}
			queue = append(queue, aiaQueueItem{rawURL: key, depth: depth, urlErr: err})
		}
	}
	enqueue(rootURLs, 1)

	var fetchedURLs, aiaErrs []string
	fetches, addedCAs := 0, 0
	for len(queue) > 0 && fetches < maxAIAFetches {
		if ctx.Err() != nil {
			break
		}
		item := queue[0]
		queue = queue[1:]
		if item.urlErr != nil {
			aiaErrs = append(aiaErrs, fmt.Sprintf("%s: %v", item.rawURL, item.urlErr))
			continue
		}
		fetches++
		certs, err := fetchAIACerts(ctx, client, reqTimeout, item.rawURL)
		if err != nil {
			aiaErrs = append(aiaErrs, fmt.Sprintf("%s: %v", item.rawURL, err))
			continue
		}
		anyCA := false
		for _, c := range certs {
			if c == nil || !c.IsCA {
				continue
			}
			anyCA = true
			if addCertUnique(fullPool, fullSeen, c) {
				addedCAs++
			}
			if item.depth < maxAIADepth {
				enqueue(c.IssuingCertificateURL, item.depth+1)
			}
		}
		if !anyCA {
			aiaErrs = append(aiaErrs, fmt.Sprintf("%s: certificate(s) not marked IsCA", item.rawURL))
			continue
		}
		fetchedURLs = append(fetchedURLs, item.rawURL)
	}
	return fetchedURLs, aiaErrs, addedCAs
}

func (c PKIConfig) checkAIAAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if c.allowLoopback && addr.IsLoopback() {
		return nil
	}
	return ValidatePublicAddr(addr)
}

func newAIAClient(cfg PKIConfig, reqTimeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: reqTimeout,
		Control: func(_, addr string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(addr)
			if err != nil {
				return fmt.Errorf("%w: %v", errSSRFBlocked, err)
			}
			a, err := netip.ParseAddr(h)
			if err != nil {
				return fmt.Errorf("%w: %v", errSSRFBlocked, err)
			}
			return cfg.checkAIAAddr(a)
		},
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   reqTimeout,
			ResponseHeaderTimeout: reqTimeout,
			DisableKeepAlives:     true,
		},
		Timeout:       reqTimeout,
		CheckRedirect: aiaRedirectCheck,
	}
}

func normalizeAIAURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	if err := validateHTTPURL(u, "URL"); err != nil {
		return "", err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment, u.RawFragment = "", ""
	return u.String(), nil
}

func validateHTTPURL(u *url.URL, kind string) error {
	if u == nil {
		return fmt.Errorf("%s missing URL", kind)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("disallowed %s scheme %q", kind, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%s URL userinfo not permitted", kind)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%s URL host cannot be empty", kind)
	}
	return nil
}

func aiaRedirectCheck(req *http.Request, via []*http.Request) error {
	if len(via) > maxAIARedirectHops {
		return fmt.Errorf("exceeded %d redirect hops", maxAIARedirectHops)
	}
	if err := validateHTTPURL(req.URL, "redirect"); err != nil {
		return err
	}
	for _, prev := range via {
		if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing https->%s redirect downgrade to %s", req.URL.Scheme, req.URL)
		}
	}
	return nil
}

func fetchAIACerts(ctx context.Context, client *http.Client, reqTimeout time.Duration, rawURL string) ([]*x509.Certificate, error) {
	reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, resp.Status)
	}
	body, err := readLimitedBody(resp.Body, maxAIABodyBytes, rawURL)
	if err != nil {
		return nil, err
	}
	return parseAIACertPayload(body)
}

func parseAIACertPayload(body []byte) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(body)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		var certs []*x509.Certificate
		rest := trimmed
		for len(certs) < maxAIACertsPerPayload {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM certificate: %w", err)
			}
			certs = append(certs, c)
		}
		if len(certs) == 0 {
			return nil, errors.New("no CERTIFICATE PEM blocks found")
		}
		return certs, nil
	}
	certs, err := x509.ParseCertificates(body)
	if err != nil {
		return nil, fmt.Errorf("parse DER certificate(s): %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("no DER certificates found")
	}
	if len(certs) > maxAIACertsPerPayload {
		certs = certs[:maxAIACertsPerPayload]
	}
	return certs, nil
}
