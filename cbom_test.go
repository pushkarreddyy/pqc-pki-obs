package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var uuidV4URNPattern = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func makeCBOMTestCertPair(t *testing.T) (leaf *x509.Certificate, ca *x509.Certificate) {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("GenerateKey(RSA-4096): %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}

	nb := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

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
		Subject:               pkix.Name{Organization: []string{"CBOM Test CA"}, CommonName: "CBOM Test RSA4096 Root"},
		NotBefore:             nb.Add(-365 * 24 * time.Hour),
		NotAfter:              na.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}

	leafTmpl := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{CommonName: "cbom.example.test"},
		DNSNames:              []string{"cbom.example.test"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate(leaf): %v", err)
	}
	return leaf, ca
}

func sha256HexLower(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func assertAllCBOMRefsResolve(t *testing.T, bom *CycloneDXBOM) map[string]CBOMComponent {
	t.Helper()

	byRef := make(map[string]CBOMComponent, len(bom.Components))
	for _, comp := range bom.Components {
		if comp.BOMRef == "" {
			t.Fatalf("component %q has empty bom-ref", comp.Name)
		}
		if prev, dup := byRef[comp.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %q (%q and %q)", comp.BOMRef, prev.Name, comp.Name)
		}
		byRef[comp.BOMRef] = comp
	}

	checkRef := func(contextLabel, ref string) {
		if _, ok := byRef[ref]; !ok {
			t.Fatalf("%s references unknown bom-ref %q", contextLabel, ref)
		}
	}

	for _, comp := range bom.Components {
		if comp.CryptoProperties == nil {
			continue
		}
		cp := comp.CryptoProperties
		if cp.CertificateProperties != nil {
			for _, asset := range cp.CertificateProperties.RelatedCryptographicAssets {
				checkRef(comp.BOMRef+".certificateProperties.relatedCryptographicAssets", asset.Ref)
			}
		}
		if cp.RelatedCryptoMaterialProps != nil {
			for _, asset := range cp.RelatedCryptoMaterialProps.RelatedCryptographicAssets {
				checkRef(comp.BOMRef+".relatedCryptoMaterialProperties.relatedCryptographicAssets", asset.Ref)
			}
		}
		if cp.ProtocolProperties != nil {
			for _, asset := range cp.ProtocolProperties.RelatedCryptographicAssets {
				checkRef(comp.BOMRef+".protocolProperties.relatedCryptographicAssets", asset.Ref)
			}
			for _, cs := range cp.ProtocolProperties.CipherSuites {
				for _, algRef := range cs.Algorithms {
					checkRef(comp.BOMRef+".cipherSuites["+cs.Name+"].algorithms", algRef)
				}
			}
		}
	}

	for _, dep := range bom.Dependencies {
		checkRef("dependencies.ref", dep.Ref)
		for _, target := range dep.DependsOn {
			checkRef("dependencies["+dep.Ref+"].dependsOn", target)
		}
	}

	return byRef
}

func TestNewUUIDv4URN(t *testing.T) {
	t.Parallel()

	seen := make(map[string]struct{}, 16)
	for i := range 16 {
		urn, err := NewUUIDv4URN()
		if err != nil {
			t.Fatalf("NewUUIDv4URN()[%d] failed: %v", i, err)
		}
		if !uuidV4URNPattern.MatchString(urn) {
			t.Fatalf("NewUUIDv4URN()[%d] = %q does not match RFC 4122 UUIDv4 URN regex", i, urn)
		}
		if _, dup := seen[urn]; dup {
			t.Fatalf("NewUUIDv4URN() produced duplicate URN %q", urn)
		}
		seen[urn] = struct{}{}
	}
}

func TestGenerateCBOM_SchemaAndPQCIntegrity(t *testing.T) {
	t.Parallel()

	leaf, ca := makeCBOMTestCertPair(t)
	probeRes := &ProbeResult{
		Host:               "cbom.example.test",
		Port:               443,
		PinnedIP:           "203.0.113.10",
		IPFamily:           "ipv4",
		HasIPv6:            false,
		PQCStatus:          StatusPQCHybridPreferred,
		DowngradeSurface:   DowngradeTLS13Enforced,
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
			CurveID:     uint16(tls.X25519),
			CurveHex:    "0x001d",
			CurveName:   "X25519",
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
		PeerCerts: []*x509.Certificate{leaf, ca},
	}
	pkiRes := &PKIResult{
		LeafSHA256:           sha256HexLower(leaf.Raw),
		LeafKeyType:          "ECDSA-P256",
		LeafKey:              InspectLeafKey(leaf.PublicKey),
		LeafSigAlg:           leaf.SignatureAlgorithm.String(),
		PubliclyTrusted:      true,
		Windows20270223:      VerdictCleanNonP256CA,
		Chrome20270315:       VerdictCleanNonP256CA,
		Edge20270315:         VerdictCleanNonP256CA,
		Firefox20270315:      VerdictCleanNonP256CA,
		Apple20270315:        VerdictCleanNonP256CA,
		SC081Compliance:      SC081CompliantWithTier,
		LifecycleAgilityTier: AgilityReadyFor100D,
		CCASec34TLS13Status:  CCANotApplicable,
	}
	cdnRes := &CDNResult{
		TerminationLayer:    TerminationEdgeCDN,
		OriginPQCVisibility: VisibilityMaskedByCDNEdge,
		AttributedProvider:  "cloudflare",
		MatchedCIDR:         "104.16.0.0/12",
	}

	ts := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	bom, err := GenerateCBOM([]CBOMTargetInput{
		{
			Host:      "cbom.example.test",
			Port:      443,
			Probe:     probeRes,
			PKI:       pkiRes,
			CDN:       cdnRes,
			PeerCerts: []*x509.Certificate{leaf, ca},
		},
	}, CBOMOptions{
		ToolVersion: "0.1.0-test",
		Timestamp:   ts,
	})
	if err != nil {
		t.Fatalf("GenerateCBOM failed: %v", err)
	}

	if bom.Schema != "https://cyclonedx.org/schema/bom-1.7.schema.json" {
		t.Fatalf("$schema = %q, want CycloneDX 1.7 schema URL", bom.Schema)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if bom.SpecVersion != "1.7" {
		t.Fatalf("specVersion = %q, want 1.7", bom.SpecVersion)
	}
	if bom.Version != 1 {
		t.Fatalf("version = %d, want 1", bom.Version)
	}
	if !uuidV4URNPattern.MatchString(bom.SerialNumber) {
		t.Fatalf("SerialNumber = %q, want valid UUIDv4 URN", bom.SerialNumber)
	}
	if len(bom.Metadata.Tools.Components) == 0 {
		t.Fatalf("metadata.tools.components is empty")
	}

	rawJSON, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent failed: %v", err)
	}
	jsonText := string(rawJSON)
	deprecated16 := []string{
		`"subjectPublicKeyRef"`,
		`"signatureAlgorithmRef"`,
		`"algorithmRef"`,
		`"cryptoRefArray"`,
		`"certificateExtension"`,
		`"curve":`,
	}
	for _, badKey := range deprecated16 {
		if strings.Contains(jsonText, badKey) {
			t.Fatalf("marshaled CBOM contains deprecated CycloneDX 1.6 key %s", badKey)
		}
	}

	byRef := assertAllCBOMRefsResolve(t, bom)

	// Verify certificate fingerprints: hashes[0] == sha256(Raw), certificateProperties.fingerprint == sha256(RawTBSCertificate).
	expectedCerts := map[string]*x509.Certificate{
		sha256HexLower(leaf.Raw): leaf,
		sha256HexLower(ca.Raw):   ca,
	}
	foundCerts := make(map[string]bool, 2)
	for _, comp := range bom.Components {
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != "certificate" {
			continue
		}
		if len(comp.Hashes) == 0 {
			t.Fatalf("certificate component %q missing hashes", comp.BOMRef)
		}
		rawHash := strings.ToLower(comp.Hashes[0].Content)
		cert, ok := expectedCerts[rawHash]
		if !ok {
			continue
		}
		foundCerts[rawHash] = true
		if comp.Hashes[0].Alg != "SHA-256" {
			t.Fatalf("certificate %q hash alg = %q, want SHA-256", comp.BOMRef, comp.Hashes[0].Alg)
		}
		cp := comp.CryptoProperties.CertificateProperties
		if cp == nil || cp.Fingerprint == nil {
			t.Fatalf("certificate %q missing certificateProperties.fingerprint", comp.BOMRef)
		}
		wantTBS := sha256HexLower(cert.RawTBSCertificate)
		if wantTBS == rawHash {
			t.Fatalf("test cert TBS hash unexpectedly equals Raw hash")
		}
		if cp.Fingerprint.Alg != "SHA-256" || !strings.EqualFold(cp.Fingerprint.Content, wantTBS) {
			t.Fatalf("certificate %q TBS fingerprint = (%s:%s), want (SHA-256:%s)", comp.BOMRef, cp.Fingerprint.Alg, cp.Fingerprint.Content, wantTBS)
		}
		if len(cp.RelatedCryptographicAssets) == 0 {
			t.Fatalf("certificate %q has empty relatedCryptographicAssets", comp.BOMRef)
		}
	}
	if len(foundCerts) != 2 {
		t.Fatalf("found %d/%d expected certificate components", len(foundCerts), len(expectedCerts))
	}

	// Verify CycloneDX 1.7 algorithmFamily and ellipticCurve enum conformance across all algorithm components.
	// Note: bare "RSA" is NOT in CycloneDX 1.7 algorithmFamiliesEnum (RSASSA-PKCS1 / RSASSA-PSS / RSAES-* only).
	validFamilies := map[string]bool{
		"": true, "AES": true, "ChaCha20": true, "SHA-1": true, "SHA-2": true, "SHA-3": true,
		"HMAC": true, "HKDF": true, "PBKDF2": true, "RSASSA-PKCS1": true, "RSASSA-PSS": true,
		"RSAES-OAEP": true, "RSAES-PKCS1": true, "DSA": true, "ECDSA": true, "EdDSA": true,
		"ECDH": true, "ML-KEM": true, "ML-DSA": true, "SLH-DSA": true,
	}
	validCurves := map[string]bool{
		"": true, "nist/P-224": true, "nist/P-256": true, "nist/P-384": true, "nist/P-521": true,
		"secg/secp256r1": true, "secg/secp384r1": true, "secg/secp521r1": true, "secg/secp256k1": true,
		"other/Curve25519": true, "other/Ed25519": true, "other/Curve448": true, "other/Ed448": true,
	}

	var combinerRef string
	var hasTLSGroupHybrid bool
	for _, comp := range bom.Components {
		if comp.CryptoProperties == nil {
			continue
		}
		if comp.CryptoProperties.AssetType == "algorithm" && comp.CryptoProperties.AlgorithmProperties != nil {
			ap := comp.CryptoProperties.AlgorithmProperties
			if !validFamilies[ap.AlgorithmFamily] {
				t.Fatalf("algorithm %q uses non-1.7 algorithmFamily %q", comp.BOMRef, ap.AlgorithmFamily)
			}
			if !validCurves[ap.EllipticCurve] {
				t.Fatalf("algorithm %q uses non-1.7 ellipticCurve %q", comp.BOMRef, ap.EllipticCurve)
			}
			if strings.Contains(comp.Name, "X25519MLKEM768") || strings.Contains(comp.BOMRef, "X25519MLKEM768") {
				combinerRef = comp.BOMRef
				if ap.NISTQuantumSecurityLevel != 3 {
					t.Fatalf("X25519MLKEM768 NISTQuantumSecurityLevel = %d, want 3", ap.NISTQuantumSecurityLevel)
				}
			}
		}
		if comp.CryptoProperties.AssetType == "protocol" && comp.CryptoProperties.ProtocolProperties != nil {
			for _, cs := range comp.CryptoProperties.ProtocolProperties.CipherSuites {
				if slices.Contains(cs.TLSGroups, "X25519MLKEM768") {
					hasTLSGroupHybrid = true
				}
			}
		}
	}
	if !hasTLSGroupHybrid {
		t.Fatalf("protocol cipherSuites missing X25519MLKEM768 in tlsGroups")
	}
	if combinerRef == "" {
		t.Fatalf("missing X25519MLKEM768 algorithm component")
	}

	// Verify combiner dependency links cleanly to ML-KEM-768 (level 3) and X25519 (ECDH, other/Curve25519, level 0).
	var depTargets []string
	for _, d := range bom.Dependencies {
		if d.Ref == combinerRef {
			depTargets = d.DependsOn
			break
		}
	}
	if len(depTargets) < 2 {
		t.Fatalf("X25519MLKEM768 dependency targets = %v, want ML-KEM-768 and X25519", depTargets)
	}
	var sawMLKEM768, sawX25519 bool
	for _, targetRef := range depTargets {
		depComp := byRef[targetRef]
		ap := depComp.CryptoProperties.AlgorithmProperties
		if ap == nil {
			continue
		}
		if ap.AlgorithmFamily == "ML-KEM" && ap.NISTQuantumSecurityLevel == 3 &&
			(strings.Contains(depComp.Name, "768") || ap.ParameterSetIdentifier == "768") {
			sawMLKEM768 = true
		}
		if ap.AlgorithmFamily == "ECDH" && ap.EllipticCurve == "other/Curve25519" && ap.NISTQuantumSecurityLevel == 0 {
			sawX25519 = true
		}
	}
	if !sawMLKEM768 || !sawX25519 {
		t.Fatalf("X25519MLKEM768 dependencies = %v, want ML-KEM-768 (level 3) and X25519 (ECDH, other/Curve25519, level 0)", depTargets)
	}
}

func TestGenerateCBOM_MultiHostDeduplicationAndUnreachable(t *testing.T) {
	t.Parallel()

	leaf, ca := makeCBOMTestCertPair(t)
	makeHybridProbe := func(host string) *ProbeResult {
		return &ProbeResult{
			Host:               host,
			Port:               443,
			PinnedIP:           "203.0.113.10",
			IPFamily:           "ipv4",
			PQCStatus:          StatusPQCHybridPreferred,
			DowngradeSurface:   DowngradeTLS13Enforced,
			NegotiatedTLS:      "TLS 1.3",
			CipherSuite:        "TLS_AES_128_GCM_SHA256",
			NegotiatedCurve:    "X25519MLKEM768",
			NegotiatedCurveHex: "0x11ec",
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
			PeerCerts: []*x509.Certificate{leaf, ca},
		}
	}

	targets := []CBOMTargetInput{
		{
			Host:      "alpha.example.test",
			Port:      443,
			Probe:     makeHybridProbe("alpha.example.test"),
			PeerCerts: []*x509.Certificate{leaf, ca},
		},
		{
			Host:      "beta.example.test",
			Port:      443,
			Probe:     makeHybridProbe("beta.example.test"),
			PeerCerts: []*x509.Certificate{leaf, ca},
		},
		{
			Host: "down.example.test",
			Port: 443,
			Probe: &ProbeResult{
				Host:             "down.example.test",
				Port:             443,
				PQCStatus:        StatusUnreachableControlFailed,
				DowngradeSurface: DowngradeUnknown,
				ProbeA:           ProbeAttempt{Name: "probe_a", Status: "FAILED", Error: "connection refused"},
				ProbeB:           ProbeAttempt{Name: "probe_b", Status: "FAILED", Error: "connection refused"},
			},
			PKI:       nil,
			PeerCerts: nil,
		},
	}

	opts := CBOMOptions{
		ToolVersion:  "0.1.0-test",
		SerialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
		Timestamp:    time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC),
	}

	bom1, err := GenerateCBOM(targets, opts)
	if err != nil {
		t.Fatalf("GenerateCBOM(run1) failed: %v", err)
	}
	assertAllCBOMRefsResolve(t, bom1)

	// Verify shared leaf/CA certificate appears once despite two hosts sharing them.
	leafHash := sha256HexLower(leaf.Raw)
	leafCertMatches := 0
	var foundDownWithProp bool
	for _, comp := range bom1.Components {
		if comp.CryptoProperties != nil && comp.CryptoProperties.AssetType == "certificate" && len(comp.Hashes) > 0 {
			if strings.EqualFold(comp.Hashes[0].Content, leafHash) {
				leafCertMatches++
			}
		}
		if strings.Contains(comp.Name, "down.example.test") || strings.Contains(comp.BOMRef, "down.example.test") {
			for _, prop := range comp.Properties {
				if prop.Name == "pqc-pki-obs:pqc_kex_status" && prop.Value == string(StatusUnreachableControlFailed) {
					foundDownWithProp = true
				}
			}
		}
	}
	if leafCertMatches != 1 {
		t.Fatalf("shared leaf certificate count = %d, want deduplicated 1", leafCertMatches)
	}
	if !foundDownWithProp {
		t.Fatalf("missing unreachable target component with property pqc-pki-obs:pqc_kex_status=%s", StatusUnreachableControlFailed)
	}

	// Verify deterministic byte-identical JSON output across invocations with fixed SerialNumber & Timestamp.
	bom2, err := GenerateCBOM(targets, opts)
	if err != nil {
		t.Fatalf("GenerateCBOM(run2) failed: %v", err)
	}
	j1, err := json.MarshalIndent(bom1, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent(bom1): %v", err)
	}
	j2, err := json.MarshalIndent(bom2, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent(bom2): %v", err)
	}
	if !bytes.Equal(j1, j2) {
		t.Fatalf("GenerateCBOM JSON output is not deterministic across identical runs")
	}
}

func TestGenerateCBOM_RSA2048AndTLS12CipherSuites(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey(RSA-2048): %v", err)
	}
	nb := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	rsaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "rsa.example.test"},
		DNSNames:              []string{"rsa.example.test"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, rsaTmpl, rsaTmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatalf("CreateCertificate(RSA-2048): %v", err)
	}
	rsaLeaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate(RSA-2048): %v", err)
	}

	probeRes := &ProbeResult{
		Host:               "rsa.example.test",
		Port:               443,
		PinnedIP:           "198.51.100.42",
		IPFamily:           "ipv4",
		PQCStatus:          StatusClassicalTLS13Only,
		DowngradeSurface:   DowngradeTLS12Accepted,
		NegotiatedTLS:      "TLS 1.3",
		CipherSuite:        "TLS_AES_256_GCM_SHA384",
		NegotiatedCurve:    "X25519",
		NegotiatedCurveHex: "0x001d",
		ProbeA: ProbeAttempt{
			Name:        "probe_a",
			Status:      "OK",
			TLSVersion:  "TLS 1.3",
			VersionCode: tls.VersionTLS13,
			CipherSuite: "TLS_AES_256_GCM_SHA384",
			CurveID:     uint16(tls.X25519),
			CurveHex:    "0x001d",
			CurveName:   "X25519",
		},
		ProbeB: ProbeAttempt{
			Name:        "probe_b",
			Status:      "OK",
			TLSVersion:  "TLS 1.3",
			VersionCode: tls.VersionTLS13,
			CipherSuite: "TLS_AES_256_GCM_SHA384",
			CurveID:     uint16(tls.X25519),
			CurveHex:    "0x001d",
			CurveName:   "X25519",
		},
		ProbeD: ProbeAttempt{
			Name:        "probe_d",
			Status:      "OK",
			TLSVersion:  "TLS 1.2",
			VersionCode: tls.VersionTLS12,
			CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			CurveID:     uint16(tls.CurveP256),
			CurveHex:    "0x0017",
			CurveName:   "CurveP256",
		},
		PeerCerts: []*x509.Certificate{rsaLeaf},
	}

	bom, err := GenerateCBOM([]CBOMTargetInput{
		{
			Host:      "rsa.example.test",
			Port:      443,
			Probe:     probeRes,
			PeerCerts: []*x509.Certificate{rsaLeaf},
		},
	}, CBOMOptions{
		ToolVersion:  "0.1.0-test",
		SerialNumber: "urn:uuid:22222222-3333-4444-8555-666666666666",
		Timestamp:    time.Date(2026, 12, 29, 16, 15, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("GenerateCBOM(RSA-2048 + TLS1.2) failed: %v", err)
	}
	assertAllCBOMRefsResolve(t, bom)

	var sawRSAPKCS1, sawAES256, sawSHA384, sawTLS12Suite bool
	for _, comp := range bom.Components {
		if comp.CryptoProperties == nil {
			continue
		}
		if ap := comp.CryptoProperties.AlgorithmProperties; ap != nil {
			if ap.AlgorithmFamily == "RSA" {
				t.Fatalf("algorithm %q illegally emitted bare AlgorithmFamily \"RSA\"", comp.BOMRef)
			}
			if ap.AlgorithmFamily == "RSASSA-PKCS1" {
				sawRSAPKCS1 = true
			}
			if comp.Name == "AES-256-GCM" && ap.NISTQuantumSecurityLevel == 5 {
				sawAES256 = true
			}
			if comp.Name == "SHA-384" && ap.NISTQuantumSecurityLevel == 4 {
				sawSHA384 = true
			}
		}
		if pp := comp.CryptoProperties.ProtocolProperties; pp != nil {
			for _, cs := range pp.CipherSuites {
				if cs.Name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" && pp.Version == "1.2" {
					sawTLS12Suite = true
				}
			}
		}
	}
	if !sawRSAPKCS1 || !sawAES256 || !sawSHA384 || !sawTLS12Suite {
		t.Fatalf("missing expected RSA/TLS1.2 CBOM components: rsa=%v aes256=%v sha384=%v tls12=%v",
			sawRSAPKCS1, sawAES256, sawSHA384, sawTLS12Suite)
	}

	// Verify dual-stack (ipv4 + ipv6) produces distinct bom-refs without corrupting dependencies,
	// while duplicate identical (host, port, ip_family) is cleanly deduplicated.
	ipv6Probe := *probeRes
	ipv6Probe.IPFamily = "ipv6"
	ipv6Probe.PinnedIP = "2001:db8::42"
	bomDual, err := GenerateCBOM([]CBOMTargetInput{
		{Host: "rsa.example.test", Port: 443, Probe: probeRes, PeerCerts: []*x509.Certificate{rsaLeaf}},
		{Host: "rsa.example.test", Port: 443, Probe: probeRes, PeerCerts: []*x509.Certificate{rsaLeaf}}, // exact dup
		{Host: "rsa.example.test", Port: 443, Probe: &ipv6Probe, PeerCerts: []*x509.Certificate{rsaLeaf}},
	}, CBOMOptions{ToolVersion: "0.1.0-test", Timestamp: time.Date(2026, 12, 29, 16, 15, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("GenerateCBOM(dual-stack) failed: %v", err)
	}
	assertAllCBOMRefsResolve(t, bomDual)
	protoPrimary := 0
	for _, comp := range bomDual.Components {
		if comp.CryptoProperties != nil && comp.CryptoProperties.AssetType == "protocol" && !strings.Contains(comp.Name, "tls1.2-fallback") {
			protoPrimary++
		}
	}
	if protoPrimary != 2 {
		t.Fatalf("dual-stack primary protocol count = %d, want 2 (1 ipv4 deduped + 1 ipv6)", protoPrimary)
	}
}
