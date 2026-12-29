package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cdxSchemaURL = "https://cyclonedx.org/schema/bom-1.7.schema.json"
	cdxBOMFormat = "CycloneDX"
	cdxSpecVer   = "1.7"
)

// CBOMTargetInput aggregates probe, PKI, CDN, and certificate observations for one scanned endpoint.
type CBOMTargetInput struct {
	Host      string
	Port      uint16
	Probe     *ProbeResult
	PKI       *PKIResult
	CDN       *CDNResult
	PeerCerts []*x509.Certificate
}

// CBOMOptions configures CycloneDX 1.7 BOM metadata overrides.
type CBOMOptions struct {
	ToolVersion  string
	SerialNumber string    // optional override; generated via NewUUIDv4URN if empty
	Timestamp    time.Time // optional override; time.Now().UTC() if zero
}

// CBOMToolComponent describes a tool entry in CycloneDX 1.7 metadata.tools.components.
type CBOMToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CBOMTools holds CycloneDX 1.7 metadata tool components.
type CBOMTools struct {
	Components []CBOMToolComponent `json:"components"`
}

// CBOMMetadata holds CycloneDX 1.7 BOM-level timestamp and tool metadata.
type CBOMMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     CBOMTools `json:"tools"`
}

// CBOMHash represents a cryptographic hash or fingerprint entry.
type CBOMHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// CBOMProperty stores an auxiliary name/value observation property on a component.
type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CBOMAssetRef links a cryptographic asset to a related component bom-ref.
type CBOMAssetRef struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

// CBOMCipherSuite models a negotiated TLS cipher suite and its component algorithms and groups.
type CBOMCipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
	TLSGroups   []string `json:"tlsGroups,omitempty"`
}

// CBOMProtocolProps models TLS protocol cryptographic properties.
type CBOMProtocolProps struct {
	Type                       string            `json:"type"`
	Version                    string            `json:"version,omitempty"`
	CipherSuites               []CBOMCipherSuite `json:"cipherSuites,omitempty"`
	RelatedCryptographicAssets []CBOMAssetRef    `json:"relatedCryptographicAssets,omitempty"`
}

// CBOMAlgoProps models cryptographic algorithm primitive, family, curve, and security levels.
type CBOMAlgoProps struct {
	Primitive                string `json:"primitive"`
	AlgorithmFamily          string `json:"algorithmFamily,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string `json:"ellipticCurve,omitempty"`
	Mode                     string `json:"mode,omitempty"`
	ClassicalSecurityLevel   int    `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"` // always emit 0..6 explicitly!
}

// CBOMCertProps models X.509 certificate properties and TBS fingerprint.
type CBOMCertProps struct {
	SerialNumber               string         `json:"serialNumber,omitempty"`
	SubjectName                string         `json:"subjectName,omitempty"`
	IssuerName                 string         `json:"issuerName,omitempty"`
	NotValidBefore             string         `json:"notValidBefore,omitempty"`
	NotValidAfter              string         `json:"notValidAfter,omitempty"`
	CertificateFormat          string         `json:"certificateFormat,omitempty"`
	CertificateFileExtension   string         `json:"certificateFileExtension,omitempty"`
	Fingerprint                *CBOMHash      `json:"fingerprint,omitempty"`
	RelatedCryptographicAssets []CBOMAssetRef `json:"relatedCryptographicAssets,omitempty"`
}

// CBOMMaterialProps models related cryptographic material such as SPKI public keys.
type CBOMMaterialProps struct {
	Type                       string         `json:"type"`
	State                      string         `json:"state,omitempty"`
	Size                       int            `json:"size,omitempty"`
	Format                     string         `json:"format,omitempty"`
	Fingerprint                *CBOMHash      `json:"fingerprint,omitempty"`
	RelatedCryptographicAssets []CBOMAssetRef `json:"relatedCryptographicAssets,omitempty"`
}

// CBOMCryptoProperties wraps CycloneDX 1.7 cryptoProperties for one cryptographic asset.
type CBOMCryptoProperties struct {
	AssetType                  string             `json:"assetType"`
	AlgorithmProperties        *CBOMAlgoProps     `json:"algorithmProperties,omitempty"`
	CertificateProperties      *CBOMCertProps     `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProps *CBOMMaterialProps `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties         *CBOMProtocolProps `json:"protocolProperties,omitempty"`
	OID                        string             `json:"oid,omitempty"`
}

// CBOMComponent represents a CycloneDX 1.7 cryptographic-asset component.
type CBOMComponent struct {
	BOMRef           string                `json:"bom-ref"`
	Type             string                `json:"type"`
	Name             string                `json:"name"`
	Version          string                `json:"version,omitempty"`
	Hashes           []CBOMHash            `json:"hashes,omitempty"`
	CryptoProperties *CBOMCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []CBOMProperty        `json:"properties,omitempty"`
}

// CBOMDependency expresses a directed dependency edge between CycloneDX bom-refs.
type CBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// CycloneDXBOM is the root CycloneDX 1.7 CBOM document.
type CycloneDXBOM struct {
	Schema       string           `json:"$schema"`
	BOMFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	SerialNumber string           `json:"serialNumber"`
	Version      int              `json:"version"`
	Metadata     CBOMMetadata     `json:"metadata"`
	Components   []CBOMComponent  `json:"components"`
	Dependencies []CBOMDependency `json:"dependencies,omitempty"`
}

type cbomBuilder struct {
	comps       map[string]CBOMComponent
	deps        map[string]map[string]struct{}
	seenTargets map[string]bool
}

func newCBOMBuilder() *cbomBuilder {
	return &cbomBuilder{
		comps:       make(map[string]CBOMComponent),
		deps:        make(map[string]map[string]struct{}),
		seenTargets: make(map[string]bool),
	}
}

func (b *cbomBuilder) addComponent(c CBOMComponent) {
	if _, exists := b.comps[c.BOMRef]; !exists {
		b.comps[c.BOMRef] = c
	}
}

func (b *cbomBuilder) addAlg(ref, name, oid string, props CBOMAlgoProps) string {
	p := props
	b.addComponent(CBOMComponent{
		BOMRef: ref,
		Type:   "cryptographic-asset",
		Name:   name,
		CryptoProperties: &CBOMCryptoProperties{
			AssetType:           "algorithm",
			AlgorithmProperties: &p,
			OID:                 oid,
		},
	})
	return ref
}

func (b *cbomBuilder) addDep(ref string, targets ...string) {
	if ref == "" || len(targets) == 0 {
		return
	}
	set, ok := b.deps[ref]
	if !ok {
		set = make(map[string]struct{}, len(targets))
		b.deps[ref] = set
	}
	for _, t := range targets {
		if t != "" {
			set[t] = struct{}{}
		}
	}
}

// NewUUIDv4URN generates a cryptographically random RFC 4122 v4 UUID URN.
func NewUUIDv4URN() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate UUIDv4: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func normalizeUUIDURN(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "urn:uuid:") || len(s) != 45 {
		return "", fmt.Errorf("invalid serialNumber %q: must match urn:uuid:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", raw)
	}
	u := s[len("urn:uuid:"):]
	for i := 0; i < len(u); i++ {
		c := u[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return "", fmt.Errorf("invalid serialNumber %q: malformed UUID dashes", raw)
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("invalid serialNumber %q: non-hex UUID character", raw)
		}
	}
	return "urn:uuid:" + strings.ToLower(u), nil
}

// GenerateCBOM emits a deterministic, schema-compliant CycloneDX 1.7 CBOM across scanned targets.
func GenerateCBOM(targets []CBOMTargetInput, opts CBOMOptions) (*CycloneDXBOM, error) {
	serial := opts.SerialNumber
	if serial == "" {
		var err error
		if serial, err = NewUUIDv4URN(); err != nil {
			return nil, err
		}
	} else {
		var err error
		if serial, err = normalizeUUIDURN(serial); err != nil {
			return nil, err
		}
	}
	ts := opts.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	toolVer := strings.TrimSpace(opts.ToolVersion)
	if toolVer == "" {
		toolVer = "0.1"
	}

	b := newCBOMBuilder()
	for i, target := range targets {
		if err := b.ingestTarget(target); err != nil {
			return nil, fmt.Errorf("target[%d]: %w", i, err)
		}
	}

	comps, deps, err := b.finalize()
	if err != nil {
		return nil, err
	}
	return &CycloneDXBOM{
		Schema:       cdxSchemaURL,
		BOMFormat:    cdxBOMFormat,
		SpecVersion:  cdxSpecVer,
		SerialNumber: serial,
		Version:      1,
		Metadata: CBOMMetadata{
			Timestamp: ts.Format(time.RFC3339),
			Tools: CBOMTools{
				Components: []CBOMToolComponent{{Type: "application", Name: "pqc-pki-obs", Version: toolVer}},
			},
		},
		Components:   comps,
		Dependencies: deps,
	}, nil
}

func (b *cbomBuilder) ingestTarget(t CBOMTargetInput) error {
	host := strings.TrimSpace(t.Host)
	port := t.Port
	if host == "" && t.Probe != nil {
		host = strings.TrimSpace(t.Probe.Host)
	}
	if port == 0 && t.Probe != nil {
		port = t.Probe.Port
	}
	if port == 0 {
		port = 443
	}
	if host == "" {
		return errors.New("target host is required")
	}

	normHost := strings.ToLower(host)
	var ipFam string
	if t.Probe != nil {
		ipFam = strings.ToLower(strings.TrimSpace(t.Probe.IPFamily))
	}
	targetKey := fmt.Sprintf("%s:%d:%s", normHost, port, ipFam)
	if b.seenTargets[targetKey] {
		return nil
	}
	b.seenTargets[targetKey] = true

	protoRef := fmt.Sprintf("crypto/protocol/tls-%s-%d", normHost, port)
	protoName := fmt.Sprintf("tls://%s:%d", normHost, port)
	if _, exists := b.comps[protoRef]; exists {
		suffix := ipFam
		if suffix == "" {
			suffix = "dup"
		}
		protoRef = protoRef + "-" + suffix
		if _, existsAlt := b.comps[protoRef]; existsAlt {
			return nil
		}
		protoName = fmt.Sprintf("%s (%s)", protoName, suffix)
	}

	protoProps := CBOMProtocolProps{Type: "tls"}
	var protoAssetRefs []CBOMAssetRef
	var protoDeps []string

	if t.Probe != nil {
		protoProps.Version = normalizeTLSVersion(t.Probe.NegotiatedTLS)
		suiteAlgRefs, suite := b.buildCipherSuite(resolvedNegotiatedCurve(t.Probe), t.Probe.CipherSuite)
		if suite != nil {
			protoProps.CipherSuites = []CBOMCipherSuite{*suite}
		}
		for _, ref := range suiteAlgRefs {
			protoAssetRefs = append(protoAssetRefs, CBOMAssetRef{Type: "algorithm", Ref: ref})
			protoDeps = append(protoDeps, ref)
		}
	}

	certs := t.PeerCerts
	if len(certs) == 0 && t.Probe != nil {
		certs = t.Probe.PeerCerts
	}
	certRefs := b.ingestCertChain(certs)
	if len(certRefs) > 0 {
		protoAssetRefs = append(protoAssetRefs, CBOMAssetRef{Type: "certificate", Ref: certRefs[0]})
		protoDeps = append(protoDeps, certRefs[0])
	}

	protoProps.RelatedCryptographicAssets = dedupAssetRefs(protoAssetRefs)
	b.addComponent(CBOMComponent{
		BOMRef: protoRef,
		Type:   "cryptographic-asset",
		Name:   protoName,
		CryptoProperties: &CBOMCryptoProperties{
			AssetType:          "protocol",
			ProtocolProperties: &protoProps,
		},
		Properties: buildTargetProperties(t),
	})
	b.addDep(protoRef, protoDeps...)

	// Model accepted TLS 1.2 fallback surface as its own versioned protocol component
	// rather than mixing TLS 1.2 cipher suites into a TLS 1.3 protocolProperties object.
	if t.Probe != nil && protoProps.Version != "1.2" &&
		t.Probe.ProbeD.Status == "OK" && t.Probe.ProbeD.CipherSuite != "" {
		b.ingestTLS12Fallback(protoRef, protoName, t.Probe.ProbeD, certRefs)
	}
	return nil
}

func (b *cbomBuilder) ingestTLS12Fallback(baseRef, baseName string, d ProbeAttempt, certRefs []string) {
	fbRef := baseRef + "-tls12"
	if _, exists := b.comps[fbRef]; exists {
		return
	}
	curve := d.CurveName
	if curve == "" && d.CurveID != 0 {
		curve = tls.CurveID(d.CurveID).String()
	}
	algRefs, suite := b.buildCipherSuite(curve, d.CipherSuite)
	var assetRefs []CBOMAssetRef
	var deps []string
	for _, ref := range algRefs {
		assetRefs = append(assetRefs, CBOMAssetRef{Type: "algorithm", Ref: ref})
		deps = append(deps, ref)
	}
	if len(certRefs) > 0 {
		assetRefs = append(assetRefs, CBOMAssetRef{Type: "certificate", Ref: certRefs[0]})
		deps = append(deps, certRefs[0])
	}
	var suites []CBOMCipherSuite
	if suite != nil {
		suites = []CBOMCipherSuite{*suite}
	}
	b.addComponent(CBOMComponent{
		BOMRef: fbRef,
		Type:   "cryptographic-asset",
		Name:   baseName + " (tls1.2-fallback)",
		CryptoProperties: &CBOMCryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &CBOMProtocolProps{
				Type:                       "tls",
				Version:                    "1.2",
				CipherSuites:               suites,
				RelatedCryptographicAssets: dedupAssetRefs(assetRefs),
			},
		},
		Properties: []CBOMProperty{
			{Name: "pqc-pki-obs:probe_role", Value: "tls12_fallback"},
		},
	})
	b.addDep(fbRef, deps...)
}

func (b *cbomBuilder) buildCipherSuite(kexName, suiteName string) ([]string, *CBOMCipherSuite) {
	var allAlgRefs, suiteAlgRefs, tlsGroups []string

	if kexName != "" {
		groupName, kexRefs := b.emitKEXGroup(kexName)
		if groupName != "" {
			tlsGroups = append(tlsGroups, groupName)
		}
		suiteAlgRefs = append(suiteAlgRefs, kexRefs...)
		allAlgRefs = append(allAlgRefs, kexRefs...)
	}

	if suiteName == "" {
		return dedupStrings(allAlgRefs), nil
	}
	entry, ok := lookupCipherSuite(suiteName)
	var identifiers []string
	if ok {
		identifiers = []string{fmt.Sprintf("0x%02x,0x%02x", entry.ID>>8, entry.ID&0xff)}
	}
	cipherRefs := b.emitCipherSuiteAlgs(suiteName)
	suiteAlgRefs = append(suiteAlgRefs, cipherRefs...)
	allAlgRefs = append(allAlgRefs, cipherRefs...)

	suite := &CBOMCipherSuite{
		Name:        suiteName,
		Algorithms:  dedupStrings(suiteAlgRefs),
		Identifiers: identifiers,
		TLSGroups:   tlsGroups,
	}
	return dedupStrings(allAlgRefs), suite
}

func resolvedNegotiatedCurve(p *ProbeResult) string {
	if p.NegotiatedCurve != "" {
		return p.NegotiatedCurve
	}
	if p.ProbeB.Status == "OK" {
		if p.ProbeB.CurveName != "" {
			return p.ProbeB.CurveName
		}
		if p.ProbeB.CurveID != 0 {
			return tls.CurveID(p.ProbeB.CurveID).String()
		}
	}
	if p.ProbeA.Status == "OK" {
		if p.ProbeA.CurveName != "" {
			return p.ProbeA.CurveName
		}
		if p.ProbeA.CurveID != 0 {
			return tls.CurveID(p.ProbeA.CurveID).String()
		}
	}
	return ""
}

func (b *cbomBuilder) emitKEXGroup(raw string) (string, []string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x25519mlkem768":
		mlkemRef := b.emitMLKEM("768")
		ecdhRef := b.emitECDH("other/Curve25519", "X25519", 128)
		combRef := b.addAlg("crypto/algorithm/x25519mlkem768", "X25519MLKEM768", "", CBOMAlgoProps{
			Primitive: "combiner", ParameterSetIdentifier: "ML-KEM-768",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 3,
		})
		b.addDep(combRef, mlkemRef, ecdhRef)
		return "X25519MLKEM768", []string{combRef}
	case "secp256r1mlkem768":
		mlkemRef := b.emitMLKEM("768")
		ecdhRef := b.emitECDH("nist/P-256", "P-256", 128)
		combRef := b.addAlg("crypto/algorithm/secp256r1mlkem768", "SecP256r1MLKEM768", "", CBOMAlgoProps{
			Primitive: "combiner", ParameterSetIdentifier: "ML-KEM-768",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 3,
		})
		b.addDep(combRef, mlkemRef, ecdhRef)
		return "SecP256r1MLKEM768", []string{combRef}
	case "secp384r1mlkem1024":
		mlkemRef := b.emitMLKEM("1024")
		ecdhRef := b.emitECDH("nist/P-384", "P-384", 192)
		combRef := b.addAlg("crypto/algorithm/secp384r1mlkem1024", "SecP384r1MLKEM1024", "", CBOMAlgoProps{
			Primitive: "combiner", ParameterSetIdentifier: "ML-KEM-1024",
			ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 5,
		})
		b.addDep(combRef, mlkemRef, ecdhRef)
		return "SecP384r1MLKEM1024", []string{combRef}
	case "mlkem1024":
		return "MLKEM1024", []string{b.emitMLKEM("1024")}
	case "x25519":
		return "x25519", []string{b.emitECDH("other/Curve25519", "X25519", 128)}
	case "curvep256", "secp256r1", "p-256", "p256":
		return "secp256r1", []string{b.emitECDH("nist/P-256", "P-256", 128)}
	case "curvep384", "secp384r1", "p-384", "p384":
		return "secp384r1", []string{b.emitECDH("nist/P-384", "P-384", 192)}
	case "curvep521", "secp521r1", "p-521", "p521":
		return "secp521r1", []string{b.emitECDH("nist/P-521", "P-521", 256)}
	default:
		return raw, nil
	}
}

func (b *cbomBuilder) emitMLKEM(paramSet string) string {
	lvl, cl := 3, 192
	if paramSet == "1024" {
		lvl, cl = 5, 256
	}
	return b.addAlg("crypto/algorithm/ml-kem-"+paramSet, "ML-KEM-"+paramSet, "", CBOMAlgoProps{
		Primitive: "kem", AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: paramSet,
		ClassicalSecurityLevel: cl, NISTQuantumSecurityLevel: lvl,
	})
}

func (b *cbomBuilder) emitECDH(curveEnum, label string, classicalBits int) string {
	slug := strings.ToLower(strings.ReplaceAll(curveEnum, "/", "-"))
	return b.addAlg("crypto/algorithm/ecdh-"+slug, "ECDH-"+label, "", CBOMAlgoProps{
		Primitive: "key-agree", AlgorithmFamily: "ECDH", EllipticCurve: curveEnum,
		ClassicalSecurityLevel: classicalBits, NISTQuantumSecurityLevel: 0,
	})
}

func (b *cbomBuilder) emitCipherSuiteAlgs(suiteName string) []string {
	var refs []string
	switch {
	case strings.Contains(suiteName, "_AES_128_GCM_"):
		refs = append(refs, b.addAlg("crypto/algorithm/aes-128-gcm", "AES-128-GCM", "", CBOMAlgoProps{
			Primitive: "ae", AlgorithmFamily: "AES", ParameterSetIdentifier: "128", Mode: "gcm",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1,
		}))
	case strings.Contains(suiteName, "_AES_256_GCM_"):
		refs = append(refs, b.addAlg("crypto/algorithm/aes-256-gcm", "AES-256-GCM", "", CBOMAlgoProps{
			Primitive: "ae", AlgorithmFamily: "AES", ParameterSetIdentifier: "256", Mode: "gcm",
			ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5,
		}))
	case strings.Contains(suiteName, "_AES_128_CBC_"):
		refs = append(refs, b.addAlg("crypto/algorithm/aes-128-cbc", "AES-128-CBC", "", CBOMAlgoProps{
			Primitive: "block-cipher", AlgorithmFamily: "AES", ParameterSetIdentifier: "128", Mode: "cbc",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1,
		}))
	case strings.Contains(suiteName, "_AES_256_CBC_"):
		refs = append(refs, b.addAlg("crypto/algorithm/aes-256-cbc", "AES-256-CBC", "", CBOMAlgoProps{
			Primitive: "block-cipher", AlgorithmFamily: "AES", ParameterSetIdentifier: "256", Mode: "cbc",
			ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5,
		}))
	case strings.Contains(suiteName, "_CHACHA20_POLY1305"):
		refs = append(refs, b.addAlg("crypto/algorithm/chacha20-poly1305", "ChaCha20-Poly1305", "", CBOMAlgoProps{
			Primitive: "ae", AlgorithmFamily: "ChaCha20", ParameterSetIdentifier: "256",
			ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 1,
		}))
	case strings.Contains(suiteName, "_3DES_EDE_CBC_"):
		refs = append(refs, b.addAlg("crypto/algorithm/3des-ede-cbc", "3DES-EDE-CBC", "", CBOMAlgoProps{
			Primitive: "block-cipher", Mode: "cbc", ParameterSetIdentifier: "168",
			ClassicalSecurityLevel: 112, NISTQuantumSecurityLevel: 0,
		}))
	case strings.Contains(suiteName, "_RC4_128_"):
		refs = append(refs, b.addAlg("crypto/algorithm/rc4-128", "RC4-128", "", CBOMAlgoProps{
			Primitive: "stream-cipher", ParameterSetIdentifier: "128",
			ClassicalSecurityLevel: 64, NISTQuantumSecurityLevel: 0,
		}))
	}

	switch {
	case strings.HasSuffix(suiteName, "_SHA256"):
		refs = append(refs, b.emitHashAlg("SHA-256", "SHA-2", "256", 128, 2))
	case strings.HasSuffix(suiteName, "_SHA384"):
		refs = append(refs, b.emitHashAlg("SHA-384", "SHA-2", "384", 192, 4))
	case strings.HasSuffix(suiteName, "_SHA512"):
		refs = append(refs, b.emitHashAlg("SHA-512", "SHA-2", "512", 256, 5))
	case strings.HasSuffix(suiteName, "_SHA"):
		refs = append(refs, b.emitHashAlg("SHA-1", "SHA-1", "160", 80, 0))
	case strings.Contains(suiteName, "_CHACHA20_POLY1305"):
		refs = append(refs, b.emitHashAlg("SHA-256", "SHA-2", "256", 128, 2))
	}
	return refs
}

func (b *cbomBuilder) emitHashAlg(name, family, bits string, classical, quantum int) string {
	slug := strings.ToLower(name)
	return b.addAlg("crypto/algorithm/"+slug, name, "", CBOMAlgoProps{
		Primitive: "hash", AlgorithmFamily: family, ParameterSetIdentifier: bits,
		ClassicalSecurityLevel: classical, NISTQuantumSecurityLevel: quantum,
	})
}

func (b *cbomBuilder) ingestCertChain(certs []*x509.Certificate) []string {
	refs := make([]string, 0, len(certs))
	for _, c := range certs {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		refs = append(refs, b.certBOMRef(c))
	}
	for i, c := range certs {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		certRef := b.certBOMRef(c)
		sigAlgRef := b.emitCertSigAlg(c.SignatureAlgorithm)
		keyRef := b.emitPublicKey(c)

		relAssets := []CBOMAssetRef{{Type: "algorithm", Ref: sigAlgRef}}
		deps := []string{sigAlgRef}
		if keyRef != "" {
			relAssets = append(relAssets, CBOMAssetRef{Type: "related-crypto-material", Ref: keyRef})
			deps = append(deps, keyRef)
		}
		if i+1 < len(certs) && certs[i+1] != nil && len(certs[i+1].Raw) > 0 {
			deps = append(deps, b.certBOMRef(certs[i+1]))
		}

		fullHex := fmt.Sprintf("%x", sha256.Sum256(c.Raw))
		tbsBytes := c.RawTBSCertificate
		if len(tbsBytes) == 0 {
			tbsBytes = c.Raw
		}
		tbsHex := fmt.Sprintf("%x", sha256.Sum256(tbsBytes))
		var serialHex string
		if c.SerialNumber != nil {
			serialHex = strings.ToLower(c.SerialNumber.Text(16))
		}
		name := strings.TrimSpace(c.Subject.CommonName)
		if name == "" {
			name = c.Subject.String()
		}

		b.addComponent(CBOMComponent{
			BOMRef: certRef,
			Type:   "cryptographic-asset",
			Name:   name,
			Hashes: []CBOMHash{{Alg: "SHA-256", Content: fullHex}},
			CryptoProperties: &CBOMCryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &CBOMCertProps{
					SerialNumber:               serialHex,
					SubjectName:                c.Subject.String(),
					IssuerName:                 c.Issuer.String(),
					NotValidBefore:             c.NotBefore.UTC().Format(time.RFC3339),
					NotValidAfter:              c.NotAfter.UTC().Format(time.RFC3339),
					CertificateFormat:          "X.509",
					CertificateFileExtension:   "der",
					Fingerprint:                &CBOMHash{Alg: "SHA-256", Content: tbsHex},
					RelatedCryptographicAssets: relAssets,
				},
			},
		})
		b.addDep(certRef, deps...)
	}
	return refs
}

func (b *cbomBuilder) certBOMRef(c *x509.Certificate) string {
	return fmt.Sprintf("crypto/cert/sha256-%x", sha256.Sum256(c.Raw))
}

func (b *cbomBuilder) emitCertSigAlg(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.SHA256WithRSA:
		return b.addAlg("crypto/algorithm/sha256-with-rsa", "SHA256WithRSA", "1.2.840.113549.1.1.11", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PKCS1", NISTQuantumSecurityLevel: 0,
		})
	case x509.SHA384WithRSA:
		return b.addAlg("crypto/algorithm/sha384-with-rsa", "SHA384WithRSA", "1.2.840.113549.1.1.12", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PKCS1", NISTQuantumSecurityLevel: 0,
		})
	case x509.SHA512WithRSA:
		return b.addAlg("crypto/algorithm/sha512-with-rsa", "SHA512WithRSA", "1.2.840.113549.1.1.13", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PKCS1", NISTQuantumSecurityLevel: 0,
		})
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		slug := strings.ToLower(alg.String())
		return b.addAlg("crypto/algorithm/"+slug, alg.String(), "1.2.840.113549.1.1.10", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PSS", NISTQuantumSecurityLevel: 0,
		})
	case x509.SHA1WithRSA, x509.MD5WithRSA, x509.MD2WithRSA:
		slug := strings.ToLower(alg.String())
		return b.addAlg("crypto/algorithm/"+slug, alg.String(), "", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PKCS1", NISTQuantumSecurityLevel: 0,
		})
	case x509.ECDSAWithSHA256:
		return b.addAlg("crypto/algorithm/ecdsa-with-sha256", "ECDSAWithSHA256", "1.2.840.10045.4.3.2", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "ECDSA", NISTQuantumSecurityLevel: 0,
		})
	case x509.ECDSAWithSHA384:
		return b.addAlg("crypto/algorithm/ecdsa-with-sha384", "ECDSAWithSHA384", "1.2.840.10045.4.3.3", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "ECDSA", NISTQuantumSecurityLevel: 0,
		})
	case x509.ECDSAWithSHA512:
		return b.addAlg("crypto/algorithm/ecdsa-with-sha512", "ECDSAWithSHA512", "1.2.840.10045.4.3.4", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "ECDSA", NISTQuantumSecurityLevel: 0,
		})
	case x509.ECDSAWithSHA1:
		return b.addAlg("crypto/algorithm/ecdsa-with-sha1", "ECDSAWithSHA1", "1.2.840.10045.4.1", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "ECDSA", NISTQuantumSecurityLevel: 0,
		})
	case x509.PureEd25519:
		return b.addAlg("crypto/algorithm/ed25519", "Ed25519", "1.3.101.112", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "EdDSA", EllipticCurve: "other/Ed25519",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0,
		})
	case x509.MLDSA44:
		return b.emitMLDSASig("44", "2.16.840.1.101.3.4.3.17", 128, 2)
	case x509.MLDSA65:
		return b.emitMLDSASig("65", "2.16.840.1.101.3.4.3.18", 192, 3)
	case x509.MLDSA87:
		return b.emitMLDSASig("87", "2.16.840.1.101.3.4.3.19", 256, 5)
	default:
		slug := strings.ToLower(strings.ReplaceAll(alg.String(), " ", "-"))
		return b.addAlg("crypto/algorithm/"+slug, alg.String(), "", CBOMAlgoProps{
			Primitive: "signature", NISTQuantumSecurityLevel: 0,
		})
	}
}

func (b *cbomBuilder) emitMLDSASig(paramSet, oid string, classical, quantum int) string {
	return b.addAlg("crypto/algorithm/ml-dsa-"+paramSet, "ML-DSA-"+paramSet, oid, CBOMAlgoProps{
		Primitive: "signature", AlgorithmFamily: "ML-DSA", ParameterSetIdentifier: paramSet,
		ClassicalSecurityLevel: classical, NISTQuantumSecurityLevel: quantum,
	})
}

func (b *cbomBuilder) emitPublicKey(c *x509.Certificate) string {
	spki := c.RawSubjectPublicKeyInfo
	if len(spki) == 0 && c.PublicKey != nil {
		if encoded, err := x509.MarshalPKIXPublicKey(c.PublicKey); err == nil {
			spki = encoded
		}
	}
	if len(spki) == 0 {
		return ""
	}
	spkiHex := fmt.Sprintf("%x", sha256.Sum256(spki))
	keyRef := "crypto/key/spki-" + spkiHex
	bits, keyLabel, algRef := b.emitPublicKeyAlg(c.PublicKey)

	var relAssets []CBOMAssetRef
	if algRef != "" {
		relAssets = []CBOMAssetRef{{Type: "algorithm", Ref: algRef}}
	}
	b.addComponent(CBOMComponent{
		BOMRef: keyRef,
		Type:   "cryptographic-asset",
		Name:   fmt.Sprintf("%s public key (%s)", keyLabel, spkiHex[:12]),
		CryptoProperties: &CBOMCryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProps: &CBOMMaterialProps{
				Type:                       "public-key",
				State:                      "active",
				Size:                       bits,
				Format:                     "SPKI",
				Fingerprint:                &CBOMHash{Alg: "SHA-256", Content: spkiHex},
				RelatedCryptographicAssets: relAssets,
			},
		},
	})
	if algRef != "" {
		b.addDep(keyRef, algRef)
	}
	return keyRef
}

func (b *cbomBuilder) emitPublicKeyAlg(pub any) (int, string, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return 0, "RSA", ""
		}
		bits := k.N.BitLen()
		param := strconv.Itoa(bits)
		ref := b.addAlg("crypto/algorithm/rsa-"+param, "RSA-"+param, "1.2.840.113549.1.1.1", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "RSASSA-PKCS1", ParameterSetIdentifier: param,
			ClassicalSecurityLevel: rsaClassicalSecurity(bits), NISTQuantumSecurityLevel: 0,
		})
		return bits, "RSA-" + param, ref
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return 0, "ECDSA", ""
		}
		bits := k.Curve.Params().BitSize
		curveEnum, label, classical := ecdsaCurveMeta(k.Curve, bits)
		props := CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "ECDSA", EllipticCurve: curveEnum,
			ClassicalSecurityLevel: classical, NISTQuantumSecurityLevel: 0,
		}
		ref := b.addAlg("crypto/algorithm/ecdsa-"+strings.ToLower(label), "ECDSA-"+label, "1.2.840.10045.2.1", props)
		return bits, "ECDSA-" + label, ref
	case ed25519.PublicKey:
		bits := len(k) * 8
		ref := b.addAlg("crypto/algorithm/ed25519", "Ed25519", "1.3.101.112", CBOMAlgoProps{
			Primitive: "signature", AlgorithmFamily: "EdDSA", EllipticCurve: "other/Ed25519",
			ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0,
		})
		return bits, "Ed25519", ref
	case *ecdh.PublicKey:
		if k == nil {
			return 0, "ECDH", ""
		}
		return ecdhKeyAlgMeta(b, k)
	case *mldsa.PublicKey:
		if k == nil {
			return 0, "ML-DSA", ""
		}
		p := k.Parameters()
		bits := p.PublicKeySize() * 8
		switch p {
		case mldsa.MLDSA44():
			return bits, "ML-DSA-44", b.emitMLDSASig("44", "2.16.840.1.101.3.4.3.17", 128, 2)
		case mldsa.MLDSA65():
			return bits, "ML-DSA-65", b.emitMLDSASig("65", "2.16.840.1.101.3.4.3.18", 192, 3)
		case mldsa.MLDSA87():
			return bits, "ML-DSA-87", b.emitMLDSASig("87", "2.16.840.1.101.3.4.3.19", 256, 5)
		default:
			return bits, p.String(), ""
		}
	default:
		return 0, "UNKNOWN", ""
	}
}

func ecdhKeyAlgMeta(b *cbomBuilder, k *ecdh.PublicKey) (int, string, string) {
	switch k.Curve() {
	case ecdh.X25519():
		return 256, "ECDH-X25519", b.emitECDH("other/Curve25519", "X25519", 128)
	case ecdh.P256():
		return 256, "ECDH-P256", b.emitECDH("nist/P-256", "P-256", 128)
	case ecdh.P384():
		return 384, "ECDH-P384", b.emitECDH("nist/P-384", "P-384", 192)
	case ecdh.P521():
		return 521, "ECDH-P521", b.emitECDH("nist/P-521", "P-521", 256)
	default:
		return len(k.Bytes()) * 8, "ECDH", ""
	}
}

func ecdsaCurveMeta(curve elliptic.Curve, bits int) (enumVal, label string, classical int) {
	switch curve {
	case elliptic.P256():
		return "nist/P-256", "P256", 128
	case elliptic.P384():
		return "nist/P-384", "P384", 192
	case elliptic.P521():
		return "nist/P-521", "P521", 256
	case elliptic.P224():
		return "nist/P-224", "P224", 112
	default:
		return "", fmt.Sprintf("P%d", bits), bits / 2
	}
}

func rsaClassicalSecurity(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 4096:
		return 140
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	default:
		return 80
	}
}

func buildTargetProperties(t CBOMTargetInput) []CBOMProperty {
	var props []CBOMProperty
	add := func(k, v string) {
		if v != "" {
			props = append(props, CBOMProperty{Name: "pqc-pki-obs:" + k, Value: v})
		}
	}
	if t.Probe != nil {
		add("pqc_kex_status", string(t.Probe.PQCStatus))
		add("downgrade_surface", string(t.Probe.DowngradeSurface))
		add("pinned_ip", t.Probe.PinnedIP)
		add("probe_b_error", t.Probe.ProbeBAlertOrErr)
	}
	if t.CDN != nil {
		add("cdn_termination_layer", string(t.CDN.TerminationLayer))
		add("origin_pqc_visibility", string(t.CDN.OriginPQCVisibility))
		add("cdn_provider", t.CDN.AttributedProvider)
		add("cdn_matched_cidr", t.CDN.MatchedCIDR)
	}
	if t.PKI != nil {
		add("publicly_trusted", strconv.FormatBool(t.PKI.PubliclyTrusted))
		add("windows_2027_02_23", string(t.PKI.Windows20270223))
		add("chrome_2027_03_15", string(t.PKI.Chrome20270315))
		add("edge_2027_03_15", string(t.PKI.Edge20270315))
		add("firefox_2027_03_15", string(t.PKI.Firefox20270315))
		add("apple_2027_03_15", string(t.PKI.Apple20270315))
		add("sc081_compliance", string(t.PKI.SC081Compliance))
		add("lifecycle_agility_tier", string(t.PKI.LifecycleAgilityTier))
		add("cca_sec34_tls13_status", string(t.PKI.CCASec34TLS13Status))
	}
	return props
}

func normalizeTLSVersion(raw string) string {
	s := strings.TrimSpace(raw)
	return strings.TrimPrefix(s, "TLS ")
}

var (
	cipherSuiteOnce sync.Once
	cipherSuiteByID map[string]*tls.CipherSuite
)

func lookupCipherSuite(name string) (*tls.CipherSuite, bool) {
	cipherSuiteOnce.Do(func() {
		all := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
		cipherSuiteByID = make(map[string]*tls.CipherSuite, len(all))
		for _, s := range all {
			cipherSuiteByID[s.Name] = s
		}
	})
	s, ok := cipherSuiteByID[name]
	return s, ok
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupAssetRefs(in []CBOMAssetRef) []CBOMAssetRef {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[CBOMAssetRef]struct{}, len(in))
	out := make([]CBOMAssetRef, 0, len(in))
	for _, r := range in {
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}

func (b *cbomBuilder) finalize() ([]CBOMComponent, []CBOMDependency, error) {
	comps := make([]CBOMComponent, 0, len(b.comps))
	for _, c := range b.comps {
		comps = append(comps, c)
	}
	slices.SortFunc(comps, func(a, b CBOMComponent) int {
		return strings.Compare(a.BOMRef, b.BOMRef)
	})

	deps := make([]CBOMDependency, 0, len(b.deps))
	for ref, targets := range b.deps {
		if _, ok := b.comps[ref]; !ok {
			return nil, nil, fmt.Errorf("dangling dependency source ref %q", ref)
		}
		list := make([]string, 0, len(targets))
		for t := range targets {
			if _, ok := b.comps[t]; !ok {
				return nil, nil, fmt.Errorf("dangling dependency target ref %q from %q", t, ref)
			}
			list = append(list, t)
		}
		slices.Sort(list)
		deps = append(deps, CBOMDependency{Ref: ref, DependsOn: list})
	}
	slices.SortFunc(deps, func(a, b CBOMDependency) int {
		return strings.Compare(a.Ref, b.Ref)
	})

	for _, c := range comps {
		if c.CryptoProperties == nil {
			continue
		}
		var refs []string
		if p := c.CryptoProperties.ProtocolProperties; p != nil {
			for _, cs := range p.CipherSuites {
				refs = append(refs, cs.Algorithms...)
			}
			for _, a := range p.RelatedCryptographicAssets {
				refs = append(refs, a.Ref)
			}
		}
		if cp := c.CryptoProperties.CertificateProperties; cp != nil {
			for _, a := range cp.RelatedCryptographicAssets {
				refs = append(refs, a.Ref)
			}
		}
		if mp := c.CryptoProperties.RelatedCryptoMaterialProps; mp != nil {
			for _, a := range mp.RelatedCryptographicAssets {
				refs = append(refs, a.Ref)
			}
		}
		for _, r := range refs {
			if _, ok := b.comps[r]; !ok {
				return nil, nil, fmt.Errorf("dangling asset reference %q on component %q", r, c.BOMRef)
			}
		}
	}
	return comps, deps, nil
}
