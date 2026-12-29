package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testPKICert struct {
	cert *x509.Certificate
	priv crypto.Signer
	pem  string
}

type sharedPKITestKeys struct {
	rootRSA4096    *rsa.PrivateKey
	rootP384       *ecdsa.PrivateKey
	rootP256       *ecdsa.PrivateKey
	intP384        *ecdsa.PrivateKey
	intP256        *ecdsa.PrivateKey
	intCross       *ecdsa.PrivateKey
	intRSA2048     *rsa.PrivateKey
	leafRSA3072    *rsa.PrivateKey
	leafRSA2048    *rsa.PrivateKey
	leafRSA1024    *rsa.PrivateKey
	leafP384       *ecdsa.PrivateKey
	leafP256       *ecdsa.PrivateKey
	leafEd25519    ed25519.PrivateKey
	leafECDHX25519 *ecdh.PrivateKey
	leafECDHP256   *ecdh.PrivateKey
	leafMLDSA44    *mldsa.PrivateKey
	leafMLDSA65    *mldsa.PrivateKey
	leafMLDSA87    *mldsa.PrivateKey
}

var (
	pkiKeysOnce sync.Once
	pkiKeysData sharedPKITestKeys
	pkiKeysErr  error
)

func getSharedPKIKeys(t *testing.T) sharedPKITestKeys {
	t.Helper()
	pkiKeysOnce.Do(func() {
		var err error
		if pkiKeysData.rootRSA4096, err = rsa.GenerateKey(rand.Reader, 4096); err != nil {
			pkiKeysErr = fmt.Errorf("RSA-4096: %w", err)
			return
		}
		if pkiKeysData.rootP384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("root P-384: %w", err)
			return
		}
		if pkiKeysData.rootP256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("root P-256: %w", err)
			return
		}
		if pkiKeysData.intP384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("int P-384: %w", err)
			return
		}
		if pkiKeysData.intP256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("int P-256: %w", err)
			return
		}
		if pkiKeysData.intCross, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("int cross P-384: %w", err)
			return
		}
		if pkiKeysData.intRSA2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			pkiKeysErr = fmt.Errorf("int RSA-2048: %w", err)
			return
		}
		if pkiKeysData.leafRSA3072, err = rsa.GenerateKey(rand.Reader, 3072); err != nil {
			pkiKeysErr = fmt.Errorf("RSA-3072: %w", err)
			return
		}
		if pkiKeysData.leafRSA2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			pkiKeysErr = fmt.Errorf("RSA-2048: %w", err)
			return
		}
		if pkiKeysData.leafRSA1024, err = rsa.GenerateKey(rand.Reader, 1024); err != nil {
			pkiKeysErr = fmt.Errorf("RSA-1024: %w", err)
			return
		}
		if pkiKeysData.leafP384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("leaf P-384: %w", err)
			return
		}
		if pkiKeysData.leafP256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("leaf P-256: %w", err)
			return
		}
		if _, pkiKeysData.leafEd25519, err = ed25519.GenerateKey(rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("Ed25519: %w", err)
			return
		}
		if pkiKeysData.leafECDHX25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("ECDH X25519: %w", err)
			return
		}
		if pkiKeysData.leafECDHP256, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
			pkiKeysErr = fmt.Errorf("ECDH P-256: %w", err)
			return
		}
		if pkiKeysData.leafMLDSA44, err = mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
			pkiKeysErr = fmt.Errorf("ML-DSA-44: %w", err)
			return
		}
		if pkiKeysData.leafMLDSA65, err = mldsa.GenerateKey(mldsa.MLDSA65()); err != nil {
			pkiKeysErr = fmt.Errorf("ML-DSA-65: %w", err)
			return
		}
		if pkiKeysData.leafMLDSA87, err = mldsa.GenerateKey(mldsa.MLDSA87()); err != nil {
			pkiKeysErr = fmt.Errorf("ML-DSA-87: %w", err)
			return
		}
	})
	if pkiKeysErr != nil {
		t.Fatalf("generate shared test keys: %v", pkiKeysErr)
	}
	return pkiKeysData
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	s, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int serial: %v", err)
	}
	return s
}

func computeSubjectKeyID(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20]
}

func makeTestCACert(t *testing.T, priv crypto.Signer, parent *testPKICert, cn string, nb, na time.Time, aiaURLs []string) testPKICert {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject: pkix.Name{
			Organization: []string{"Offline Test PKI"},
			CommonName:   cn,
		},
		NotBefore:             nb.UTC(),
		NotAfter:              na.UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          computeSubjectKeyID(t, priv.Public()),
		IssuingCertificateURL: aiaURLs,
	}

	parentCert := tmpl
	signer := priv
	if parent != nil {
		parentCert = parent.cert
		signer = parent.priv
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, priv.Public(), signer)
	if err != nil {
		t.Fatalf("CreateCertificate CA(%s): %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate CA(%s): %v", cn, err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return testPKICert{cert: cert, priv: priv, pem: pemText}
}

type leafCertSpec struct {
	cn       string
	dnsNames []string
	nb       time.Time
	na       time.Time
	ekus     []x509.ExtKeyUsage
	isCA     bool
	aiaURLs  []string
	sigAlg   x509.SignatureAlgorithm
}

func makeTestLeafCert(t *testing.T, priv crypto.Signer, issuer testPKICert, spec leafCertSpec) testPKICert {
	t.Helper()
	ku := x509.KeyUsageDigitalSignature
	if _, isRSA := priv.Public().(*rsa.PublicKey); isRSA {
		ku |= x509.KeyUsageKeyEncipherment
	}
	if spec.isCA {
		ku |= x509.KeyUsageCertSign
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject: pkix.Name{
			CommonName: spec.cn,
		},
		DNSNames:              spec.dnsNames,
		NotBefore:             spec.nb.UTC(),
		NotAfter:              spec.na.UTC(),
		KeyUsage:              ku,
		ExtKeyUsage:           spec.ekus,
		BasicConstraintsValid: true,
		IsCA:                  spec.isCA,
		SubjectKeyId:          computeSubjectKeyID(t, priv.Public()),
		IssuingCertificateURL: spec.aiaURLs,
		SignatureAlgorithm:    spec.sigAlg,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, priv.Public(), issuer.priv)
	if err != nil {
		t.Fatalf("CreateCertificate leaf(%s): %v", spec.cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate leaf(%s): %v", spec.cn, err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return testPKICert{cert: cert, priv: priv, pem: pemText}
}

func newSharedStorePools(roots []*x509.Certificate, ints []*x509.Certificate) *StorePools {
	rootPool := x509.NewCertPool()
	for _, r := range roots {
		rootPool.AddCert(r)
	}
	intPool := x509.NewCertPool()
	for _, ic := range ints {
		intPool.AddCert(ic)
	}
	return &StorePools{
		Chrome:            rootPool,
		Apple:             rootPool,
		Microsoft:         rootPool,
		Mozilla:           rootPool,
		IntermediatePool:  intPool,
		IntermediateCerts: slices.Clone(ints),
	}
}

func toCCADBEntry(tc testPKICert) CCADBEntry {
	sum := sha256.Sum256(tc.cert.Raw)
	return CCADBEntry{
		SHA256:    fmt.Sprintf("%064X", sum),
		CAOwner:   "Offline Test Authority",
		SubjectCN: tc.cert.Subject.CommonName,
		NotBefore: tc.cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  tc.cert.NotAfter.UTC().Format(time.RFC3339),
		PEM:       strings.TrimSpace(tc.pem),
	}
}

func assertAllFiveVerdicts(t *testing.T, res *PKIResult, want P256ProgramVerdict) {
	t.Helper()
	checks := []struct {
		name string
		got  P256ProgramVerdict
	}{
		{"Windows20270223", res.Windows20270223},
		{"Chrome20270315", res.Chrome20270315},
		{"Edge20270315", res.Edge20270315},
		{"Firefox20270315", res.Firefox20270315},
		{"Apple20270315", res.Apple20270315},
	}
	for _, c := range checks {
		if c.got != want {
			t.Fatalf("%s = %q, want %q (storeDetails=%+v)", c.name, c.got, want, res.StoreDetails)
		}
	}
}

func TestInspectLeafKey(t *testing.T) {
	t.Parallel()
	keys := getSharedPKIKeys(t)

	keyCases := []struct {
		name      string
		pub       any
		wantPQC   bool
		wantRisk  string
		wantBits  int
		wantToken string
	}{
		{name: "RSA_2048", pub: &keys.leafRSA2048.PublicKey, wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 2048, wantToken: "RSA-2048"},
		{name: "RSA_1024", pub: &keys.leafRSA1024.PublicKey, wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 1024, wantToken: "RSA-1024"},
		{name: "ECDSA_P256", pub: &keys.leafP256.PublicKey, wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 256, wantToken: "ECDSA-P256"},
		{name: "ECDSA_P384", pub: &keys.leafP384.PublicKey, wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 384, wantToken: "ECDSA-P384"},
		{name: "Ed25519", pub: keys.leafEd25519.Public(), wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 256, wantToken: "Ed25519"},
		{name: "ECDH_X25519", pub: keys.leafECDHX25519.PublicKey(), wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 256, wantToken: "ECDH-X25519"},
		{name: "ECDH_P256", pub: keys.leafECDHP256.PublicKey(), wantPQC: false, wantRisk: "SHOR_BROKEN", wantBits: 256, wantToken: "ECDH-P256"},
		{name: "ML_DSA_44", pub: keys.leafMLDSA44.PublicKey(), wantPQC: true, wantRisk: "QUANTUM_RESISTANT", wantBits: 0, wantToken: "ML-DSA-44"},
		{name: "ML_DSA_65", pub: keys.leafMLDSA65.PublicKey(), wantPQC: true, wantRisk: "QUANTUM_RESISTANT", wantBits: 0, wantToken: "ML-DSA-65"},
		{name: "ML_DSA_87", pub: keys.leafMLDSA87.PublicKey(), wantPQC: true, wantRisk: "QUANTUM_RESISTANT", wantBits: 0, wantToken: "ML-DSA-87"},
		{name: "Nil_Unknown", pub: nil, wantPQC: false, wantRisk: "UNKNOWN", wantBits: 0, wantToken: ""},
	}

	for _, tc := range keyCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			info := InspectLeafKey(tc.pub)
			if info.IsPQC != tc.wantPQC {
				t.Fatalf("IsPQC = %v, want %v (%+v)", info.IsPQC, tc.wantPQC, info)
			}
			if info.QuantumRisk != tc.wantRisk {
				t.Fatalf("QuantumRisk = %q, want %q (%+v)", info.QuantumRisk, tc.wantRisk, info)
			}
			if tc.wantBits > 0 && info.Bits != tc.wantBits {
				t.Fatalf("Bits = %d, want %d (%+v)", info.Bits, tc.wantBits, info)
			}
			if tc.wantToken != "" && info.Detail != tc.wantToken {
				t.Fatalf("Detail = %q, want %q (%+v)", info.Detail, tc.wantToken, info)
			}
		})
	}

	t.Run("IsECDSAP256Cert_helper", func(t *testing.T) {
		t.Parallel()
		caNB := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		caNA := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		cP256 := makeTestCACert(t, keys.rootP256, nil, "P256 Check", caNB, caNA, nil)
		cP384 := makeTestCACert(t, keys.rootP384, nil, "P384 Check", caNB, caNA, nil)
		cRSA := makeTestCACert(t, keys.rootRSA4096, nil, "RSA Check", caNB, caNA, nil)

		if IsECDSAP256Cert(nil) {
			t.Fatalf("IsECDSAP256Cert(nil) = true, want false")
		}
		if !IsECDSAP256Cert(cP256.cert) {
			t.Fatalf("IsECDSAP256Cert(P-256) = false, want true")
		}
		if IsECDSAP256Cert(cP384.cert) {
			t.Fatalf("IsECDSAP256Cert(P-384) = true, want false")
		}
		if IsECDSAP256Cert(cRSA.cert) {
			t.Fatalf("IsECDSAP256Cert(RSA-4096) = true, want false")
		}
		if ChainHasAnyP256CA(nil) {
			t.Fatalf("ChainHasAnyP256CA(nil) = true, want false")
		}
		if ChainHasP256RootOnly(nil) {
			t.Fatalf("ChainHasP256RootOnly(nil) = true, want false")
		}
		if ChainHasAnyP256CA([]*x509.Certificate{cP256.cert, cRSA.cert}) {
			t.Fatalf("ChainHasAnyP256CA([leafP256, rootRSA]) = true, want false")
		}
		if ChainHasP256RootOnly([]*x509.Certificate{cP256.cert, cRSA.cert}) {
			t.Fatalf("ChainHasP256RootOnly([leafP256, rootRSA]) = true, want false")
		}
	})

	// Verify AnalyzePKI flags leaf key, BasicConstraints, and EKU anomalies cleanly.
	caNB := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	caNA := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	leafNB := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leafNA := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	root := makeTestCACert(t, keys.rootRSA4096, nil, "Test RSA4096 Root", caNB, caNA, nil)
	intCA := makeTestCACert(t, keys.intP384, &root, "Test P384 Int", caNB, caNA, nil)
	pools := newSharedStorePools([]*x509.Certificate{root.cert}, nil)

	t.Run("AnalyzePKI_flags_WEAK_RSA_UNDER_2048", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA1024, intCA, leafCertSpec{
			cn:       "weak.example.test",
			dnsNames: []string{"weak.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "weak.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !slices.Contains(res.Anomalies, "WEAK_RSA_UNDER_2048") {
			t.Fatalf("Anomalies = %v, want WEAK_RSA_UNDER_2048", res.Anomalies)
		}
		if res.LeafKey.Bits != 1024 || res.LeafKey.IsPQC {
			t.Fatalf("unexpected LeafKey for RSA-1024: %+v", res.LeafKey)
		}
	})

	t.Run("AnalyzePKI_flags_LEAF_IS_CA", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "iscabad.example.test",
			dnsNames: []string{"iscabad.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			isCA:     true,
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "iscabad.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.LeafIsCA {
			t.Fatalf("LeafIsCA = false, want true")
		}
		if !slices.Contains(res.Anomalies, "LEAF_IS_CA") {
			t.Fatalf("Anomalies = %v, want LEAF_IS_CA", res.Anomalies)
		}
	})

	t.Run("AnalyzePKI_flags_MISSING_SERVER_AUTH_EKU", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "smime-eku.example.test",
			dnsNames: []string{"smime-eku.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "smime-eku.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !slices.Contains(res.Anomalies, "MISSING_SERVER_AUTH_EKU") {
			t.Fatalf("Anomalies = %v, want MISSING_SERVER_AUTH_EKU", res.Anomalies)
		}
	})

	t.Run("AnalyzePKI_flags_EMPTY_LEAF_EKU", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "empty-eku.example.test",
			dnsNames: []string{"empty-eku.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     nil,
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "empty-eku.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !slices.Contains(res.Anomalies, "EMPTY_LEAF_EKU") {
			t.Fatalf("Anomalies = %v, want EMPTY_LEAF_EKU", res.Anomalies)
		}
	})

	t.Run("AnalyzePKI_MLDSA65_leaf_cert_key_info", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafMLDSA65, intCA, leafCertSpec{
			cn:       "mldsa.example.test",
			dnsNames: []string{"mldsa.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "mldsa.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.LeafKey.IsPQC || res.LeafKey.QuantumRisk != "QUANTUM_RESISTANT" {
			t.Fatalf("unexpected ML-DSA LeafKey: %+v", res.LeafKey)
		}
	})

	t.Run("AnalyzePKI_empty_chain_errors_without_panic", func(t *testing.T) {
		t.Parallel()
		if _, err := AnalyzePKI(t.Context(), nil, PKIConfig{DNSName: "empty.example.test", Pools: pools, Now: now}); err == nil {
			t.Fatalf("AnalyzePKI(nil) = nil error, want error")
		}
	})

	t.Run("AnalyzePKI_flags_WEAK_SIGNATURE_ALGORITHM", func(t *testing.T) {
		t.Parallel()
		intRSA := makeTestCACert(t, keys.intRSA2048, &root, "Test RSA2048 Int", caNB, caNA, nil)
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intRSA, leafCertSpec{
			cn:       "sha1.example.test",
			dnsNames: []string{"sha1.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			sigAlg:   x509.SHA1WithRSA,
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intRSA.cert}, PKIConfig{
			DNSName:        "sha1.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !slices.Contains(res.Anomalies, "WEAK_SIGNATURE_ALGORITHM") {
			t.Fatalf("Anomalies = %v, want WEAK_SIGNATURE_ALGORITHM", res.Anomalies)
		}
	})

	t.Run("AnalyzePKI_flags_CERT_NOT_YET_VALID", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "future.example.test",
			dnsNames: []string{"future.example.test"},
			nb:       now.Add(24 * time.Hour),
			na:       now.Add(48 * 24 * time.Hour),
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName:        "future.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !slices.Contains(res.Anomalies, "CERT_NOT_YET_VALID") {
			t.Fatalf("Anomalies = %v, want CERT_NOT_YET_VALID", res.Anomalies)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false for not-yet-valid leaf")
		}
	})

	t.Run("AnalyzePKI_rejects_empty_DNSName", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "empty-dns.example.test",
			dnsNames: []string{"empty-dns.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if _, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName: "",
			Pools:   pools,
			Now:     now,
		}); err == nil {
			t.Fatalf("AnalyzePKI(DNSName='') = nil error, want non-nil error")
		}
	})
}

func TestP256CADistrustAndCrossSignMatrix(t *testing.T) {
	t.Parallel()
	keys := getSharedPKIKeys(t)

	rootNB := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	rootNA := time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)
	intNB := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	intNA := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	leafNB := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leafNA := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	rootRSA4096 := makeTestCACert(t, keys.rootRSA4096, nil, "Root RSA4096 Test", rootNB, rootNA, nil)
	rootP384 := makeTestCACert(t, keys.rootP384, nil, "Root P384 Test", rootNB, rootNA, nil)
	rootP256 := makeTestCACert(t, keys.rootP256, nil, "Root P256 Test", rootNB, rootNA, nil)

	intP384UnderRSA := makeTestCACert(t, keys.intP384, &rootRSA4096, "Int P384 Under RSA4096", intNB, intNA, nil)
	intP256UnderP384 := makeTestCACert(t, keys.intP256, &rootP384, "Int P256 Under P384", intNB, intNA, nil)
	intP384UnderP256 := makeTestCACert(t, keys.intP384, &rootP256, "Int P384 Under P256", intNB, intNA, nil)
	intP256UnderP256 := makeTestCACert(t, keys.intP256, &rootP256, "Int P256 Under P256", intNB, intNA, nil)

	// Cross-signed intermediate sharing keys.intCross and Subject CN.
	intCrossByP256 := makeTestCACert(t, keys.intCross, &rootP256, "Int CrossSigned Shared", intNB, intNA, nil)
	intCrossByRSA := makeTestCACert(t, keys.intCross, &rootRSA4096, "Int CrossSigned Shared", intNB, intNA, nil)

	t.Run("P256Leaf_P384Int_RSA4096Root_CleanAllStores", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafP256, intP384UnderRSA, leafCertSpec{
			cn:       "p256leaf.example.test",
			dnsNames: []string{"p256leaf.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootRSA4096.cert}, nil)
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP384UnderRSA.cert, rootRSA4096.cert}, PKIConfig{
			DNSName:        "p256leaf.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true")
		}
		assertAllFiveVerdicts(t, res, VerdictCleanNonP256CA)
		if res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = true, want false")
		}
		if !res.LeafP256Advisory {
			t.Fatalf("LeafP256Advisory = false, want true")
		}
		// Helper sanity check: CA chain has no P-256 CA even though leaf is P-256.
		if ChainHasAnyP256CA([]*x509.Certificate{leaf.cert, intP384UnderRSA.cert, rootRSA4096.cert}) {
			t.Fatalf("ChainHasAnyP256CA = true for P-256 leaf under non-P256 CAs")
		}
	})

	t.Run("RSA3072Leaf_P256Int_P384Root_BrowserBlocked_WindowsClean", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA3072, intP256UnderP384, leafCertSpec{
			cn:       "p256int.example.test",
			dnsNames: []string{"p256int.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootP384.cert}, nil)
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP256UnderP384.cert, rootP384.cert}, PKIConfig{
			DNSName:        "p256int.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.Windows20270223 != VerdictCleanNonP256CA {
			t.Fatalf("Windows20270223 = %q, want %q", res.Windows20270223, VerdictCleanNonP256CA)
		}
		for _, pair := range []struct {
			name    string
			verdict P256ProgramVerdict
			key     string
		}{
			{"Chrome20270315", res.Chrome20270315, "chrome"},
			{"Edge20270315", res.Edge20270315, "edge"},
			{"Firefox20270315", res.Firefox20270315, "firefox"},
			{"Apple20270315", res.Apple20270315, "apple"},
		} {
			if pair.verdict != VerdictBlockedP256CA {
				t.Fatalf("%s = %q, want %q", pair.name, pair.verdict, VerdictBlockedP256CA)
			}
			if gotScope := res.StoreDetails[pair.key].BlockedScope; gotScope != "P256_INTERMEDIATE" {
				t.Fatalf("StoreDetails[%q].BlockedScope = %q, want P256_INTERMEDIATE", pair.key, gotScope)
			}
		}
		if !res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = false, want true")
		}
		if ChainHasP256RootOnly([]*x509.Certificate{leaf.cert, intP256UnderP384.cert, rootP384.cert}) {
			t.Fatalf("ChainHasP256RootOnly = true for P-256 intermediate under P-384 root")
		}
	})

	t.Run("P384Leaf_P384Int_P256Root_BlockedAllFive", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafP384, intP384UnderP256, leafCertSpec{
			cn:       "p256root.example.test",
			dnsNames: []string{"p256root.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		chain := []*x509.Certificate{leaf.cert, intP384UnderP256.cert, rootP256.cert}
		if !ChainHasP256RootOnly(chain) {
			t.Fatalf("ChainHasP256RootOnly = false, want true")
		}
		pools := newSharedStorePools([]*x509.Certificate{rootP256.cert}, nil)
		res, err := AnalyzePKI(t.Context(), chain, PKIConfig{
			DNSName:        "p256root.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		assertAllFiveVerdicts(t, res, VerdictBlockedP256CA)
		if !res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = false, want true")
		}
		for _, store := range []string{"windows", "chrome", "edge", "firefox", "apple"} {
			if gotScope := res.StoreDetails[store].BlockedScope; gotScope != "P256_ROOT_ONLY" {
				t.Fatalf("StoreDetails[%q].BlockedScope = %q, want P256_ROOT_ONLY", store, gotScope)
			}
		}
	})

	t.Run("P384Leaf_P256Int_P256Root_BlockedAllFive", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafP384, intP256UnderP256, leafCertSpec{
			cn:       "p256both.example.test",
			dnsNames: []string{"p256both.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootP256.cert}, nil)
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP256UnderP256.cert, rootP256.cert}, PKIConfig{
			DNSName:        "p256both.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		assertAllFiveVerdicts(t, res, VerdictBlockedP256CA)
		if !res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = false, want true")
		}
		for _, store := range []string{"chrome", "edge", "firefox", "apple"} {
			if gotScope := res.StoreDetails[store].BlockedScope; gotScope != "P256_ROOT_AND_INTERMEDIATE" {
				t.Fatalf("StoreDetails[%q].BlockedScope = %q, want P256_ROOT_AND_INTERMEDIATE", store, gotScope)
			}
		}
	})

	t.Run("CrossSignedIntermediate_SurvivesMixedPaths", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCrossByP256, leafCertSpec{
			cn:       "cross.example.test",
			dnsNames: []string{"cross.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootP256.cert, rootRSA4096.cert}, nil)
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCrossByP256.cert, intCrossByRSA.cert}, PKIConfig{
			DNSName:        "cross.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		assertAllFiveVerdicts(t, res, VerdictCrossSignMixedPaths)
		if res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = true, want false")
		}
		if det := res.StoreDetails["chrome"]; det.UntaintedChains == 0 || det.TaintedChains == 0 {
			t.Fatalf("chrome StoreDetails = %+v, want both UntaintedChains > 0 and TaintedChains > 0", det)
		}
	})

	t.Run("WireP256RootChain_CCADBCrossSignRescue", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCrossByP256, leafCertSpec{
			cn:       "ccadb-cross.example.test",
			dnsNames: []string{"ccadb-cross.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		// Build StorePools from a CCADBBundle via BuildStorePools to test full CCADB bundle parsing too.
		rootEntries := []CCADBEntry{toCCADBEntry(rootP256), toCCADBEntry(rootRSA4096)}
		bundle := &CCADBBundle{
			ChromeRoots:    rootEntries,
			AppleRoots:     rootEntries,
			MicrosoftRoots: rootEntries,
			MozillaRoots:   rootEntries,
			Intermediates:  []CCADBEntry{toCCADBEntry(intCrossByRSA)},
		}
		pools, err := BuildStorePools(bundle)
		if err != nil {
			t.Fatalf("BuildStorePools failed: %v", err)
		}

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intCrossByP256.cert, rootP256.cert}, PKIConfig{
			DNSName:        "ccadb-cross.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.ServerChainIncomplete {
			t.Fatalf("ServerChainIncomplete = true, want false (wire chain verifies to P-256 root)")
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true")
		}
		assertAllFiveVerdicts(t, res, VerdictCrossSignMixedPaths)
		if res.P256AnyBlocked {
			t.Fatalf("P256AnyBlocked = true, want false")
		}
	})

	t.Run("ExpiredLeaf_HostnameMismatch_SelfSignedRootAsLeaf", func(t *testing.T) {
		t.Parallel()
		pools := newSharedStorePools([]*x509.Certificate{rootRSA4096.cert}, nil)

		t.Run("expired_leaf", func(t *testing.T) {
			t.Parallel()
			leaf := makeTestLeafCert(t, keys.leafRSA2048, intP384UnderRSA, leafCertSpec{
				cn:       "expired.example.test",
				dnsNames: []string{"expired.example.test"},
				nb:       time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				na:       time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
				ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP384UnderRSA.cert}, PKIConfig{
				DNSName:        "expired.example.test",
				Cohort:         "global_benchmark",
				TLSReachable:   true,
				TLS13Supported: true,
				PQCStatus:      StatusPQCHybridPreferred,
				Pools:          pools,
				Now:            now,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI failed: %v", err)
			}
			if !res.IsExpired {
				t.Fatalf("IsExpired = false, want true")
			}
			if res.PubliclyTrusted {
				t.Fatalf("PubliclyTrusted = true, want false")
			}
			assertAllFiveVerdicts(t, res, VerdictUntrustedPrivatePKI)
			if res.SC081Compliance != SC081NotApplicablePrivatePKI {
				t.Fatalf("SC081Compliance = %q, want %q", res.SC081Compliance, SC081NotApplicablePrivatePKI)
			}
		})

		t.Run("hostname_mismatch", func(t *testing.T) {
			t.Parallel()
			leaf := makeTestLeafCert(t, keys.leafRSA2048, intP384UnderRSA, leafCertSpec{
				cn:       "other.example.test",
				dnsNames: []string{"other.example.test"},
				nb:       leafNB,
				na:       leafNA,
				ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP384UnderRSA.cert}, PKIConfig{
				DNSName:        "target.example.test",
				Cohort:         "global_benchmark",
				TLSReachable:   true,
				TLS13Supported: true,
				PQCStatus:      StatusPQCHybridPreferred,
				Pools:          pools,
				Now:            now,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI failed: %v", err)
			}
			if res.HostnameMatch {
				t.Fatalf("HostnameMatch = true, want false")
			}
			if res.PubliclyTrusted {
				t.Fatalf("PubliclyTrusted = true, want false")
			}
			assertAllFiveVerdicts(t, res, VerdictUntrustedPrivatePKI)
			if res.SC081Compliance != SC081NotApplicablePrivatePKI {
				t.Fatalf("SC081Compliance = %q, want %q", res.SC081Compliance, SC081NotApplicablePrivatePKI)
			}
		})

		t.Run("self_signed_root_as_leaf_single_cert", func(t *testing.T) {
			t.Parallel()
			privateSelf := makeTestCACert(t, keys.leafP384, nil, "private.example.test", leafNB, leafNA, nil)
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{privateSelf.cert}, PKIConfig{
				DNSName:        "private.example.test",
				Cohort:         "global_benchmark",
				TLSReachable:   true,
				TLS13Supported: true,
				PQCStatus:      StatusPQCHybridPreferred,
				Pools:          pools,
				Now:            now,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI failed: %v", err)
			}
			if res.PubliclyTrusted {
				t.Fatalf("PubliclyTrusted = true, want false")
			}
			assertAllFiveVerdicts(t, res, VerdictUntrustedPrivatePKI)
			if res.SC081Compliance != SC081NotApplicablePrivatePKI {
				t.Fatalf("SC081Compliance = %q, want %q", res.SC081Compliance, SC081NotApplicablePrivatePKI)
			}
			if res.LifecycleAgilityTier != AgilityNotApplicablePrivatePKI {
				t.Fatalf("LifecycleAgilityTier = %q, want %q", res.LifecycleAgilityTier, AgilityNotApplicablePrivatePKI)
			}
		})
	})

	t.Run("IncompleteServerChain_RescuedByCCADBIntermediatePool", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intP384UnderRSA, leafCertSpec{
			cn:       "incomplete.example.test",
			dnsNames: []string{"incomplete.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootRSA4096.cert}, []*x509.Certificate{intP384UnderRSA.cert})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "incomplete.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			AIAFetch:       false,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.ServerChainIncomplete {
			t.Fatalf("ServerChainIncomplete = false, want true")
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true")
		}
		assertAllFiveVerdicts(t, res, VerdictCleanNonP256CA)
	})

	t.Run("AppleJan15SigningBanDetector", func(t *testing.T) {
		t.Parallel()
		pools := newSharedStorePools([]*x509.Certificate{rootP384.cert}, nil)
		evalTime := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
		leafEnd := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

		t.Run("issued_after_jan15_2027_violates", func(t *testing.T) {
			t.Parallel()
			leaf := makeTestLeafCert(t, keys.leafRSA2048, intP256UnderP384, leafCertSpec{
				cn:       "apple-viol.example.test",
				dnsNames: []string{"apple-viol.example.test"},
				nb:       time.Date(2027, 1, 16, 0, 0, 0, 0, time.UTC),
				na:       leafEnd,
				ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP256UnderP384.cert}, PKIConfig{
				DNSName:        "apple-viol.example.test",
				Cohort:         "global_benchmark",
				TLSReachable:   true,
				TLS13Supported: true,
				PQCStatus:      StatusPQCHybridPreferred,
				Pools:          pools,
				Now:            evalTime,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI failed: %v", err)
			}
			if !res.PubliclyTrusted {
				t.Fatalf("PubliclyTrusted = false, want true")
			}
			if !res.AppleJan15SigningViol {
				t.Fatalf("AppleJan15SigningViol = false, want true for NotBefore=2027-01-16")
			}
		})

		t.Run("issued_before_jan15_2027_grandfathered", func(t *testing.T) {
			t.Parallel()
			leaf := makeTestLeafCert(t, keys.leafRSA2048, intP256UnderP384, leafCertSpec{
				cn:       "apple-ok.example.test",
				dnsNames: []string{"apple-ok.example.test"},
				nb:       time.Date(2027, 1, 14, 23, 59, 59, 0, time.UTC),
				na:       leafEnd,
				ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, intP256UnderP384.cert}, PKIConfig{
				DNSName:        "apple-ok.example.test",
				Cohort:         "global_benchmark",
				TLSReachable:   true,
				TLS13Supported: true,
				PQCStatus:      StatusPQCHybridPreferred,
				Pools:          pools,
				Now:            evalTime,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI failed: %v", err)
			}
			if !res.PubliclyTrusted {
				t.Fatalf("PubliclyTrusted = false, want true")
			}
			if res.AppleJan15SigningViol {
				t.Fatalf("AppleJan15SigningViol = true, want false for NotBefore=2027-01-14T23:59:59Z")
			}
		})
	})

	t.Run("SelfSignedP256RootAsLeaf_TrustedChromeOnly", func(t *testing.T) {
		t.Parallel()
		selfKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(P256): %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: randomSerial(t),
			Subject: pkix.Name{
				Organization: []string{"Self-Signed P256 Root"},
				CommonName:   "selfp256.example.test",
			},
			DNSNames:              []string{"selfp256.example.test"},
			NotBefore:             leafNB,
			NotAfter:              leafNA,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          computeSubjectKeyID(t, &selfKey.PublicKey),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &selfKey.PublicKey, selfKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		selfCert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}

		if !ChainHasAnyP256CA([]*x509.Certificate{selfCert}) {
			t.Fatalf("ChainHasAnyP256CA([selfP256Root]) = false, want true")
		}
		if !ChainHasP256RootOnly([]*x509.Certificate{selfCert}) {
			t.Fatalf("ChainHasP256RootOnly([selfP256Root]) = false, want true")
		}

		chromeOnly := x509.NewCertPool()
		chromeOnly.AddCert(selfCert)
		pools := &StorePools{
			Chrome:    chromeOnly,
			Apple:     x509.NewCertPool(),
			Microsoft: x509.NewCertPool(),
			Mozilla:   x509.NewCertPool(),
		}

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{selfCert}, PKIConfig{
			DNSName:        "selfp256.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true")
		}
		if res.Chrome20270315 != VerdictBlockedP256CA {
			t.Fatalf("Chrome20270315 = %q, want %q", res.Chrome20270315, VerdictBlockedP256CA)
		}
		for store, det := range res.StoreDetails {
			if det.FullTrusted && det.Verdict != VerdictBlockedP256CA {
				t.Fatalf("trusted store %q verdict = %q, want %q", store, det.Verdict, VerdictBlockedP256CA)
			}
		}
		if len(res.CACerts) != 1 {
			t.Fatalf("len(res.CACerts) = %d, want 1 (%+v)", len(res.CACerts), res.CACerts)
		}
	})

	t.Run("TwoIntermediateChain_P384Direct_P256Parent_AppleJan15False", func(t *testing.T) {
		t.Parallel()
		int2P256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(P256): %v", err)
		}
		int1P384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(P384): %v", err)
		}
		int2P256 := makeTestCACert(t, int2P256Key, &rootP384, "Int2 P256 Under Root P384", intNB, intNA, nil)
		int1P384 := makeTestCACert(t, int1P384Key, &int2P256, "Int1 P384 Under Int2 P256", intNB, intNA, nil)

		evalTime := time.Date(2027, 1, 25, 0, 0, 0, 0, time.UTC)
		leaf := makeTestLeafCert(t, keys.leafRSA2048, int1P384, leafCertSpec{
			cn:       "two-int.example.test",
			dnsNames: []string{"two-int.example.test"},
			nb:       time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC),
			na:       time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootP384.cert}, nil)
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert, int1P384.cert, int2P256.cert}, PKIConfig{
			DNSName:        "two-int.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			Now:            evalTime,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.Windows20270223 != VerdictCleanNonP256CA {
			t.Fatalf("Windows20270223 = %q, want %q", res.Windows20270223, VerdictCleanNonP256CA)
		}
		for _, pair := range []struct {
			name string
			got  P256ProgramVerdict
		}{
			{"Chrome20270315", res.Chrome20270315},
			{"Edge20270315", res.Edge20270315},
			{"Firefox20270315", res.Firefox20270315},
			{"Apple20270315", res.Apple20270315},
		} {
			if pair.got != VerdictBlockedP256CA {
				t.Fatalf("%s = %q, want %q", pair.name, pair.got, VerdictBlockedP256CA)
			}
		}
		if res.AppleJan15SigningViol {
			t.Fatalf("AppleJan15SigningViol = true, want false (direct issuer Int1_P384 is not P-256)")
		}
	})

	t.Run("ManualStorePools_IntermediatePoolOnly_RescuesChain", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intP384UnderRSA, leafCertSpec{
			cn:       "manual-pool.example.test",
			dnsNames: []string{"manual-pool.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		pools := newSharedStorePools([]*x509.Certificate{rootRSA4096.cert}, []*x509.Certificate{intP384UnderRSA.cert})
		pools.IntermediateCerts = nil // Deliberately nil slice, IntermediatePool-only

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "manual-pool.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			AIAFetch:       false,
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.ServerChainIncomplete {
			t.Fatalf("ServerChainIncomplete = false, want true")
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true")
		}
		assertAllFiveVerdicts(t, res, VerdictCleanNonP256CA)
	})
}

func TestEvalSC081v3Boundaries(t *testing.T) {
	t.Parallel()

	day := 24 * time.Hour

	cases := []struct {
		name           string
		nb             time.Time
		na             time.Time
		trusted        bool
		wantComp       SC081Compliance
		wantTier       LifecycleAgilityTier
		wantSecs       int64
		wantCapDays    int
		wantBackdate   bool
		wantAnomaly    string
		forbidBackdate bool
	}{
		{
			name:        "2026_03_15_200d_minus_1s_exceeds_should_buffer",
			nb:          time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC).Add(200*day - time.Second),
			trusted:     true,
			wantComp:    SC081ExceedsShouldBuffer,
			wantTier:    AgilityManualRiskGT100D,
			wantSecs:    17280000,
			wantCapDays: 200,
		},
		{
			name:        "2026_03_15_200d_exact_delta_violates_must_cap",
			nb:          time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC).Add(200 * day),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantTier:    AgilityManualRiskGT100D,
			wantSecs:    17280001,
			wantCapDays: 200,
		},
		{
			name:           "2026_03_15_199d_minus_1s_compliant_with_tier",
			nb:             time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC),
			na:             time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC).Add(199*day - time.Second),
			trusted:        true,
			wantComp:       SC081CompliantWithTier,
			wantTier:       AgilityManualRiskGT100D,
			wantSecs:       199 * 86400,
			wantCapDays:    200,
			forbidBackdate: true,
		},
		{
			name:        "2027_03_15_100d_minus_1s_exceeds_should_buffer",
			nb:          time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC).Add(100*day - time.Second),
			trusted:     true,
			wantComp:    SC081ExceedsShouldBuffer,
			wantTier:    AgilityReadyFor100D,
			wantSecs:    100 * 86400,
			wantCapDays: 100,
		},
		{
			name:        "2027_03_15_100d_exact_delta_violates_must_cap",
			nb:          time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC).Add(100 * day),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantTier:    AgilityManualRiskGT100D,
			wantSecs:    100*86400 + 1,
			wantCapDays: 100,
		},
		{
			name:        "2027_03_16_101d_violates_must_cap",
			nb:          time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC).Add(101 * day),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantTier:    AgilityManualRiskGT100D,
			wantSecs:    101*86400 + 1,
			wantCapDays: 100,
		},
		{
			name:        "2029_03_15_47d_minus_1s_exceeds_should_buffer",
			nb:          time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC).Add(47*day - time.Second),
			trusted:     true,
			wantComp:    SC081ExceedsShouldBuffer,
			wantTier:    AgilityReadyFor47D,
			wantSecs:    47 * 86400,
			wantCapDays: 47,
		},
		{
			name:        "2029_03_15_47d_exact_delta_violates_must_cap",
			nb:          time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC).Add(47 * day),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantSecs:    4060801,
			wantCapDays: 47,
		},
		{
			name:         "2026_03_14_pre_cutoff_397d_compliant_with_backdate_note",
			nb:           time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC),
			na:           time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC).Add(397*day - time.Second),
			trusted:      true,
			wantComp:     SC081CompliantWithTier,
			wantTier:     AgilityManualRiskGT100D,
			wantSecs:     397 * 86400,
			wantCapDays:  398,
			wantBackdate: true,
		},
		{
			name:        "inverted_validity_violates_and_flags_anomaly",
			nb:          time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC),
			na:          time.Date(2026, 6, 14, 0, 0, 0, 0, time.UTC),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantTier:    AgilityManualRiskGT100D,
			wantAnomaly: "INVERTED_CERT_VALIDITY",
		},
		{
			name:        "subsecond_inverted_validity_violates_with_negative_span",
			nb:          time.Date(2026, 6, 15, 0, 0, 0, 500_000_000, time.UTC),
			na:          time.Date(2026, 6, 15, 0, 0, 0, 400_000_000, time.UTC),
			trusted:     true,
			wantComp:    SC081ViolatesMustCap,
			wantTier:    AgilityManualRiskGT100D,
			wantAnomaly: "INVERTED_CERT_VALIDITY",
		},
		{
			name:         "exact_48h_before_cutoff_has_backdate_note",
			nb:           time.Date(2026, 3, 13, 0, 0, 0, 0, time.UTC),
			na:           time.Date(2026, 3, 13, 0, 0, 0, 0, time.UTC).Add(397*day - time.Second),
			trusted:      true,
			wantComp:     SC081CompliantWithTier,
			wantTier:     AgilityManualRiskGT100D,
			wantSecs:     397 * 86400,
			wantCapDays:  398,
			wantBackdate: true,
		},
		{
			name:           "just_before_48h_cutoff_no_backdate_note",
			nb:             time.Date(2026, 3, 12, 23, 59, 59, 0, time.UTC),
			na:             time.Date(2026, 3, 12, 23, 59, 59, 0, time.UTC).Add(397*day - time.Second),
			trusted:        true,
			wantComp:       SC081CompliantWithTier,
			wantTier:       AgilityManualRiskGT100D,
			wantSecs:       397 * 86400,
			wantCapDays:    398,
			forbidBackdate: true,
		},
		{
			name:     "untrusted_private_pki_not_applicable",
			nb:       time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			na:       time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC),
			trusted:  false,
			wantComp: SC081NotApplicablePrivatePKI,
			wantTier: AgilityNotApplicablePrivatePKI,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			comp, tier, secs, _, capDays, backdateNote, anoms := EvalSC081v3(tc.nb, tc.na, tc.trusted)
			if comp != tc.wantComp {
				t.Fatalf("compliance = %q, want %q", comp, tc.wantComp)
			}
			if tc.wantTier != "" && tier != tc.wantTier {
				t.Fatalf("tier = %q, want %q", tier, tc.wantTier)
			}
			if tc.name == "2029_03_15_47d_exact_delta_violates_must_cap" && (tier == AgilityReadyFor47D || tier == AgilityNotApplicablePrivatePKI) {
				t.Fatalf("47d+1s inclusive cert got tier = %q, must not be 47D-ready or private-PKI", tier)
			}
			if tc.wantSecs > 0 && secs != tc.wantSecs {
				t.Fatalf("inclusiveSeconds = %d, want %d", secs, tc.wantSecs)
			}
			if tc.name == "subsecond_inverted_validity_violates_with_negative_span" && secs >= 0 {
				t.Fatalf("sub-second inverted inclusiveSeconds = %d, want < 0", secs)
			}
			if tc.wantCapDays > 0 && capDays != tc.wantCapDays {
				t.Fatalf("applicableCapDays = %d, want %d", capDays, tc.wantCapDays)
			}
			if tc.wantBackdate && backdateNote == "" {
				t.Fatalf("NearCutoffBackdateNote = %q, want non-empty near-cutoff warning", backdateNote)
			}
			if tc.forbidBackdate && backdateNote != "" {
				t.Fatalf("NearCutoffBackdateNote = %q, want empty", backdateNote)
			}
			if tc.wantAnomaly != "" && !slices.Contains(anoms, tc.wantAnomaly) {
				t.Fatalf("anomalies = %v, want %q", anoms, tc.wantAnomaly)
			}
		})
	}
}

func TestAIAFetchSecurityAndBounds(t *testing.T) {
	t.Parallel()
	keys := getSharedPKIKeys(t)

	rootNB := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	rootNA := time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)
	intNB := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	intNA := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	leafNB := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leafNA := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	root := makeTestCACert(t, keys.rootRSA4096, nil, "AIA Root RSA4096", rootNB, rootNA, nil)
	intCA := makeTestCACert(t, keys.intP384, &root, "AIA Int P384", intNB, intNA, nil)

	// Pools hold ONLY the root; intermediate is deliberately omitted so only AIA can rescue.
	pools := newSharedStorePools([]*x509.Certificate{root.cert}, nil)

	t.Run("DER_intermediate_rescue", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pkix-cert")
			_, _ = w.Write(intCA.cert.Raw)
		}))
		defer srv.Close()

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-der.example.test",
			dnsNames: []string{"aia-der.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/ca.cer"},
		})

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "aia-der.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			AIAFetch:       true,
			Timeout:        3 * time.Second,
			Now:            now,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.ServerChainIncomplete {
			t.Fatalf("ServerChainIncomplete = false, want true")
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true (AIAErrors=%v)", res.AIAErrors)
		}
		if len(res.AIAFetchedURLs) != 1 {
			t.Fatalf("len(AIAFetchedURLs) = %d, want 1 (%v)", len(res.AIAFetchedURLs), res.AIAFetchedURLs)
		}
		assertAllFiveVerdicts(t, res, VerdictCleanNonP256CA)
	})

	t.Run("PEM_intermediate_rescue", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-pem-file")
			_, _ = w.Write([]byte(intCA.pem))
		}))
		defer srv.Close()

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-pem.example.test",
			dnsNames: []string{"aia-pem.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/ca.pem"},
		})

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "aia-pem.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			AIAFetch:       true,
			Timeout:        3 * time.Second,
			Now:            now,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.ServerChainIncomplete || !res.PubliclyTrusted {
			t.Fatalf("ServerChainIncomplete=%v PubliclyTrusted=%v (AIAErrors=%v)", res.ServerChainIncomplete, res.PubliclyTrusted, res.AIAErrors)
		}
		if len(res.AIAFetchedURLs) != 1 {
			t.Fatalf("len(AIAFetchedURLs) = %d, want 1 (%v)", len(res.AIAFetchedURLs), res.AIAFetchedURLs)
		}
	})

	t.Run("non_HTTP_schemes_blocked", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-scheme.example.test",
			dnsNames: []string{"aia-scheme.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{"ldap://ldap.example.invalid/ca.cer", "file:///etc/passwd"},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:       "aia-scheme.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false")
		}
		if len(res.AIAFetchedURLs) != 0 {
			t.Fatalf("AIAFetchedURLs = %v, want empty", res.AIAFetchedURLs)
		}
		if len(res.AIAErrors) < 2 {
			t.Fatalf("AIAErrors = %v, want both non-HTTP schemes rejected", res.AIAErrors)
		}
	})

	t.Run("non_loopback_SSRF_and_redirects_blocked", func(t *testing.T) {
		t.Parallel()
		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redir-metadata":
				http.Redirect(w, r, "http://169.254.169.254/ca.cer", http.StatusFound)
			case "/redir-file":
				http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer redirSrv.Close()

		urls := []string{
			"http://169.254.169.254/ca.cer",
			redirSrv.URL + "/redir-metadata",
			redirSrv.URL + "/redir-file",
		}
		for _, targetURL := range urls {
			leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
				cn:       "aia-ssrf.example.test",
				dnsNames: []string{"aia-ssrf.example.test"},
				nb:       leafNB,
				na:       leafNA,
				ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				aiaURLs:  []string{targetURL},
			})
			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
				DNSName:       "aia-ssrf.example.test",
				Cohort:        "global_benchmark",
				Pools:         pools,
				AIAFetch:      true,
				Timeout:       2 * time.Second,
				Now:           now,
				allowLoopback: true,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI(%s) failed: %v", targetURL, err)
			}
			if res.PubliclyTrusted {
				t.Fatalf("AnalyzePKI(%s): PubliclyTrusted = true, want false", targetURL)
			}
			if len(res.AIAFetchedURLs) != 0 {
				t.Fatalf("AnalyzePKI(%s): AIAFetchedURLs = %v, want empty", targetURL, res.AIAFetchedURLs)
			}
			if len(res.AIAErrors) == 0 {
				t.Fatalf("AnalyzePKI(%s): expected AIAErrors > 0", targetURL)
			}
		}

		// Loopback URL must also be blocked without connecting when allowLoopback=false.
		var loopbackHits atomic.Int64
		loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loopbackHits.Add(1)
			_, _ = w.Write(intCA.cert.Raw)
		}))
		defer loopbackSrv.Close()

		leafProd := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-prod-ssrf.example.test",
			dnsNames: []string{"aia-prod-ssrf.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{loopbackSrv.URL + "/ca.cer"},
		})
		resProd, err := AnalyzePKI(t.Context(), []*x509.Certificate{leafProd.cert}, PKIConfig{
			DNSName:       "aia-prod-ssrf.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: false,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI(allowLoopback=false) failed: %v", err)
		}
		if resProd.PubliclyTrusted {
			t.Fatalf("allowLoopback=false: PubliclyTrusted = true, want false")
		}
		if len(resProd.AIAErrors) == 0 {
			t.Fatalf("allowLoopback=false: expected AIAErrors > 0")
		}
		if gotHits := loopbackHits.Load(); gotHits != 0 {
			t.Fatalf("allowLoopback=false contacted loopback AIA server %d times, want 0", gotHits)
		}
	})

	t.Run("oversized_response_rejected", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pkix-cert")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 70000))
		}))
		defer srv.Close()

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-big.example.test",
			dnsNames: []string{"aia-big.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/huge.cer"},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:       "aia-big.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false")
		}
		if len(res.AIAErrors) == 0 {
			t.Fatalf("expected AIAErrors > 0 for oversized >65536B response")
		}
	})

	t.Run("non_CA_cert_rejected", func(t *testing.T) {
		t.Parallel()
		nonCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		nonCA := makeTestLeafCert(t, nonCAKey, root, leafCertSpec{
			cn:       "fake-ca.example.test",
			dnsNames: []string{"fake-ca.example.test"},
			nb:       intNB,
			na:       intNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			isCA:     false,
		})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pkix-cert")
			_, _ = w.Write(nonCA.cert.Raw)
		}))
		defer srv.Close()

		leafWithAIA := makeTestLeafCert(t, keys.leafRSA2048, nonCA, leafCertSpec{
			cn:       "aia-nonca.example.test",
			dnsNames: []string{"aia-nonca.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/nonca.cer"},
		})

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leafWithAIA.cert}, PKIConfig{
			DNSName:       "aia-nonca.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false when AIA returns IsCA=false cert")
		}
		if res.Chrome20270315 != VerdictUntrustedPrivatePKI {
			t.Fatalf("Chrome20270315 = %q, want %q", res.Chrome20270315, VerdictUntrustedPrivatePKI)
		}
	})

	t.Run("circular_self_referencing_AIA_loop_bounded", func(t *testing.T) {
		t.Parallel()
		var reqs atomic.Int64
		var loopDER []byte
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs.Add(1)
			w.Header().Set("Content-Type", "application/pkix-cert")
			_, _ = w.Write(loopDER)
		}))
		defer srv.Close()

		loopURL := srv.URL + "/loop.cer"
		loopKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		untrustedRootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		untrustedRoot := makeTestCACert(t, untrustedRootKey, nil, "Untrusted Loop Root", rootNB, rootNA, nil)
		intLoop := makeTestCACert(t, loopKey, &untrustedRoot, "Self-Looping Intermediate", intNB, intNA, []string{loopURL})
		loopDER = intLoop.cert.Raw

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intLoop, leafCertSpec{
			cn:       "aia-loop.example.test",
			dnsNames: []string{"aia-loop.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{loopURL},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		res, err := AnalyzePKI(ctx, []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:       "aia-loop.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false")
		}
		if n := reqs.Load(); n < 1 || n > 4 {
			t.Fatalf("circular AIA request count = %d, want in [1, 4]", n)
		}
	})

	t.Run("AIA_skipped_when_CCADB_pool_already_trusts", func(t *testing.T) {
		t.Parallel()
		var aiaHits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			aiaHits.Add(1)
			_, _ = w.Write(intCA.cert.Raw)
		}))
		defer srv.Close()

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-skip.example.test",
			dnsNames: []string{"aia-skip.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/ca.cer"},
		})
		poolsWithInt := newSharedStorePools([]*x509.Certificate{root.cert}, []*x509.Certificate{intCA.cert})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "aia-skip.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          poolsWithInt,
			AIAFetch:       true,
			Timeout:        2 * time.Second,
			Now:            now,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.PubliclyTrusted || !res.ServerChainIncomplete {
			t.Fatalf("PubliclyTrusted=%v ServerChainIncomplete=%v, want true/true", res.PubliclyTrusted, res.ServerChainIncomplete)
		}
		if got := aiaHits.Load(); got != 0 {
			t.Fatalf("AIA server contacted %d times despite CCADB intermediate pool already trusting all 4 stores", got)
		}
		if len(res.AIAFetchedURLs) != 0 {
			t.Fatalf("AIAFetchedURLs = %v, want empty", res.AIAFetchedURLs)
		}
	})

	t.Run("depth2_AIA_chain_rescue", func(t *testing.T) {
		t.Parallel()
		int2Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		int1Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		var int1DER, int2DER []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pkix-cert")
			switch r.URL.Path {
			case "/int1.cer":
				_, _ = w.Write(int1DER)
			case "/int2.cer":
				_, _ = w.Write(int2DER)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		int2 := makeTestCACert(t, int2Key, &root, "Depth2 Int2", intNB, intNA, nil)
		int1 := makeTestCACert(t, int1Key, &int2, "Depth2 Int1", intNB, intNA, []string{srv.URL + "/int2.cer"})
		int1DER = int1.cert.Raw
		int2DER = int2.cert.Raw

		leaf := makeTestLeafCert(t, keys.leafRSA2048, int1, leafCertSpec{
			cn:       "depth2.example.test",
			dnsNames: []string{"depth2.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/int1.cer"},
		})

		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:        "depth2.example.test",
			Cohort:         "global_benchmark",
			TLSReachable:   true,
			TLS13Supported: true,
			PQCStatus:      StatusPQCHybridPreferred,
			Pools:          pools,
			AIAFetch:       true,
			Timeout:        3 * time.Second,
			Now:            now,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if !res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = false, want true (AIAErrors=%v)", res.AIAErrors)
		}
		if len(res.AIAFetchedURLs) != 2 {
			t.Fatalf("len(AIAFetchedURLs) = %d, want 2 (%v)", len(res.AIAFetchedURLs), res.AIAFetchedURLs)
		}
		assertAllFiveVerdicts(t, res, VerdictCleanNonP256CA)
	})

	t.Run("redirect_hops_and_https_downgrade_blocked", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/h1":
				http.Redirect(w, r, "/h2", http.StatusFound)
			case "/h2":
				http.Redirect(w, r, "/h3", http.StatusFound)
			case "/h3":
				http.Redirect(w, r, "/h4", http.StatusFound)
			case "/h4":
				http.Redirect(w, r, "/ca.cer", http.StatusFound)
			case "/ca.cer":
				_, _ = w.Write(intCA.cert.Raw)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "aia-redir-hops.example.test",
			dnsNames: []string{"aia-redir-hops.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			aiaURLs:  []string{srv.URL + "/h1"},
		})
		res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
			DNSName:       "aia-redir-hops.example.test",
			Cohort:        "global_benchmark",
			Pools:         pools,
			AIAFetch:      true,
			Timeout:       2 * time.Second,
			Now:           now,
			allowLoopback: true,
		})
		if err != nil {
			t.Fatalf("AnalyzePKI failed: %v", err)
		}
		if res.PubliclyTrusted {
			t.Fatalf("PubliclyTrusted = true, want false after >3 redirect hops")
		}
		if len(res.AIAErrors) == 0 {
			t.Fatalf("expected AIAErrors > 0 when redirect hops exceed 3")
		}

		// Verify redirect policy directly for HTTPS -> HTTP downgrade and >3 hops.
		httpsPrev, err := http.NewRequest(http.MethodGet, "https://aia.example.test/start.cer", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		httpNext, err := http.NewRequest(http.MethodGet, "http://aia.example.test/downgrade.cer", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if err := aiaRedirectCheck(httpNext, []*http.Request{httpsPrev}); err == nil {
			t.Fatalf("aiaRedirectCheck(https -> http) = nil, want downgrade rejection error")
		}
		if err := aiaRedirectCheck(httpsPrev, []*http.Request{httpsPrev, httpsPrev, httpsPrev, httpsPrev}); err == nil {
			t.Fatalf("aiaRedirectCheck(4 prior hops) = nil, want redirect hop limit error")
		}
	})

	t.Run("concatenated_DER_PEM_rescue_and_corrupt_payload_fails", func(t *testing.T) {
		t.Parallel()
		int2Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		int1Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		int2 := makeTestCACert(t, int2Key, &root, "Bundle Int2", intNB, intNA, nil)
		int1 := makeTestCACert(t, int1Key, &int2, "Bundle Int1", intNB, intNA, nil)

		derBundle := append(slices.Clone(int1.cert.Raw), int2.cert.Raw...)
		pemBundle := int1.pem + "\n" + int2.pem

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/bundle.der":
				w.Header().Set("Content-Type", "application/pkix-cert")
				_, _ = w.Write(derBundle)
			case "/bundle.pem":
				w.Header().Set("Content-Type", "application/x-pem-file")
				_, _ = w.Write([]byte(pemBundle))
			case "/corrupt.p7c":
				_, _ = w.Write([]byte{0x30, 0x82, 0x00, 0x05, 0x01, 0x02, 0x03})
			case "/corrupt.pem":
				_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		for _, tc := range []struct {
			name        string
			path        string
			wantTrusted bool
		}{
			{name: "concatenated_2cert_DER", path: "/bundle.der", wantTrusted: true},
			{name: "concatenated_2block_PEM", path: "/bundle.pem", wantTrusted: true},
			{name: "corrupt_p7c_DER", path: "/corrupt.p7c", wantTrusted: false},
			{name: "corrupt_PEM", path: "/corrupt.pem", wantTrusted: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				leaf := makeTestLeafCert(t, keys.leafRSA2048, int1, leafCertSpec{
					cn:       "bundle.example.test",
					dnsNames: []string{"bundle.example.test"},
					nb:       leafNB,
					na:       leafNA,
					ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					aiaURLs:  []string{srv.URL + tc.path},
				})
				res, err := AnalyzePKI(t.Context(), []*x509.Certificate{leaf.cert}, PKIConfig{
					DNSName:       "bundle.example.test",
					Cohort:        "global_benchmark",
					Pools:         pools,
					AIAFetch:      true,
					Timeout:       3 * time.Second,
					Now:           now,
					allowLoopback: true,
				})
				if err != nil {
					t.Fatalf("AnalyzePKI failed: %v", err)
				}
				if res.PubliclyTrusted != tc.wantTrusted {
					t.Fatalf("PubliclyTrusted = %v, want %v (AIAErrors=%v)", res.PubliclyTrusted, tc.wantTrusted, res.AIAErrors)
				}
				if tc.wantTrusted && len(res.AIAFetchedURLs) != 1 {
					t.Fatalf("len(AIAFetchedURLs) = %d, want 1", len(res.AIAFetchedURLs))
				}
				if !tc.wantTrusted && len(res.AIAErrors) == 0 {
					t.Fatalf("expected AIAErrors > 0 for corrupt payload %s", tc.path)
				}
			})
		}
	})

	t.Run("cancelled_parent_context_returns_context_canceled", func(t *testing.T) {
		t.Parallel()
		leaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
			cn:       "ctx.example.test",
			dnsNames: []string{"ctx.example.test"},
			nb:       leafNB,
			na:       leafNA,
			ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := AnalyzePKI(ctx, []*x509.Certificate{leaf.cert, intCA.cert}, PKIConfig{
			DNSName: "ctx.example.test",
			Pools:   pools,
			Now:     now,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("AnalyzePKI(cancelled ctx) err = %v, want context.Canceled", err)
		}
	})
}

func TestIndiaCCAScopingAndCertIn(t *testing.T) {
	t.Parallel()
	keys := getSharedPKIKeys(t)

	caNB := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	caNA := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	leafNB := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leafNA := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	root := makeTestCACert(t, keys.rootRSA4096, nil, "India/Global Test Root", caNB, caNA, nil)
	intCA := makeTestCACert(t, keys.intP384, &root, "India/Global Test Int", caNB, caNA, nil)
	pools := newSharedStorePools([]*x509.Certificate{root.cert}, nil)
	rsaLeaf := makeTestLeafCert(t, keys.leafRSA2048, intCA, leafCertSpec{
		cn:       "bank.example.test",
		dnsNames: []string{"bank.example.test"},
		nb:       leafNB,
		na:       leafNA,
		ekus:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})

	assertNoFalseStatutoryLabels := func(t *testing.T, notes []string) {
		t.Helper()
		for _, n := range notes {
			up := strings.ToUpper(n)
			stripped := strings.ReplaceAll(up, "NON-STATUTORY", "")
			if strings.Contains(up, "VIOLAT") || strings.Contains(up, "NON_COMPLIANT") ||
				strings.Contains(up, "MANDATORY") || strings.Contains(up, "ILLEGAL") ||
				strings.Contains(stripped, "STATUTORY") {
				t.Fatalf("CERT-In advisory note unexpectedly contains statutory violation label: %q", n)
			}
		}
	}

	t.Run("non_CCA_cohorts_with_TLS12_never_flagged_as_CCA_violation", func(t *testing.T) {
		t.Parallel()
		for _, cohort := range []string{"global_benchmark", "india_rbi_banks"} {
			status, notes := EvalCCASec34AndCertIn(cohort, true, false, true, false, StatusClassicalTLS12Only)
			if status != CCANotApplicable {
				t.Fatalf("EvalCCASec34AndCertIn(%q) = %q, want %q", cohort, status, CCANotApplicable)
			}
			if len(notes) == 0 {
				t.Fatalf("EvalCCASec34AndCertIn(%q) returned empty CertInAdvisoryNotes", cohort)
			}
			assertNoFalseStatutoryLabels(t, notes)

			res, err := AnalyzePKI(t.Context(), []*x509.Certificate{rsaLeaf.cert, intCA.cert}, PKIConfig{
				DNSName:        "bank.example.test",
				Cohort:         cohort,
				TLSReachable:   true,
				TLS13Supported: false,
				LegacyTLS12:    true,
				PQCStatus:      StatusClassicalTLS12Only,
				Pools:          pools,
				Now:            now,
			})
			if err != nil {
				t.Fatalf("AnalyzePKI(%q) failed: %v", cohort, err)
			}
			if res.CCASec34TLS13Status != CCANotApplicable {
				t.Fatalf("AnalyzePKI(%q).CCASec34TLS13Status = %q, want %q", cohort, res.CCASec34TLS13Status, CCANotApplicable)
			}
			if len(res.CertInAdvisoryNotes) == 0 {
				t.Fatalf("AnalyzePKI(%q).CertInAdvisoryNotes empty, want non-empty", cohort)
			}
			assertNoFalseStatutoryLabels(t, res.CertInAdvisoryNotes)
		}
	})

	t.Run("india_cca_licensed_cas_scoping", func(t *testing.T) {
		t.Parallel()
		stNo13, notesNo13 := EvalCCASec34AndCertIn("india_cca_licensed_cas", true, false, true, false, StatusClassicalTLS12Only)
		if stNo13 != CCANonCompliantNoTLS13 {
			t.Fatalf("CCA status without TLS 1.3 = %q, want %q", stNo13, CCANonCompliantNoTLS13)
		}
		if len(notesNo13) == 0 {
			t.Fatalf("expected non-empty CertInAdvisoryNotes for classical TLS 1.2 CCA target")
		}
		assertNoFalseStatutoryLabels(t, notesNo13)

		stWith13, notesWith13 := EvalCCASec34AndCertIn("india_cca_licensed_cas", true, true, false, true, StatusClassicalTLS13Only)
		if stWith13 != CCACompliantTLS13 {
			t.Fatalf("CCA status with TLS 1.3 = %q, want %q", stWith13, CCACompliantTLS13)
		}
		if len(notesWith13) == 0 {
			t.Fatalf("expected non-empty CertInAdvisoryNotes when classical KEX + P-256 leaf present")
		}
		assertNoFalseStatutoryLabels(t, notesWith13)

		stUnreach, _ := EvalCCASec34AndCertIn("india_cca_licensed_cas", false, false, false, false, StatusUnreachableControlFailed)
		if stUnreach != CCAUnknownUnreachable {
			t.Fatalf("CCA status when unreachable = %q, want %q", stUnreach, CCAUnknownUnreachable)
		}
	})
}
