package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// PQCStatus classifies a target's post-quantum key exchange posture.
type PQCStatus string

const (
	StatusPQCHybridPreferred       PQCStatus = "PQC_HYBRID_PREFERRED"
	StatusPQCSupportedNotPreferred PQCStatus = "PQC_SUPPORTED_NOT_PREFERRED"
	StatusClassicalTLS13Only       PQCStatus = "CLASSICAL_TLS13_ONLY"
	StatusClassicalTLS12Only       PQCStatus = "CLASSICAL_TLS12_ONLY"
	StatusPQCMiddleboxOrMTUDrop    PQCStatus = "PQC_MIDDLEBOX_OR_MTU_DROP"
	StatusUnreachableControlFailed PQCStatus = "UNREACHABLE_CONTROL_FAILED"
)

// DowngradeSurface classifies whether legacy TLS 1.2 fallback is accepted.
type DowngradeSurface string

const (
	DowngradeTLS13Enforced DowngradeSurface = "TLS13_ENFORCED_NO_TLS12"
	DowngradeTLS12Accepted DowngradeSurface = "TLS12_FALLBACK_ACCEPTED"
	DowngradeNotTestedFast DowngradeSurface = "NOT_TESTED_FAST_MODE"
	DowngradeUnknown       DowngradeSurface = "UNKNOWN"
)

// WireTelemetry captures TLS record-level handshake observations.
type WireTelemetry struct {
	ClientHelloBytes      int    `json:"client_hello_bytes"`
	RetryClientHelloBytes int    `json:"retry_client_hello_bytes,omitempty"`
	MultiSegmentCH        bool   `json:"multi_segment_client_hello"`
	HelloRetryRequest     bool   `json:"hello_retry_request"`
	AlertReceived         bool   `json:"alert_received"`
	AlertLevel            uint8  `json:"alert_level,omitempty"`
	AlertDesc             uint8  `json:"alert_desc,omitempty"`
	AlertName             string `json:"alert_name,omitempty"`
	NonTLSResponse        bool   `json:"non_tls_response,omitempty"`
	FailureKind           string `json:"failure_kind,omitempty"`
}

// ProbeAttempt records the outcome and wire telemetry of a single TLS probe.
type ProbeAttempt struct {
	Name        string        `json:"name"`
	Status      string        `json:"status"` // "OK", "FAILED", "NOT_TESTED_FAST_MODE"
	TLSVersion  string        `json:"tls_version,omitempty"`
	VersionCode uint16        `json:"-"`
	CipherSuite string        `json:"cipher_suite,omitempty"`
	CurveID     uint16        `json:"curve_id,omitempty"`
	CurveHex    string        `json:"curve_hex,omitempty"`
	CurveName   string        `json:"curve_name,omitempty"`
	IsPQC       bool          `json:"is_pqc"`
	ALPN        string        `json:"alpn,omitempty"`
	LatencyMs   int64         `json:"latency_ms"`
	Wire        WireTelemetry `json:"wire"`
	Error       string        `json:"error,omitempty"`
}

// ProbeConfig configures target resolution, timing, and probe execution.
type ProbeConfig struct {
	TargetHost     string
	Port           uint16
	Timeout        time.Duration
	ProbeSpacing   time.Duration
	DisableSpacing bool
	Fast           bool
	UseIPv6        bool
	ALPN           []string
	Resolver       *net.Resolver
	allowLoopback  bool // unexported test-only toggle
}

// ProbeResult aggregates all probe attempts, classification, and peer certificates.
type ProbeResult struct {
	Host               string              `json:"host"`
	Port               uint16              `json:"port"`
	PinnedIP           string              `json:"pinned_ip"`
	IPFamily           string              `json:"ip_family"` // "ipv4" or "ipv6"
	HasIPv6            bool                `json:"has_ipv6"`
	PQCStatus          PQCStatus           `json:"pqc_kex_status"`
	DowngradeSurface   DowngradeSurface    `json:"downgrade_surface"`
	FastMode           bool                `json:"fast_mode"`
	LegacyTLS12        bool                `json:"legacy_tls12_supported"`
	NegotiatedTLS      string              `json:"negotiated_tls_version,omitempty"`
	CipherSuite        string              `json:"negotiated_cipher_suite,omitempty"`
	NegotiatedCurve    string              `json:"negotiated_group_name,omitempty"`
	NegotiatedCurveHex string              `json:"negotiated_group_hex,omitempty"`
	ProbeBAlertOrErr   string              `json:"probe_b_alert_or_error,omitempty"`
	ProbeA             ProbeAttempt        `json:"probe_a"`
	ProbeB             ProbeAttempt        `json:"probe_b"`
	ProbeC             ProbeAttempt        `json:"probe_c"`
	ProbeD             ProbeAttempt        `json:"probe_d"`
	Anomalies          []string            `json:"anomalies,omitempty"`
	PeerCerts          []*x509.Certificate `json:"-"`
}

var (
	errSSRFBlocked       = errors.New("non-public IP blocked")
	hrrRandom            = sha256.Sum256([]byte("HelloRetryRequest"))
	dns64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	classicalCurves      = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	hybridCurves         = append([]tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}, classicalCurves...)
	strictPQCurves       = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	blockedCIDRs         = func() (out []netip.Prefix) {
		raw := "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 " +
			"192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 " +
			"203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32 ::/128 ::1/128 ::/96 " +
			"::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2001:2::/48 " +
			"2001:db8::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8"
		for _, f := range strings.Fields(raw) {
			out = append(out, netip.MustParsePrefix(f))
		}
		return out
	}()
)

// ValidatePublicAddr rejects unspecified, loopback, private, zoned, multicast, and RFC 6890 reserved IPs.
func ValidatePublicAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsUnspecified() ||
		addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return fmt.Errorf("%w: %v", errSSRFBlocked, addr)
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %v in %s", errSSRFBlocked, addr, p)
		}
	}
	return nil
}

func (c ProbeConfig) checkAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if c.allowLoopback && addr.IsLoopback() {
		return nil
	}
	return ValidatePublicAddr(addr)
}

func (c ProbeConfig) isValidSynthesizedDNS64(a netip.Addr) bool {
	if c.UseIPv6 || !a.Is6() || !dns64WellKnownPrefix.Contains(a) {
		return false
	}
	b := a.As16()
	v4 := netip.AddrFrom4([4]byte(b[12:16]))
	return c.checkAddr(v4) == nil
}

// IsPQCurve reports whether id is a post-quantum or hybrid KEM group.
func IsPQCurve(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == tls.SecP256r1MLKEM768 ||
		id == tls.SecP384r1MLKEM1024 || id == tls.MLKEM1024
}

// ClassifyPQC classifies PQC support, downgrade surface, legacy TLS 1.2 support, and anomalies.
func ClassifyPQC(a, b, c, d ProbeAttempt, fast bool) (PQCStatus, DowngradeSurface, bool, []string) {
	st, ds := StatusClassicalTLS13Only, DowngradeUnknown
	var anom []string
	aOK, bOK := a.Status == "OK", b.Status == "OK"
	switch {
	case bOK && b.IsPQC:
		st = StatusPQCHybridPreferred
		if aOK && a.VersionCode == tls.VersionTLS12 {
			anom = append(anom, "VERSION_DRIFT_A_TLS12_B_TLS13_PQC")
		} else if a.Status == "FAILED" {
			anom = append(anom, "CLASSICAL_PROBE_A_REJECTED")
		}
	case a.Status == "FAILED" && b.Status == "FAILED":
		st = StatusUnreachableControlFailed
	case aOK && b.Status == "FAILED":
		st = StatusPQCMiddleboxOrMTUDrop
		if b.Wire.AlertReceived {
			anom = append(anom, "PROBE_B_TLS_ALERT_AFTER_CONTROL_OK")
		}
	case bOK && b.VersionCode == tls.VersionTLS12:
		st = StatusClassicalTLS12Only
		if aOK && a.VersionCode == tls.VersionTLS13 {
			anom = append(anom, "PQC_INDUCED_TLS12_DOWNGRADE")
		}
	case fast:
		anom = append(anom, "STRICT_PQC_NOT_TESTED_FAST_MODE")
	case c.Status == "OK" && c.IsPQC:
		st = StatusPQCSupportedNotPreferred
	}
	if a.Status == "FAILED" && bOK && !b.IsPQC {
		anom = append(anom, "CLASSICAL_PROBE_A_FAILED_PROBE_B_OK")
	}
	leg := (aOK && a.VersionCode == tls.VersionTLS12) ||
		(bOK && b.VersionCode == tls.VersionTLS12) ||
		(d.Status == "OK" && d.VersionCode == tls.VersionTLS12)
	if st != StatusUnreachableControlFailed {
		if leg {
			ds = DowngradeTLS12Accepted
		} else if fast {
			ds = DowngradeNotTestedFast
		} else if d.Status == "FAILED" {
			ds = DowngradeTLS13Enforced
		}
	}
	return st, ds, leg, anom
}

type connSniffer struct {
	net.Conn
	mu                         sync.Mutex
	outBuf, inBuf, outHS, inHS []byte
	outBytes                   int
	outDone, inDone, inEnc     bool
	seenTLS13                  bool
	wire                       WireTelemetry
}

func newConnSniffer(c net.Conn) *connSniffer { return &connSniffer{Conn: c} }

func (s *connSniffer) Telemetry() WireTelemetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wire
}

func (s *connSniffer) Write(b []byte) (int, error) {
	n, err := s.Conn.Write(b)
	return s.tap(true, b, n, err)
}

func (s *connSniffer) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	return s.tap(false, b, n, err)
}

func (s *connSniffer) tap(out bool, b []byte, n int, err error) (int, error) {
	if n > 0 {
		s.mu.Lock()
		s.feed(out, b[:n])
		s.mu.Unlock()
	}
	return n, err
}

func (s *connSniffer) feed(out bool, data []byte) {
	buf, done := &s.inBuf, &s.inDone
	if out {
		buf, done = &s.outBuf, &s.outDone
	}
	if *done {
		return
	}
	*buf = append(*buf, data...)
	for len(*buf) > 0 {
		b := *buf
		if b[0] < 0x14 || b[0] > 0x17 || (len(b) > 1 && b[1] != 0x03) || (len(b) > 2 && b[2] > 0x04) {
			s.wire.NonTLSResponse = s.wire.NonTLSResponse || !out
			*done, *buf = true, nil
			return
		}
		if len(b) < 5 {
			return
		}
		typ, n := b[0], int(b[3])<<8|int(b[4])
		if n > 18432 || (n == 0 && typ != 0x17) {
			s.wire.NonTLSResponse = s.wire.NonTLSResponse || !out
			*done, *buf = true, nil
			return
		}
		if len(b) < 5+n {
			return
		}
		pay := b[5 : 5+n]
		if out {
			if typ == 0x17 {
				*done, *buf = true, nil
				return
			}
			if typ == 0x16 {
				s.outHS = append(s.outHS, pay...)
				s.outBytes += 5 + n
				s.drainHS(true)
			}
		} else if typ == 0x17 || (typ == 0x14 && !s.seenTLS13) {
			s.inEnc, s.inDone, s.inBuf, s.inHS = true, true, nil, nil
			return
		} else if !s.inEnc && typ == 0x15 && len(pay) >= 2 {
			if !s.wire.AlertReceived || s.wire.AlertLevel != 2 {
				s.wire.AlertReceived, s.wire.AlertLevel, s.wire.AlertDesc = true, pay[0], pay[1]
				s.wire.AlertName = strings.TrimPrefix(tls.AlertError(pay[1]).Error(), "tls: ")
			}
		} else if !s.inEnc && typ == 0x16 {
			s.inHS = append(s.inHS, pay...)
			s.drainHS(false)
		}
		rem := copy(b, b[5+n:])
		*buf = b[:rem]
	}
}

func (s *connSniffer) drainHS(out bool) {
	hs := &s.inHS
	if out {
		hs = &s.outHS
	}
	for len(*hs) >= 4 {
		b := *hs
		n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if n > 65536 {
			if out {
				s.outDone, s.outHS = true, nil
			} else {
				s.inDone, s.inHS = true, nil
			}
			return
		}
		if len(b) < 4+n {
			return
		}
		ht, msg := b[0], b[4:4+n]
		if out {
			if ht == 0x01 {
				if s.wire.ClientHelloBytes == 0 {
					s.wire.ClientHelloBytes = s.outBytes
				} else {
					s.wire.RetryClientHelloBytes = s.outBytes
				}
				s.wire.MultiSegmentCH = s.wire.ClientHelloBytes > 1460 || s.wire.RetryClientHelloBytes > 1460
			}
			s.outBytes = 0
		} else if ht == 0x02 && len(msg) >= 35 {
			if [32]byte(msg[2:34]) == hrrRandom {
				s.wire.HelloRetryRequest, s.seenTLS13 = true, true
			}
			if off := 38 + int(msg[34]); len(msg) >= off+2 {
				exts := msg[off+2 : min(len(msg), off+2+(int(msg[off])<<8|int(msg[off+1])))]
				for len(exts) >= 4 {
					el := int(exts[2])<<8 | int(exts[3])
					if 4+el > len(exts) {
						break
					}
					if exts[0] == 0x00 && exts[1] == 0x2b && el >= 2 && exts[4] == 0x03 && exts[5] == 0x04 {
						s.seenTLS13 = true
					}
					exts = exts[4+el:]
				}
			}
		}
		rem := copy(b, b[4+n:])
		*hs = b[:rem]
	}
}

func resolveCandidates(ctx context.Context, cfg ProbeConfig) ([]netip.Addr, string, bool, error) {
	host := cfg.TargetHost
	if host == "" || strings.ContainsAny(host, " \t\r\n/") || strings.Contains(host, "://") {
		return nil, "", false, fmt.Errorf("invalid target host: %q", host)
	}
	cand := host
	hasBrackets := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
	if hasBrackets {
		cand = host[1 : len(host)-1]
	} else if strings.ContainsAny(host, "[]") {
		return nil, "", false, fmt.Errorf("invalid target host brackets: %q", host)
	}
	if ip, err := netip.ParseAddr(cand); err == nil {
		if hasBrackets && !ip.Is6() {
			return nil, "", false, fmt.Errorf("invalid bracketed IPv4 target: %q", host)
		}
		ip = ip.Unmap()
		if cfg.allowLoopback && ip.IsLoopback() {
			return []netip.Addr{ip}, cand, ip.Is6(), nil
		}
		if ValidatePublicAddr(ip) != nil {
			return nil, "", false, fmt.Errorf("%w: literal IP rejected: %s", errSSRFBlocked, host)
		}
		return nil, "", false, fmt.Errorf("literal IP target rejected (domain required): %s", host)
	}
	if hasBrackets || strings.Contains(host, ":") {
		return nil, "", false, fmt.Errorf("invalid hostname: %q", host)
	}
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	addrs, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, "", false, err
	}
	var cands []netip.Addr
	var hasV6 bool
	for _, a := range addrs {
		a = a.Unmap()
		if cfg.isValidSynthesizedDNS64(a) {
			continue
		}
		if err := cfg.checkAddr(a); err != nil {
			return nil, "", false, err
		}
		if a.Is6() {
			hasV6 = true
		}
		if (cfg.UseIPv6 && a.Is6()) || (!cfg.UseIPv6 && a.Is4()) {
			cands = append(cands, a)
		}
	}
	if len(cands) == 0 {
		return nil, "", false, fmt.Errorf("no matching IP addresses for %s (ipv6=%v)", host, cfg.UseIPv6)
	}
	return cands, host, hasV6, nil
}

func classifyFailure(err error, wire WireTelemetry, dial bool) string {
	var ne net.Error
	switch {
	case wire.AlertReceived:
		return "TLS_ALERT"
	case wire.NonTLSResponse:
		return "NON_TLS"
	case !dial && strings.Contains(err.Error(), "remote error: tls:"):
		return "TLS_ALERT_ENCRYPTED"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "TIMEOUT"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.Errno(10054)):
		return "TCP_RST"
	case !dial && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)):
		return "EOF_NO_ALERT"
	case dial:
		return "DIAL_ERROR"
	default:
		return "ERROR"
	}
}

func dialProbe(ctx context.Context, cfg ProbeConfig, sni string, ip netip.Addr, name string, minV, maxV uint16, curves []tls.CurveID) (ProbeAttempt, []*x509.Certificate, error) {
	att := ProbeAttempt{Name: name, Status: "FAILED"}
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	dialer := net.Dialer{
		Timeout: cfg.Timeout,
		Control: func(_, addr string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(addr)
			if err != nil {
				return fmt.Errorf("%w: %v", errSSRFBlocked, err)
			}
			a, err := netip.ParseAddr(h)
			if err != nil {
				return fmt.Errorf("%w: %v", errSSRFBlocked, err)
			}
			if err := cfg.checkAddr(a); err != nil {
				return fmt.Errorf("%w: %v", errSSRFBlocked, err)
			}
			return nil
		},
	}
	tcpNet := "tcp4"
	if ip.Is6() {
		tcpNet = "tcp6"
	}
	raw, err := dialer.DialContext(pCtx, tcpNet, netip.AddrPortFrom(ip, cfg.Port).String())
	if err != nil {
		att.LatencyMs, att.Error = time.Since(start).Milliseconds(), err.Error()
		att.Wire.FailureKind = classifyFailure(err, att.Wire, true)
		if errors.Is(err, errSSRFBlocked) {
			return att, nil, err
		}
		return att, nil, nil
	}
	sn := newConnSniffer(raw)
	tc := tls.Client(sn, &tls.Config{
		InsecureSkipVerify: true, ServerName: sni, SessionTicketsDisabled: true,
		ClientSessionCache: nil, NextProtos: cfg.ALPN, MinVersion: minV, MaxVersion: maxV, CurvePreferences: curves,
	})
	err = tc.HandshakeContext(pCtx)
	att.LatencyMs, att.Wire = time.Since(start).Milliseconds(), sn.Telemetry()
	if err != nil {
		_ = tc.Close()
		att.Error, att.Wire.FailureKind = err.Error(), classifyFailure(err, att.Wire, false)
		return att, nil, nil
	}
	cs := tc.ConnectionState()
	_ = tc.Close()
	att.Status, att.VersionCode = "OK", cs.Version
	att.TLSVersion, att.CipherSuite = tls.VersionName(cs.Version), tls.CipherSuiteName(cs.CipherSuite)
	att.CurveID = uint16(cs.CurveID)
	if cs.CurveID != 0 {
		att.CurveHex, att.CurveName = fmt.Sprintf("0x%04x", uint16(cs.CurveID)), cs.CurveID.String()
	}
	att.IsPQC, att.ALPN = IsPQCurve(cs.CurveID), cs.NegotiatedProtocol
	att.Wire.HelloRetryRequest = att.Wire.HelloRetryRequest || cs.HelloRetryRequest
	return att, cs.PeerCertificates, nil
}

func spacedDial(ctx context.Context, cfg ProbeConfig, spacing time.Duration, sni string, ip netip.Addr, name string, minV, maxV uint16, curves []tls.CurveID) (ProbeAttempt, []*x509.Certificate, error) {
	if spacing > 0 {
		t := time.NewTimer(spacing)
		select {
		case <-ctx.Done():
			t.Stop()
			return ProbeAttempt{}, nil, ctx.Err()
		case <-t.C:
		}
	}
	return dialProbe(ctx, cfg, sni, ip, name, minV, maxV, curves)
}

// RunProbe resolves TargetHost safely, executes Probes A-D against a pinned IP, and classifies PQC posture.
func RunProbe(ctx context.Context, cfg ProbeConfig) (*ProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		cfg.Port = 443
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	spacing := cfg.ProbeSpacing
	if cfg.DisableSpacing {
		spacing = 0
	} else if spacing < 500*time.Millisecond {
		spacing = 500 * time.Millisecond
	}
	cands, sni, hasV6, err := resolveCandidates(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pinned := cands[0]
	var probeA ProbeAttempt
	var certsA []*x509.Certificate
	for i := 0; i < min(len(cands), 3); i++ {
		att, certs, ssrfErr := dialProbe(ctx, cfg, sni, cands[i], "probe_a", tls.VersionTLS12, tls.VersionTLS13, classicalCurves)
		if ssrfErr != nil {
			return nil, ssrfErr
		}
		if i == 0 {
			probeA, certsA = att, certs
		}
		if att.Status == "OK" || att.Wire.AlertReceived || att.Wire.NonTLSResponse {
			pinned, probeA, certsA = cands[i], att, certs
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	probeB, certsB, err := spacedDial(ctx, cfg, spacing, sni, pinned, "probe_b", tls.VersionTLS12, tls.VersionTLS13, hybridCurves)
	if err != nil {
		return nil, err
	}
	probeC := ProbeAttempt{Name: "probe_c", Status: "NOT_TESTED_FAST_MODE"}
	probeD := ProbeAttempt{Name: "probe_d", Status: "NOT_TESTED_FAST_MODE"}
	if !cfg.Fast {
		if probeC, _, err = spacedDial(ctx, cfg, spacing, sni, pinned, "probe_c", tls.VersionTLS13, tls.VersionTLS13, strictPQCurves); err != nil {
			return nil, err
		}
		if probeD, _, err = spacedDial(ctx, cfg, spacing, sni, pinned, "probe_d", tls.VersionTLS12, tls.VersionTLS12, classicalCurves); err != nil {
			return nil, err
		}
	}
	st, ds, leg, anom := ClassifyPQC(probeA, probeB, probeC, probeD, cfg.Fast)
	fam := "ipv4"
	if pinned.Is6() {
		fam = "ipv6"
	}
	res := &ProbeResult{
		Host: cfg.TargetHost, Port: cfg.Port, PinnedIP: pinned.String(), IPFamily: fam, HasIPv6: hasV6,
		PQCStatus: st, DowngradeSurface: ds, FastMode: cfg.Fast, LegacyTLS12: leg,
		ProbeA: probeA, ProbeB: probeB, ProbeC: probeC, ProbeD: probeD, Anomalies: anom, PeerCerts: certsA,
	}
	if probeA.Status != "OK" && probeB.Status == "OK" {
		res.PeerCerts = certsB
	}
	neg := probeB
	if neg.Status != "OK" && probeA.Status == "OK" {
		neg = probeA
	}
	if neg.Status == "OK" {
		res.NegotiatedTLS, res.CipherSuite = neg.TLSVersion, neg.CipherSuite
		res.NegotiatedCurve, res.NegotiatedCurveHex = neg.CurveName, neg.CurveHex
	}
	if probeB.Status == "FAILED" {
		if probeB.Wire.AlertName != "" {
			res.ProbeBAlertOrErr = fmt.Sprintf("tls_alert:%s(%d)", probeB.Wire.AlertName, probeB.Wire.AlertDesc)
		} else if probeB.Wire.FailureKind != "" {
			res.ProbeBAlertOrErr = probeB.Wire.FailureKind + ": " + probeB.Error
		} else {
			res.ProbeBAlertOrErr = probeB.Error
		}
	}
	return res, nil
}
