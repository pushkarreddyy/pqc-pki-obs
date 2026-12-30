package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// TerminationLayer classifies where the observed TLS handshake terminated.
type TerminationLayer string

const (
	TerminationEdgeCDN      TerminationLayer = "EDGE_CDN_TERMINATED"
	TerminationCloudLB      TerminationLayer = "CLOUD_IAAS_OR_LB"
	TerminationOriginDirect TerminationLayer = "ORIGIN_OR_SELF_HOSTED"
)

// OriginPQCVisibility describes whether observed PQC posture reflects the origin or an edge/LB layer.
type OriginPQCVisibility string

const (
	VisibilityMaskedByCDNEdge   OriginPQCVisibility = "MASKED_BY_CDN_EDGE"
	VisibilityCloudLBTerminated OriginPQCVisibility = "CLOUD_LB_TERMINATED"
	VisibilityDirectOrigin      OriginPQCVisibility = "DIRECT_ORIGIN_OBSERVED"
)

const (
	defaultCDNPort    uint16 = 443
	defaultCDNTimeout        = 3 * time.Second
)

// CDNSignal captures a single provider attribution clue with its confidence tier.
type CDNSignal struct {
	Signal   string `json:"signal"`   // "cidr" | "cymru_asn" | "cname" | "http_header" | "cert_meta"
	Provider string `json:"provider"` // "cloudflare" | "cloudfront" | "akamai" | "fastly" | "azure_front_door" | "imperva" | "aws" | "google" | "microsoft"
	Tier     int    `json:"tier"`     // 1 = strong CDN, 2 = corroborating / cloud
	Evidence string `json:"evidence"`
}

// CDNMatcher performs longest-prefix CIDR attribution across synchronized CDN edge ranges.
type CDNMatcher struct {
	providers map[string][]netip.Prefix
}

// CDNConfig configures multi-signal CDN and cloud load-balancer attribution for a pinned IP.
type CDNConfig struct {
	Domain        string
	PinnedIP      netip.Addr
	Port          uint16
	Matcher       *CDNMatcher
	PeerCerts     []*x509.Certificate
	NoHTTP        bool
	RedactEdgePoP bool
	Timeout       time.Duration
	LookupTXTFn   func(ctx context.Context, name string) ([]string, error)
	LookupCNAMEFn func(ctx context.Context, host string) (string, error)
	allowLoopback bool
}

// CDNResult summarizes inferred TLS termination layer, PQC visibility, and supporting signals.
type CDNResult struct {
	TerminationLayer    TerminationLayer    `json:"termination_layer"`
	OriginPQCVisibility OriginPQCVisibility `json:"origin_pqc_visibility"`
	AttributedProvider  string              `json:"attributed_provider,omitempty"`
	MatchedCIDR         string              `json:"matched_cidr,omitempty"`
	OriginASNs          []uint32            `json:"origin_asns,omitempty"`
	BGPPrefix           string              `json:"bgp_prefix,omitempty"`
	CNAME               string              `json:"cname,omitempty"`
	HTTPStatus          int                 `json:"http_status,omitempty"`
	Signals             []CDNSignal         `json:"signals,omitempty"`
	Warnings            []string            `json:"warnings,omitempty"`
}

type asnRule struct {
	provider string
	tier     int
}

var (
	cymruASNMap = map[uint32]asnRule{
		13335:  {provider: "cloudflare", tier: 1},
		54113:  {provider: "fastly", tier: 1},
		20940:  {provider: "akamai", tier: 1},
		16625:  {provider: "akamai", tier: 1},
		35994:  {provider: "akamai", tier: 1},
		12222:  {provider: "akamai", tier: 1},
		16509:  {provider: "aws", tier: 2},
		14618:  {provider: "aws", tier: 2},
		15169:  {provider: "google", tier: 2},
		396982: {provider: "google", tier: 2},
		8075:   {provider: "microsoft", tier: 2},
	}

	cnameSuffixRules = []struct {
		suffix   string
		provider string
	}{
		{"cdn.cloudflare.net", "cloudflare"},
		{"cloudflare.net", "cloudflare"},
		{"cloudfront.net", "cloudfront"},
		{"akamaiedge.net", "akamai"},
		{"edgekey.net", "akamai"},
		{"edgesuite.net", "akamai"},
		{"akamai.net", "akamai"},
		{"akam.net", "akamai"},
		{"fastly.net", "fastly"},
		{"fastlylb.net", "fastly"},
		{"azurefd.net", "azure_front_door"},
		{"impervadns.net", "imperva"},
	}

	signalPriority = map[string]int{
		"cidr":        5,
		"http_header": 4,
		"cymru_asn":   3,
		"cname":       2,
		"cert_meta":   1,
	}
)

// NewCDNMatcher compiles a CDNCIDRsBundle into a prefix matcher validated by address family.
func NewCDNMatcher(bundle *CDNCIDRsBundle) (*CDNMatcher, error) {
	if bundle == nil {
		return nil, errors.New("CDN CIDRs bundle is nil")
	}
	providers := make(map[string][]netip.Prefix, len(bundle.Providers))
	for rawProv, cidrs := range bundle.Providers {
		prov := strings.ToLower(strings.TrimSpace(rawProv))
		if prov == "" {
			return nil, errors.New("CDN provider name cannot be empty")
		}
		v4, err := parseMatcherPrefixes(prov, cidrs.IPv4, false)
		if err != nil {
			return nil, err
		}
		v6, err := parseMatcherPrefixes(prov, cidrs.IPv6, true)
		if err != nil {
			return nil, err
		}
		providers[prov] = append(v4, v6...)
	}
	return &CDNMatcher{providers: providers}, nil
}

func parseMatcherPrefixes(prov string, raw []string, wantV6 bool) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("provider %q invalid CIDR %q: %w", prov, item, err)
		}
		if !p.IsValid() || p.Addr().Is6() != wantV6 {
			return nil, fmt.Errorf("provider %q CIDR %q has unexpected IP family (wantIPv6=%v)", prov, item, wantV6)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Match returns the provider and longest matching CIDR containing addr, breaking ties deterministically.
func (m *CDNMatcher) Match(addr netip.Addr) (provider, prefix string, ok bool) {
	addr = addr.Unmap()
	if m == nil || !addr.IsValid() {
		return "", "", false
	}
	bestBits := -1
	var bestProv string
	var bestPrefix netip.Prefix
	for prov, prefixes := range m.providers {
		for _, p := range prefixes {
			if !p.Contains(addr) {
				continue
			}
			bits := p.Bits()
			if bits > bestBits || (bits == bestBits && prov < bestProv) {
				bestBits = bits
				bestProv = prov
				bestPrefix = p
			}
		}
	}
	if bestBits < 0 {
		return "", "", false
	}
	return bestProv, bestPrefix.String(), true
}

// CymruQueryName returns the Team Cymru IP-to-ASN DNS TXT lookup name for addr.
func CymruQueryName(addr netip.Addr) (string, error) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return "", fmt.Errorf("invalid IP address: %v", addr)
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0]), nil
	}
	const hexDigits = "0123456789abcdef"
	b := addr.As16()
	var sb strings.Builder
	sb.Grow(64 + len("origin6.asn.cymru.com"))
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String(), nil
}

// ParseCymruTXT parses Team Cymru origin ASN DNS TXT record strings.
func ParseCymruTXT(records []string) (asns []uint32, bgpPrefix, country string, err error) {
	if len(records) == 0 {
		return nil, "", "", errors.New("empty Cymru TXT record list")
	}
	sawNA := false
	for _, rec := range records {
		if strings.TrimSpace(rec) == "" {
			continue
		}
		parts := strings.Split(rec, "|")
		for _, tok := range strings.Fields(parts[0]) {
			if strings.EqualFold(tok, "NA") {
				sawNA = true
				continue
			}
			cleanTok := tok
			if len(cleanTok) > 2 && strings.EqualFold(cleanTok[:2], "AS") {
				cleanTok = cleanTok[2:]
			}
			v, parseErr := strconv.ParseUint(cleanTok, 10, 32)
			if parseErr != nil {
				return nil, "", "", fmt.Errorf("invalid Cymru ASN %q: %w", tok, parseErr)
			}
			asn := uint32(v)
			if !slices.Contains(asns, asn) {
				asns = append(asns, asn)
			}
		}
		if bgpPrefix == "" && len(parts) > 1 {
			bgpPrefix = strings.TrimSpace(parts[1])
		}
		if country == "" && len(parts) > 2 {
			country = strings.TrimSpace(parts[2])
		}
	}
	if len(asns) == 0 {
		if sawNA {
			return nil, bgpPrefix, country, nil
		}
		return nil, "", "", errors.New("no valid ASNs found in Cymru TXT records")
	}
	return asns, bgpPrefix, country, nil
}

func (c CDNConfig) checkAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if c.allowLoopback && addr.IsLoopback() {
		return nil
	}
	return ValidatePublicAddr(addr)
}

// AnalyzeCDN runs CIDR, Team Cymru ASN, CNAME, HTTP HEAD, and certificate metadata attribution.
func AnalyzeCDN(ctx context.Context, cfg CDNConfig) (*CDNResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" || strings.ContainsAny(domain, " \t\r\n/:?#\\@[]") || strings.Contains(domain, "://") {
		return nil, fmt.Errorf("invalid domain %q", cfg.Domain)
	}
	host := strings.TrimSuffix(domain, ".")
	if host == "" {
		return nil, fmt.Errorf("invalid domain %q", cfg.Domain)
	}

	ip := cfg.PinnedIP.Unmap()
	if err := cfg.checkAddr(ip); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		cfg.Port = defaultCDNPort
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultCDNTimeout
	}

	res := &CDNResult{}

	// Signal 1: CIDR longest-prefix match against pinned IP.
	if cfg.Matcher != nil {
		if prov, prefix, ok := cfg.Matcher.Match(ip); ok {
			res.MatchedCIDR = prefix
			res.Signals = append(res.Signals, CDNSignal{
				Signal:   "cidr",
				Provider: prov,
				Tier:     1,
				Evidence: prefix,
			})
		}
	}

	// Signal 2: Team Cymru origin ASN DNS TXT lookup.
	if err := collectCymruSignals(ctx, cfg, ip, res); err != nil {
		return nil, err
	}

	// Signal 3: CNAME chain label-boundary attribution.
	if err := collectCNAMESignals(ctx, cfg, host, res); err != nil {
		return nil, err
	}

	// Signal 4: Direct HTTP HEAD / over pinned IP.
	if !cfg.NoHTTP {
		if err := collectHTTPSignals(ctx, cfg, host, ip, res); err != nil {
			return nil, err
		}
	}

	// Signal 5: Corroborating certificate metadata (strictly Tier 2).
	res.Signals = append(res.Signals, collectCertMetaSignals(cfg.PeerCerts)...)

	// Promote Fastly x-served-by: cache-* only when corroborated by non-cert_meta Fastly evidence.
	promoteFastlyServedBy(res.Signals)

	// Aggregate final termination layer and visibility posture.
	classifyCDNResult(res)
	if cfg.RedactEdgePoP {
		redactEdgePoPSignals(res.Signals)
	}
	return res, nil
}

func redactEdgePoPSignals(signals []CDNSignal) {
	for i := range signals {
		if signals[i].Signal != "http_header" {
			continue
		}
		ev := signals[i].Evidence
		switch {
		case strings.HasPrefix(ev, "cf-ray: "):
			val := strings.TrimPrefix(ev, "cf-ray: ")
			var masked []string
			for _, part := range strings.Split(val, ",") {
				p := strings.TrimSpace(part)
				if dash := strings.LastIndexByte(p, '-'); dash >= 0 && dash+1 < len(p) {
					masked = append(masked, p[:dash+1]+"[POP]")
				} else if p != "" {
					masked = append(masked, p)
				}
			}
			if len(masked) > 0 {
				signals[i].Evidence = "cf-ray: " + strings.Join(masked, ", ")
			}
		case strings.HasPrefix(ev, "x-amz-cf-pop: "):
			signals[i].Evidence = "x-amz-cf-pop: [POP]"
		case strings.HasPrefix(ev, "x-served-by: "):
			signals[i].Evidence = "x-served-by: cache-[POP]"
		case strings.HasPrefix(ev, "x-azure-ref: "):
			if bIdx := strings.Index(ev, "Ref B:"); bIdx >= 0 {
				tail := ev[bIdx:]
				if cIdx := strings.Index(tail, "Ref C:"); cIdx >= 0 {
					signals[i].Evidence = ev[:bIdx] + "Ref B: [POP] " + tail[cIdx:]
				} else {
					signals[i].Evidence = ev[:bIdx] + "Ref B: [POP]"
				}
			}
		}
	}
}

func collectCymruSignals(ctx context.Context, cfg CDNConfig, ip netip.Addr, res *CDNResult) error {
	qname, err := CymruQueryName(ip)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("cymru query build: %v", err))
		return nil
	}
	lookupTXT := cfg.LookupTXTFn
	if lookupTXT == nil {
		lookupTXT = net.DefaultResolver.LookupTXT
	}
	tCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	recs, err := lookupTXT(tCtx, qname)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("cymru lookup %s: %v", qname, err))
		return nil
	}
	asns, bgpPrefix, _, err := ParseCymruTXT(recs)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("cymru parse %s: %v", qname, err))
		return nil
	}
	res.OriginASNs = asns
	res.BGPPrefix = bgpPrefix
	for _, asn := range asns {
		rule, ok := cymruASNMap[asn]
		if !ok {
			continue
		}
		ev := fmt.Sprintf("AS%d", asn)
		if bgpPrefix != "" {
			ev = fmt.Sprintf("AS%d (%s)", asn, bgpPrefix)
		}
		res.Signals = append(res.Signals, CDNSignal{
			Signal:   "cymru_asn",
			Provider: rule.provider,
			Tier:     rule.tier,
			Evidence: ev,
		})
	}
	return nil
}

func collectCNAMESignals(ctx context.Context, cfg CDNConfig, host string, res *CDNResult) error {
	lookupCNAME := cfg.LookupCNAMEFn
	if lookupCNAME == nil {
		lookupCNAME = net.DefaultResolver.LookupCNAME
	}
	tCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	cnameRaw, err := lookupCNAME(tCtx, host)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("cname lookup %s: %v", host, err))
		return nil
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cnameRaw)), ".")
	normHost := strings.ToLower(host)
	if norm == "" || norm == normHost {
		return nil
	}
	res.CNAME = norm
	for _, rule := range cnameSuffixRules {
		if norm == rule.suffix || strings.HasSuffix(norm, "."+rule.suffix) {
			res.Signals = append(res.Signals, CDNSignal{
				Signal:   "cname",
				Provider: rule.provider,
				Tier:     1,
				Evidence: norm,
			})
			break
		}
	}
	return nil
}

func collectHTTPSignals(ctx context.Context, cfg CDNConfig, host string, ip netip.Addr, res *CDNResult) error {
	dialer := &net.Dialer{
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
			return cfg.checkAddr(a)
		},
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			tcpNet := "tcp4"
			if ip.Is6() {
				tcpNet = "tcp6"
			}
			return dialer.DialContext(dCtx, tcpNet, netip.AddrPortFrom(ip, cfg.Port).String())
		},
		TLSClientConfig:       &tls.Config{ServerName: host, InsecureSkipVerify: true},
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport:     tr,
		Timeout:       cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	authority := host
	if cfg.Port != 443 {
		authority = net.JoinHostPort(host, strconv.Itoa(int(cfg.Port)))
	} else if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		authority = "[" + host + "]"
	}
	reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, "https://"+authority+"/", nil)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("http head build: %v", err))
		return nil
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errSSRFBlocked) {
			return err
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("http head %s: %v", authority, err))
		return nil
	}
	_ = resp.Body.Close()
	res.HTTPStatus = resp.StatusCode
	res.Signals = append(res.Signals, evalHTTPHeaders(resp.Header)...)
	return nil
}

func headerValue(h http.Header, name string) string {
	vals := h.Values(name)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.Join(vals, ", "))
}

func evalHTTPHeaders(h http.Header) []CDNSignal {
	var signals []CDNSignal
	emit := func(provider string, tier int, hdrName, val string) {
		signals = append(signals, CDNSignal{
			Signal:   "http_header",
			Provider: provider,
			Tier:     tier,
			Evidence: hdrName + ": " + val,
		})
	}

	for _, rule := range []struct {
		header   string
		provider string
	}{
		{"Cf-Ray", "cloudflare"},
		{"Cf-Cache-Status", "cloudflare"},
		{"X-Amz-Cf-Id", "cloudfront"},
		{"X-Amz-Cf-Pop", "cloudfront"},
		{"Akamai-Grn", "akamai"},
		{"Akamai-Cache-Status", "akamai"},
		{"X-Akamai-Transformed", "akamai"},
		{"X-Fastly-Request-Id", "fastly"},
		{"X-Azure-Ref", "azure_front_door"},
		{"X-Iinfo", "imperva"},
	} {
		if v := headerValue(h, rule.header); v != "" {
			emit(rule.provider, 1, strings.ToLower(rule.header), v)
		}
	}

	if v := headerValue(h, "Via"); v != "" {
		low := strings.ToLower(v)
		if strings.Contains(low, "cloudfront") {
			emit("cloudfront", 1, "via", v)
		}
		if strings.Contains(low, "varnish") {
			emit("fastly", 2, "via", v)
		}
	}

	if v := headerValue(h, "X-Served-By"); v != "" {
		for _, tok := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			if strings.HasPrefix(tok, "cache-") {
				emit("fastly", 2, "x-served-by", v)
				break
			}
		}
	}

	if v := headerValue(h, "Server"); v != "" {
		low := strings.ToLower(v)
		if strings.Contains(low, "cloudflare") {
			emit("cloudflare", 2, "server", v)
		}
		if strings.Contains(low, "akamaighost") {
			emit("akamai", 2, "server", v)
		}
		if strings.Contains(low, "awselb") || strings.Contains(low, "amazons3") {
			emit("aws", 2, "server", v)
		}
	}

	return signals
}

type certField struct {
	label  string
	values []string
}

func collectCertMetaSignals(certs []*x509.Certificate) []CDNSignal {
	if len(certs) == 0 || certs[0] == nil {
		return nil
	}
	leaf := certs[0]
	fields := []certField{
		{"leaf.subject.org", leaf.Subject.Organization},
		{"leaf.subject.cn", []string{leaf.Subject.CommonName}},
		{"leaf.san.dns", leaf.DNSNames},
	}
	if len(certs) > 1 && certs[1] != nil {
		fields = append(fields,
			certField{"intermediate.subject.org", certs[1].Subject.Organization},
			certField{"intermediate.subject.cn", []string{certs[1].Subject.CommonName}},
		)
	} else {
		fields = append(fields,
			certField{"leaf.issuer.org", leaf.Issuer.Organization},
			certField{"leaf.issuer.cn", []string{leaf.Issuer.CommonName}},
		)
	}

	providerPatterns := []struct {
		provider string
		substrs  []string
	}{
		{"cloudflare", []string{"cloudflare"}},
		{"cloudfront", []string{"cloudfront.net"}},
		{"akamai", []string{"akamai", "akamaized.net"}},
		{"fastly", []string{"fastly"}},
	}

	var out []CDNSignal
	for _, pp := range providerPatterns {
		if ev := matchCertFields(fields, pp.substrs); ev != "" {
			out = append(out, CDNSignal{
				Signal:   "cert_meta",
				Provider: pp.provider,
				Tier:     2,
				Evidence: ev,
			})
		}
	}
	return out
}

func matchCertFields(fields []certField, substrs []string) string {
	for _, f := range fields {
		for _, val := range f.values {
			low := strings.ToLower(strings.TrimSpace(val))
			if low == "" {
				continue
			}
			for _, sub := range substrs {
				if strings.Contains(low, sub) {
					return f.label + ": " + strings.TrimSpace(val)
				}
			}
		}
	}
	return ""
}

func promoteFastlyServedBy(signals []CDNSignal) {
	corroborated := false
	for _, s := range signals {
		if s.Provider != "fastly" {
			continue
		}
		if s.Signal == "cidr" || s.Signal == "cymru_asn" || s.Signal == "cname" {
			corroborated = true
			break
		}
		if s.Signal == "http_header" && (strings.HasPrefix(s.Evidence, "x-fastly-request-id:") || strings.HasPrefix(s.Evidence, "via:")) {
			corroborated = true
			break
		}
	}
	if !corroborated {
		return
	}
	for i := range signals {
		if signals[i].Provider == "fastly" && signals[i].Signal == "http_header" && strings.HasPrefix(signals[i].Evidence, "x-served-by:") {
			signals[i].Tier = 1
		}
	}
}

func isCloudOnlyProvider(provider string) bool {
	return provider == "aws" || provider == "google" || provider == "microsoft"
}

type providerScore struct {
	provider string
	tier1    int
	tier2    int
	bestRank int
}

func classifyCDNResult(res *CDNResult) {
	cdnScores := make(map[string]*providerScore)
	cloudScores := make(map[string]*providerScore)

	record := func(m map[string]*providerScore, sig CDNSignal) {
		ps, ok := m[sig.Provider]
		if !ok {
			ps = &providerScore{provider: sig.Provider}
			m[sig.Provider] = ps
		}
		if sig.Tier == 1 {
			ps.tier1++
		} else if sig.Tier == 2 {
			ps.tier2++
		}
		if rank := signalPriority[sig.Signal]; rank > ps.bestRank {
			ps.bestRank = rank
		}
	}

	for _, sig := range res.Signals {
		if isCloudOnlyProvider(sig.Provider) {
			record(cloudScores, sig)
		} else {
			record(cdnScores, sig)
		}
	}

	if topCDN, ok := topProvider(cdnScores, func(ps *providerScore) bool {
		return ps.tier1 >= 1 || ps.tier2 >= 2
	}); ok {
		res.TerminationLayer = TerminationEdgeCDN
		res.OriginPQCVisibility = VisibilityMaskedByCDNEdge
		res.AttributedProvider = topCDN
		return
	}

	if topCloud, ok := topProvider(cloudScores, func(ps *providerScore) bool {
		return ps.tier2 >= 1 || ps.tier1 >= 1
	}); ok {
		res.TerminationLayer = TerminationCloudLB
		res.OriginPQCVisibility = VisibilityCloudLBTerminated
		res.AttributedProvider = topCloud
		return
	}

	res.TerminationLayer = TerminationOriginDirect
	res.OriginPQCVisibility = VisibilityDirectOrigin
}

func topProvider(scores map[string]*providerScore, eligible func(*providerScore) bool) (string, bool) {
	var best *providerScore
	for _, ps := range scores {
		if !eligible(ps) {
			continue
		}
		if best == nil ||
			ps.tier1 > best.tier1 ||
			(ps.tier1 == best.tier1 && ps.tier2 > best.tier2) ||
			(ps.tier1 == best.tier1 && ps.tier2 == best.tier2 && ps.bestRank > best.bestRank) ||
			(ps.tier1 == best.tier1 && ps.tier2 == best.tier2 && ps.bestRank == best.bestRank && ps.provider < best.provider) {
			best = ps
		}
	}
	if best == nil {
		return "", false
	}
	return best.provider, true
}
