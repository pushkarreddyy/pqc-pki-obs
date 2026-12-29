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
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidatePublicAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		addr    netip.Addr
		wantErr bool
	}{
		// Invalid / zero address
		{name: "invalid_zero_addr", addr: netip.Addr{}, wantErr: true},

		// IPv4 non-public / special-use blocks (RFC 6890)
		{name: "ipv4_this_network", addr: netip.MustParseAddr("0.0.0.1"), wantErr: true},
		{name: "ipv4_rfc1918_10", addr: netip.MustParseAddr("10.0.0.1"), wantErr: true},
		{name: "ipv4_cgnat", addr: netip.MustParseAddr("100.64.0.1"), wantErr: true},
		{name: "ipv4_loopback", addr: netip.MustParseAddr("127.0.0.1"), wantErr: true},
		{name: "ipv4_link_local_metadata", addr: netip.MustParseAddr("169.254.169.254"), wantErr: true},
		{name: "ipv4_rfc1918_172", addr: netip.MustParseAddr("172.16.5.1"), wantErr: true},
		{name: "ipv4_ietf_protocol_192_0_0", addr: netip.MustParseAddr("192.0.0.1"), wantErr: true},
		{name: "ipv4_test_net_1", addr: netip.MustParseAddr("192.0.2.1"), wantErr: true},
		{name: "ipv4_6to4_relay_anycast", addr: netip.MustParseAddr("192.88.99.1"), wantErr: true},
		{name: "ipv4_rfc1918_192", addr: netip.MustParseAddr("192.168.1.1"), wantErr: true},
		{name: "ipv4_benchmarking", addr: netip.MustParseAddr("198.18.0.1"), wantErr: true},
		{name: "ipv4_test_net_2", addr: netip.MustParseAddr("198.51.100.1"), wantErr: true},
		{name: "ipv4_test_net_3", addr: netip.MustParseAddr("203.0.113.1"), wantErr: true},
		{name: "ipv4_multicast", addr: netip.MustParseAddr("224.0.0.1"), wantErr: true},
		{name: "ipv4_reserved_240", addr: netip.MustParseAddr("240.0.0.1"), wantErr: true},
		{name: "ipv4_limited_broadcast", addr: netip.MustParseAddr("255.255.255.255"), wantErr: true},

		// IPv6 non-public / special-use / traps (RFC 6890)
		{name: "ipv6_unspecified", addr: netip.MustParseAddr("::"), wantErr: true},
		{name: "ipv6_loopback", addr: netip.MustParseAddr("::1"), wantErr: true},
		{name: "ipv6_v4compat_loopback_dotted", addr: netip.MustParseAddr("::127.0.0.1"), wantErr: true},
		{name: "ipv6_v4compat_loopback_hex", addr: netip.MustParseAddr("0:0:0:0:0:0:7f00:1"), wantErr: true},
		{name: "ipv6_ula_fc00", addr: netip.MustParseAddr("fc00::1"), wantErr: true},
		{name: "ipv6_ula_fd12", addr: netip.MustParseAddr("fd12::1"), wantErr: true},
		{name: "ipv6_link_local_zoned", addr: netip.MustParseAddr("fe80::1%eth0"), wantErr: true},
		{name: "ipv6_v4mapped_loopback", addr: netip.MustParseAddr("::ffff:127.0.0.1"), wantErr: true},
		{name: "ipv6_v4mapped_metadata", addr: netip.MustParseAddr("::ffff:169.254.169.254"), wantErr: true},
		{name: "ipv6_nat64_well_known", addr: netip.MustParseAddr("64:ff9b::1.2.3.4"), wantErr: true},
		{name: "ipv6_nat64_local_use", addr: netip.MustParseAddr("64:ff9b:1::1"), wantErr: true},
		{name: "ipv6_discard_only", addr: netip.MustParseAddr("100::1"), wantErr: true},
		{name: "ipv6_teredo", addr: netip.MustParseAddr("2001::1"), wantErr: true},
		{name: "ipv6_bmwg", addr: netip.MustParseAddr("2001:2::1"), wantErr: true},
		{name: "ipv6_doc_2001_db8", addr: netip.MustParseAddr("2001:db8::1"), wantErr: true},
		{name: "ipv6_6to4", addr: netip.MustParseAddr("2002::1"), wantErr: true},
		{name: "ipv6_link_local_multicast", addr: netip.MustParseAddr("ff02::1"), wantErr: true},

		// Public IPv4 and IPv6
		{name: "ipv4_public_cloudflare", addr: netip.MustParseAddr("1.1.1.1"), wantErr: false},
		{name: "ipv4_public_google", addr: netip.MustParseAddr("8.8.8.8"), wantErr: false},
		{name: "ipv6_public_cloudflare", addr: netip.MustParseAddr("2606:4700:4700::1111"), wantErr: false},
		{name: "ipv6_public_google", addr: netip.MustParseAddr("2404:6800:4007::1"), wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePublicAddr(tc.addr)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidatePublicAddr(%q) = nil, want non-nil error", tc.addr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidatePublicAddr(%q) = %v, want nil", tc.addr, err)
			}
		})
	}

	t.Run("run_probe_rejects_loopback_when_disallowed", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen loopback: %v", err)
		}
		var accepted atomic.Int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				_ = c.Close()
			}
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			<-done
		})

		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        2 * time.Second,
			DisableSpacing: true,
			allowLoopback:  false,
		})
		if !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("RunProbe(127.0.0.1, allowLoopback=false) err = %v (res=%+v), want errSSRFBlocked", err, res)
		}
		if got := accepted.Load(); got != 0 {
			t.Fatalf("RunProbe dialed loopback %d times despite allowLoopback=false", got)
		}
	})

	t.Run("run_probe_dns_ssrf_aborts_before_dial", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen loopback: %v", err)
		}
		var tcpAccepted atomic.Int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				tcpAccepted.Add(1)
				_ = c.Close()
			}
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			<-done
		})

		resolver := startMinimalDNSServer(t,
			map[string][]netip.Addr{
				"ssrf-v4.example.invalid":        {netip.MustParseAddr("127.0.0.1")},
				"ssrf-mixed-v4.example.invalid":  {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")},
				"ssrf-mixed-v6.example.invalid":  {netip.MustParseAddr("1.1.1.1")},
				"dns64-loopback.example.invalid": {netip.MustParseAddr("1.1.1.1")},
				"dns64.example.test":             {netip.MustParseAddr("104.154.89.105")},
			},
			map[string][]netip.Addr{
				"ssrf-mixed-v6.example.invalid":  {netip.MustParseAddr("::1")},
				"dns64-loopback.example.invalid": {netip.MustParseAddr("64:ff9b::127.0.0.1")},
				"dns64.example.test":             {netip.MustParseAddr("64:ff9b::689a:5969")},
			},
		)

		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		dnsCases := []struct {
			name    string
			host    string
			useIPv6 bool
		}{
			{name: "single_loopback_v4", host: "ssrf-v4.example.invalid", useIPv6: false},
			{name: "mixed_public_and_loopback_v4", host: "ssrf-mixed-v4.example.invalid", useIPv6: false},
			{name: "mixed_v4_1_1_1_1_and_v6_loopback_v4_mode", host: "ssrf-mixed-v6.example.invalid", useIPv6: false},
			{name: "mixed_v4_1_1_1_1_and_v6_loopback_v6_mode", host: "ssrf-mixed-v6.example.invalid", useIPv6: true},
			{name: "dns64_embedded_loopback_rejected_v4_mode", host: "dns64-loopback.example.invalid", useIPv6: false},
		}

		for _, dc := range dnsCases {
			t.Run(dc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				res, err := RunProbe(ctx, ProbeConfig{
					TargetHost:     dc.host,
					Port:           port,
					Timeout:        2 * time.Second,
					DisableSpacing: true,
					UseIPv6:        dc.useIPv6,
					Resolver:       resolver,
					allowLoopback:  false,
				})
				if !errors.Is(err, errSSRFBlocked) {
					t.Fatalf("RunProbe(%q) err = %v (res=%+v), want errors.Is(err, errSSRFBlocked)", dc.host, err, res)
				}
			})
		}
		if got := tcpAccepted.Load(); got != 0 {
			t.Fatalf("RunProbe dialed TCP %d times despite DNS SSRF block", got)
		}

		t.Run("dns64_public_v4_allowed_to_pass_resolution_v4_mode", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			cands, host, hasV6, err := resolveCandidates(ctx, ProbeConfig{
				TargetHost: "dns64.example.test",
				UseIPv6:    false,
				Resolver:   resolver,
			})
			if err != nil {
				t.Fatalf("resolveCandidates(UseIPv6=false) err = %v, want nil", err)
			}
			if host != "dns64.example.test" {
				t.Fatalf("host = %q, want dns64.example.test", host)
			}
			if hasV6 {
				t.Fatalf("hasV6 = true, want false when only DNS64 NAT64 AAAA exists")
			}
			wantCands := []netip.Addr{netip.MustParseAddr("104.154.89.105")}
			if !slices.Equal(cands, wantCands) {
				t.Fatalf("cands = %v, want %v", cands, wantCands)
			}

			if _, _, _, err := resolveCandidates(ctx, ProbeConfig{
				TargetHost: "dns64.example.test",
				UseIPv6:    true,
				Resolver:   resolver,
			}); !errors.Is(err, errSSRFBlocked) {
				t.Fatalf("resolveCandidates(UseIPv6=true) err = %v, want errors.Is(err, errSSRFBlocked)", err)
			}
		})
	})
}

// startMinimalDNSServer serves offline UDP A/AAAA DNS responses on 127.0.0.1:0 via a PreferGo Resolver.
func startMinimalDNSServer(t *testing.T, v4 map[string][]netip.Addr, v6 map[string][]netip.Addr) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(udp 127.0.0.1:0): %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildMinimalDNSResponse(buf[:n], v4, v6)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, peer)
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		wg.Wait()
	})

	dnsAddr := pc.LocalAddr().String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}
}

func buildMinimalDNSResponse(req []byte, v4 map[string][]netip.Addr, v6 map[string][]netip.Addr) []byte {
	if len(req) < 17 {
		return nil
	}
	qdCount := binary.BigEndian.Uint16(req[4:6])
	if qdCount == 0 {
		return nil
	}

	// Parse QNAME labels starting at byte 12.
	off := 12
	var labels []string
	for off < len(req) {
		l := int(req[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(req) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(req[off:off+l])))
		off += l
	}
	if off+4 > len(req) {
		return nil
	}
	qType := binary.BigEndian.Uint16(req[off : off+2])
	qClass := binary.BigEndian.Uint16(req[off+2 : off+4])
	qEnd := off + 4
	qName := strings.Join(labels, ".")

	var answers []netip.Addr
	switch qType {
	case 1: // A
		answers = v4[qName]
	case 28: // AAAA
		answers = v6[qName]
	}

	var resp bytes.Buffer
	// 12-byte DNS header: copy ID, standard response RD=1 RA=1 RCODE=0, QDCOUNT=1, ANCOUNT=len(answers)
	resp.Write(req[:2])
	resp.Write([]byte{0x81, 0x80})
	var counts [8]byte
	binary.BigEndian.PutUint16(counts[0:2], 1)
	binary.BigEndian.PutUint16(counts[2:4], uint16(len(answers)))
	resp.Write(counts[:])
	// Echo original Question section verbatim
	resp.Write(req[12:qEnd])

	for _, addr := range answers {
		// Pointer to QNAME at offset 12 (0xc00c)
		resp.Write([]byte{0xc0, 0x0c})
		var rrMeta [10]byte
		binary.BigEndian.PutUint16(rrMeta[0:2], qType)
		binary.BigEndian.PutUint16(rrMeta[2:4], qClass)
		binary.BigEndian.PutUint32(rrMeta[4:8], 60)
		if qType == 1 && addr.Is4() {
			binary.BigEndian.PutUint16(rrMeta[8:10], 4)
			resp.Write(rrMeta[:])
			a4 := addr.As4()
			resp.Write(a4[:])
		} else if qType == 28 && addr.Is6() {
			binary.BigEndian.PutUint16(rrMeta[8:10], 16)
			resp.Write(rrMeta[:])
			a16 := addr.As16()
			resp.Write(a16[:])
		}
	}
	return resp.Bytes()
}

func TestIsPQCurve(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		id   tls.CurveID
		want bool
	}{
		{name: "X25519MLKEM768", id: tls.X25519MLKEM768, want: true},
		{name: "SecP256r1MLKEM768", id: tls.SecP256r1MLKEM768, want: true},
		{name: "SecP384r1MLKEM1024", id: tls.SecP384r1MLKEM1024, want: true},
		{name: "MLKEM1024", id: tls.MLKEM1024, want: true},
		{name: "X25519", id: tls.X25519, want: false},
		{name: "CurveP256", id: tls.CurveP256, want: false},
		{name: "CurveP384", id: tls.CurveP384, want: false},
		{name: "CurveP521", id: tls.CurveP521, want: false},
		{name: "Zero", id: tls.CurveID(0), want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsPQCurve(tc.id); got != tc.want {
				t.Fatalf("IsPQCurve(%d) = %v, want %v", tc.id, got, tc.want)
			}
		})
	}
}

// buildSyntheticClientHelloRecord constructs a valid-looking TLS record containing
// a ClientHello handshake message whose TLS record payload length equals payloadLen.
func buildSyntheticClientHelloRecord(payloadLen int) []byte {
	hsBodyLen := payloadLen - 4
	rec := make([]byte, 5+payloadLen)
	// TLS record header: Handshake (0x16), legacy TLS 1.0 (0x0301), payloadLen
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	// Handshake header: ClientHello (0x01), 24-bit body length
	rec[5] = 0x01
	rec[6] = byte(hsBodyLen >> 16)
	rec[7] = byte(hsBodyLen >> 8)
	rec[8] = byte(hsBodyLen)
	// ClientHello legacy_version (0x0303) + synthetic deterministic random bytes
	rec[9] = 0x03
	rec[10] = 0x03
	for i := 11; i < len(rec); i++ {
		rec[i] = byte(i)
	}
	return rec
}

// buildSyntheticServerHelloRecord builds a TLS 1.3 ServerHello record with the given 32-byte random.
func buildSyntheticServerHelloRecord(random [32]byte, selectedGroup uint16) []byte {
	var body bytes.Buffer
	// legacy_version (TLS 1.2)
	body.Write([]byte{0x03, 0x03})
	// 32-byte random
	body.Write(random[:])
	// legacy_session_id_echo length = 0
	body.WriteByte(0x00)
	// cipher_suite TLS_AES_128_GCM_SHA256 (0x1301)
	body.Write([]byte{0x13, 0x01})
	// legacy_compression_method = 0
	body.WriteByte(0x00)
	// extensions: supported_versions (6B) + key_share selected_group (6B) = 12B
	var exts [12]byte
	binary.BigEndian.PutUint16(exts[0:2], 0x002b) // supported_versions
	binary.BigEndian.PutUint16(exts[2:4], 2)
	binary.BigEndian.PutUint16(exts[4:6], tls.VersionTLS13)
	binary.BigEndian.PutUint16(exts[6:8], 0x0033) // key_share
	binary.BigEndian.PutUint16(exts[8:10], 2)
	binary.BigEndian.PutUint16(exts[10:12], selectedGroup)

	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body.Write(extLen[:])
	body.Write(exts[:])

	hsLen := body.Len()
	rec := make([]byte, 5+4+hsLen)
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+hsLen))
	rec[5] = 0x02 // ServerHello
	rec[6] = byte(hsLen >> 16)
	rec[7] = byte(hsLen >> 8)
	rec[8] = byte(hsLen)
	copy(rec[9:], body.Bytes())
	return rec
}

func buildSyntheticHRRRecord() []byte {
	hrrRandom := sha256.Sum256([]byte("HelloRetryRequest"))
	return buildSyntheticServerHelloRecord(hrrRandom, uint16(tls.SecP256r1MLKEM768))
}

func buildSyntheticCCSRecord() []byte {
	return []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
}

func buildSyntheticAlertRecord(level, desc uint8) []byte {
	return []byte{0x15, 0x03, 0x03, 0x00, 0x02, level, desc}
}

func TestConnSnifferFragmentationAndWireParsing(t *testing.T) {
	t.Parallel()

	t.Run("outbound_fragmented_client_hello", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		want := buildSyntheticClientHelloRecord(1500) // 5 + 1500 = 1505 bytes
		got := make([]byte, len(want))
		readErr := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(peerConn, got)
			readErr <- err
		}()

		// Write in 1-byte, 3-byte, and varied odd chunks summing to 1505 bytes.
		chunks := []int{1, 3, 1, 5, 7, 11, 13}
		consumed := 41
		for rem := len(want) - consumed; rem > 0; {
			n := 15
			if rem < n {
				n = rem
			}
			chunks = append(chunks, n)
			rem -= n
		}

		offset := 0
		for _, sz := range chunks {
			n, err := sniffer.Write(want[offset : offset+sz])
			if err != nil {
				t.Fatalf("sniffer.Write chunk(%d) failed: %v", sz, err)
			}
			if n != sz {
				t.Fatalf("sniffer.Write chunk(%d) wrote %d bytes", sz, n)
			}
			offset += n
		}
		if err := <-readErr; err != nil {
			t.Fatalf("peer ReadFull failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("forwarded ClientHello bytes mismatch")
		}

		tel := sniffer.Telemetry()
		if tel.ClientHelloBytes != 1505 {
			t.Fatalf("ClientHelloBytes = %d, want 1505", tel.ClientHelloBytes)
		}
		if !tel.MultiSegmentCH {
			t.Fatalf("MultiSegmentCH = false, want true")
		}
	})

	t.Run("inbound_hrr_split_across_two_reads", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		hrr := buildSyntheticHRRRecord()
		// Split right inside the 32-byte HelloRetryRequest magic Random (byte 20).
		split := 20
		writeErr := make(chan error, 1)
		go func() {
			defer peerConn.Close()
			if _, err := peerConn.Write(hrr[:split]); err != nil {
				writeErr <- err
				return
			}
			if _, err := peerConn.Write(hrr[split:]); err != nil {
				writeErr <- err
				return
			}
			writeErr <- nil
		}()

		var got []byte
		buf := make([]byte, 4096)
		reads := 0
		for {
			n, err := sniffer.Read(buf)
			if n > 0 {
				reads++
				got = append(got, buf[:n]...)
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("sniffer.Read failed: %v", err)
			}
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("peer Write failed: %v", err)
		}
		if reads != 2 {
			t.Fatalf("expected 2 Read() calls across pipe, got %d", reads)
		}
		if !bytes.Equal(got, hrr) {
			t.Fatalf("forwarded HRR bytes mismatch")
		}

		tel := sniffer.Telemetry()
		if !tel.HelloRetryRequest {
			t.Fatalf("HelloRetryRequest = false, want true")
		}
		if tel.AlertReceived {
			t.Fatalf("AlertReceived = true, want false")
		}
		if tel.NonTLSResponse {
			t.Fatalf("NonTLSResponse = true, want false")
		}
	})

	t.Run("inbound_hrr_ccs_then_alert_40", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		var wire bytes.Buffer
		wire.Write(buildSyntheticHRRRecord())
		wire.Write(buildSyntheticCCSRecord())
		wire.Write(buildSyntheticAlertRecord(2, 40)) // fatal handshake_failure
		want := wire.Bytes()

		writeErr := make(chan error, 1)
		go func() {
			defer peerConn.Close()
			_, err := peerConn.Write(want)
			writeErr <- err
		}()

		got, err := io.ReadAll(sniffer)
		if err != nil {
			t.Fatalf("io.ReadAll(sniffer) failed: %v", err)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("peer Write failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("forwarded HRR+CCS+Alert bytes mismatch")
		}

		tel := sniffer.Telemetry()
		if !tel.HelloRetryRequest {
			t.Fatalf("HelloRetryRequest = false, want true")
		}
		if !tel.AlertReceived {
			t.Fatalf("AlertReceived = false, want true")
		}
		if tel.AlertLevel != 2 {
			t.Fatalf("AlertLevel = %d, want 2", tel.AlertLevel)
		}
		if tel.AlertDesc != 40 {
			t.Fatalf("AlertDesc = %d, want 40", tel.AlertDesc)
		}
		if tel.AlertName == "" {
			t.Fatalf("AlertName = %q, want non-empty alert name", tel.AlertName)
		}
	})

	t.Run("inbound_close_notify_vs_raw_eof", func(t *testing.T) {
		t.Parallel()

		// Case A: close_notify (0x15, desc 0) -> AlertReceived == true, AlertDesc == 0
		c1, p1 := net.Pipe()
		s1 := newConnSniffer(c1)
		alert := buildSyntheticAlertRecord(1, 0)
		wErr1 := make(chan error, 1)
		go func() {
			defer p1.Close()
			_, err := p1.Write(alert)
			wErr1 <- err
		}()
		if _, err := io.ReadAll(s1); err != nil {
			t.Fatalf("close_notify ReadAll failed: %v", err)
		}
		if err := <-wErr1; err != nil {
			t.Fatalf("close_notify peer Write failed: %v", err)
		}
		tel1 := s1.Telemetry()
		_ = s1.Close()
		if !tel1.AlertReceived || tel1.AlertDesc != 0 {
			t.Fatalf("close_notify telemetry = %+v, want AlertReceived=true and AlertDesc=0", tel1)
		}

		// Case B: raw immediate EOF without alert -> AlertReceived == false
		c2, p2 := net.Pipe()
		s2 := newConnSniffer(c2)
		go func() {
			_ = p2.Close()
		}()
		if _, err := io.ReadAll(s2); err != nil {
			t.Fatalf("raw EOF ReadAll failed: %v", err)
		}
		tel2 := s2.Telemetry()
		_ = s2.Close()
		if tel2.AlertReceived {
			t.Fatalf("raw EOF AlertReceived = true, want false (%+v)", tel2)
		}
		if tel2.NonTLSResponse {
			t.Fatalf("raw EOF NonTLSResponse = true, want false (%+v)", tel2)
		}
	})

	t.Run("inbound_plaintext_http_response", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		httpResp := []byte("HTTP/1.1 400 Bad Request\r\n")
		writeErr := make(chan error, 1)
		go func() {
			defer peerConn.Close()
			_, err := peerConn.Write(httpResp)
			writeErr <- err
		}()

		got, err := io.ReadAll(sniffer)
		if err != nil {
			t.Fatalf("http ReadAll failed: %v", err)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("http peer Write failed: %v", err)
		}
		if !bytes.Equal(got, httpResp) {
			t.Fatalf("forwarded HTTP bytes mismatch")
		}

		tel := sniffer.Telemetry()
		if !tel.NonTLSResponse {
			t.Fatalf("NonTLSResponse = false, want true")
		}
		if tel.AlertReceived {
			t.Fatalf("AlertReceived = true, want false")
		}
	})

	t.Run("inbound_coalesced_hrr_and_certificate_in_one_record", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		hrrRec := buildSyntheticHRRRecord()
		hrrHS := hrrRec[5:] // strip 5-byte TLS record header
		// Dummy TLS 1.3 Certificate handshake message (type 0x0b, 4-byte empty body)
		certHS := []byte{0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}
		combinedHS := append(append([]byte{}, hrrHS...), certHS...)

		rec := make([]byte, 5+len(combinedHS))
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(combinedHS)))
		copy(rec[5:], combinedHS)

		writeErr := make(chan error, 1)
		go func() {
			defer peerConn.Close()
			_, err := peerConn.Write(rec)
			writeErr <- err
		}()

		got, err := io.ReadAll(sniffer)
		if err != nil {
			t.Fatalf("coalesced HRR+Certificate ReadAll failed: %v", err)
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("coalesced peer Write failed: %v", err)
		}
		if !bytes.Equal(got, rec) {
			t.Fatalf("forwarded coalesced record mismatch")
		}

		tel := sniffer.Telemetry()
		if !tel.HelloRetryRequest {
			t.Fatalf("HelloRetryRequest = false, want true")
		}
		if tel.AlertReceived {
			t.Fatalf("AlertReceived = true, want false")
		}
		if tel.NonTLSResponse {
			t.Fatalf("NonTLSResponse = true, want false")
		}
	})

	t.Run("outbound_multi_record_fragmented_client_hello", func(t *testing.T) {
		t.Parallel()
		clientConn, peerConn := net.Pipe()
		sniffer := newConnSniffer(clientConn)
		defer func() {
			_ = sniffer.Close()
			_ = peerConn.Close()
		}()

		fullRec := buildSyntheticClientHelloRecord(1500)
		chHS := fullRec[5:] // 1500-byte ClientHello handshake message
		split := len(chHS) / 2

		wrapTLSHandshake := func(payload []byte) []byte {
			r := make([]byte, 5+len(payload))
			r[0] = 0x16
			r[1] = 0x03
			r[2] = 0x01
			binary.BigEndian.PutUint16(r[3:5], uint16(len(payload)))
			copy(r[5:], payload)
			return r
		}
		rec1 := wrapTLSHandshake(chHS[:split])
		rec2 := wrapTLSHandshake(chHS[split:])
		want := append(append([]byte{}, rec1...), rec2...)

		got := make([]byte, len(want))
		readErr := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(peerConn, got)
			readErr <- err
		}()

		if _, err := sniffer.Write(rec1); err != nil {
			t.Fatalf("Write rec1 failed: %v", err)
		}
		if _, err := sniffer.Write(rec2); err != nil {
			t.Fatalf("Write rec2 failed: %v", err)
		}
		if err := <-readErr; err != nil {
			t.Fatalf("peer ReadFull failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("forwarded multi-record ClientHello mismatch")
		}

		tel := sniffer.Telemetry()
		if tel.ClientHelloBytes != len(want) {
			t.Fatalf("ClientHelloBytes = %d, want %d", tel.ClientHelloBytes, len(want))
		}
		if !tel.MultiSegmentCH {
			t.Fatalf("MultiSegmentCH = false, want true")
		}
	})
}

func makeOKAttempt(name string, version uint16, curve tls.CurveID, isPQC bool) ProbeAttempt {
	verStr := "TLS 1.3"
	cipher := "TLS_AES_128_GCM_SHA256"
	if version == tls.VersionTLS12 {
		verStr = "TLS 1.2"
		cipher = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	}
	return ProbeAttempt{
		Name:        name,
		Status:      "OK",
		TLSVersion:  verStr,
		VersionCode: version,
		CipherSuite: cipher,
		CurveID:     uint16(curve),
		CurveName:   curve.String(),
		IsPQC:       isPQC,
	}
}

func makeFailedAttempt(name string, wire WireTelemetry, errMsg string) ProbeAttempt {
	return ProbeAttempt{
		Name:   name,
		Status: "FAILED",
		Wire:   wire,
		Error:  errMsg,
	}
}

func makeFastSkippedAttempt(name string) ProbeAttempt {
	return ProbeAttempt{
		Name:   name,
		Status: "NOT_TESTED_FAST_MODE",
	}
}

func TestClassifyPQCMatrix(t *testing.T) {
	t.Parallel()

	pqcAttempt := func(name string) ProbeAttempt {
		a := makeOKAttempt(name, tls.VersionTLS13, tls.X25519MLKEM768, true)
		a.CurveHex = "0x11ec"
		return a
	}
	classical13Attempt := func(name string) ProbeAttempt {
		a := makeOKAttempt(name, tls.VersionTLS13, tls.X25519, false)
		a.CurveHex = "0x001d"
		return a
	}
	classical12Attempt := func(name string) ProbeAttempt {
		a := makeOKAttempt(name, tls.VersionTLS12, tls.X25519, false)
		a.CurveHex = "0x001d"
		return a
	}
	alertFail := func(name string, desc uint8, alertName string) ProbeAttempt {
		return makeFailedAttempt(name, WireTelemetry{
			AlertReceived: true,
			AlertLevel:    2,
			AlertDesc:     desc,
			AlertName:     alertName,
			FailureKind:   "TLS_ALERT",
		}, "tls alert: "+alertName)
	}
	silentDrop := func(name, failureKind string) ProbeAttempt {
		return makeFailedAttempt(name, WireTelemetry{
			ClientHelloBytes: 1550,
			MultiSegmentCH:   true,
			AlertReceived:    false,
			FailureKind:      failureKind,
		}, "probe failed: "+failureKind)
	}

	cases := []struct {
		name            string
		a, b, c, d      ProbeAttempt
		fast            bool
		wantStatus      PQCStatus
		wantDowngrade   DowngradeSurface
		wantLegacy12    bool
		wantAnomalyCode string
		forbidAnomaly   bool
	}{
		{
			name:          "hybrid_preferred_tls12_accepted",
			a:             classical13Attempt("probe_a"),
			b:             pqcAttempt("probe_b"),
			c:             pqcAttempt("probe_c"),
			d:             classical12Attempt("probe_d"),
			fast:          false,
			wantStatus:    StatusPQCHybridPreferred,
			wantDowngrade: DowngradeTLS12Accepted,
			wantLegacy12:  true,
			forbidAnomaly: true,
		},
		{
			name:          "hybrid_preferred_tls13_enforced",
			a:             classical13Attempt("probe_a"),
			b:             pqcAttempt("probe_b"),
			c:             pqcAttempt("probe_c"),
			d:             alertFail("probe_d", 70, "protocol_version"),
			fast:          false,
			wantStatus:    StatusPQCHybridPreferred,
			wantDowngrade: DowngradeTLS13Enforced,
			wantLegacy12:  false,
			forbidAnomaly: true,
		},
		{
			name:          "supported_not_preferred",
			a:             classical13Attempt("probe_a"),
			b:             classical13Attempt("probe_b"),
			c:             pqcAttempt("probe_c"),
			d:             alertFail("probe_d", 70, "protocol_version"),
			fast:          false,
			wantStatus:    StatusPQCSupportedNotPreferred,
			wantDowngrade: DowngradeTLS13Enforced,
			wantLegacy12:  false,
			forbidAnomaly: true,
		},
		{
			name:          "middlebox_mtu_drop_no_alert",
			a:             classical13Attempt("probe_a"),
			b:             silentDrop("probe_b", "EOF_NO_ALERT"),
			c:             silentDrop("probe_c", "EOF_NO_ALERT"),
			d:             classical12Attempt("probe_d"),
			fast:          false,
			wantStatus:    StatusPQCMiddleboxOrMTUDrop,
			wantDowngrade: DowngradeTLS12Accepted,
			wantLegacy12:  true,
		},
		{
			name:          "middlebox_mtu_timeout_no_alert",
			a:             classical13Attempt("probe_a"),
			b:             silentDrop("probe_b", "TIMEOUT"),
			c:             silentDrop("probe_c", "TIMEOUT"),
			d:             alertFail("probe_d", 70, "protocol_version"),
			fast:          false,
			wantStatus:    StatusPQCMiddleboxOrMTUDrop,
			wantDowngrade: DowngradeTLS13Enforced,
			wantLegacy12:  false,
		},
		{
			name: "middlebox_alert_with_anomaly",
			a:    classical13Attempt("probe_a"),
			b: makeFailedAttempt("probe_b", WireTelemetry{
				ClientHelloBytes: 1550,
				MultiSegmentCH:   true,
				AlertReceived:    true,
				AlertLevel:       2,
				AlertDesc:        40,
				AlertName:        "handshake_failure",
				FailureKind:      "TLS_ALERT",
			}, "tls: handshake failure"),
			c:               alertFail("probe_c", 40, "handshake_failure"),
			d:               alertFail("probe_d", 70, "protocol_version"),
			fast:            false,
			wantStatus:      StatusPQCMiddleboxOrMTUDrop,
			wantDowngrade:   DowngradeTLS13Enforced,
			wantLegacy12:    false,
			wantAnomalyCode: "PROBE_B_TLS_ALERT_AFTER_CONTROL_OK",
		},
		{
			name:          "classical_tls13_only_full",
			a:             classical13Attempt("probe_a"),
			b:             classical13Attempt("probe_b"),
			c:             alertFail("probe_c", 40, "handshake_failure"),
			d:             alertFail("probe_d", 70, "protocol_version"),
			fast:          false,
			wantStatus:    StatusClassicalTLS13Only,
			wantDowngrade: DowngradeTLS13Enforced,
			wantLegacy12:  false,
			forbidAnomaly: true,
		},
		{
			name:            "classical_tls13_only_fast_mode",
			a:               classical13Attempt("probe_a"),
			b:               classical13Attempt("probe_b"),
			c:               makeFastSkippedAttempt("probe_c"),
			d:               makeFastSkippedAttempt("probe_d"),
			fast:            true,
			wantStatus:      StatusClassicalTLS13Only,
			wantDowngrade:   DowngradeNotTestedFast,
			wantLegacy12:    false,
			wantAnomalyCode: "STRICT_PQC_NOT_TESTED_FAST_MODE",
		},
		{
			name:          "classical_tls12_only_even_with_c_failed",
			a:             classical12Attempt("probe_a"),
			b:             classical12Attempt("probe_b"),
			c:             alertFail("probe_c", 70, "protocol_version"),
			d:             classical12Attempt("probe_d"),
			fast:          false,
			wantStatus:    StatusClassicalTLS12Only,
			wantDowngrade: DowngradeTLS12Accepted,
			wantLegacy12:  true,
		},
		{
			name:          "unreachable_control_failed",
			a:             makeFailedAttempt("probe_a", WireTelemetry{FailureKind: "DIAL_ERROR"}, "connection refused"),
			b:             makeFailedAttempt("probe_b", WireTelemetry{FailureKind: "DIAL_ERROR"}, "connection refused"),
			c:             makeFailedAttempt("probe_c", WireTelemetry{FailureKind: "DIAL_ERROR"}, "connection refused"),
			d:             makeFailedAttempt("probe_d", WireTelemetry{FailureKind: "DIAL_ERROR"}, "connection refused"),
			fast:          false,
			wantStatus:    StatusUnreachableControlFailed,
			wantDowngrade: DowngradeUnknown,
			wantLegacy12:  false,
		},
		{
			name:            "a_tls12_b_tls13_pqc_drift_anomaly",
			a:               classical12Attempt("probe_a"),
			b:               pqcAttempt("probe_b"),
			c:               pqcAttempt("probe_c"),
			d:               classical12Attempt("probe_d"),
			fast:            false,
			wantStatus:      StatusPQCHybridPreferred,
			wantDowngrade:   DowngradeTLS12Accepted,
			wantLegacy12:    true,
			wantAnomalyCode: "VERSION_DRIFT_A_TLS12_B_TLS13_PQC",
		},
		{
			name:            "a_failed_b_pqc_anomaly",
			a:               alertFail("probe_a", 40, "handshake_failure"),
			b:               pqcAttempt("probe_b"),
			c:               pqcAttempt("probe_c"),
			d:               alertFail("probe_d", 70, "protocol_version"),
			fast:            false,
			wantStatus:      StatusPQCHybridPreferred,
			wantDowngrade:   DowngradeTLS13Enforced,
			wantLegacy12:    false,
			wantAnomalyCode: "CLASSICAL_PROBE_A_REJECTED",
		},
		{
			name:            "pqc_induced_tls12_downgrade",
			a:               classical13Attempt("probe_a"),
			b:               classical12Attempt("probe_b"),
			c:               alertFail("probe_c", 40, "handshake_failure"),
			d:               classical12Attempt("probe_d"),
			fast:            false,
			wantStatus:      StatusClassicalTLS12Only,
			wantDowngrade:   DowngradeTLS12Accepted,
			wantLegacy12:    true,
			wantAnomalyCode: "PQC_INDUCED_TLS12_DOWNGRADE",
		},
		{
			name:            "classical_probe_a_failed_probe_b_ok",
			a:               alertFail("probe_a", 40, "handshake_failure"),
			b:               classical13Attempt("probe_b"),
			c:               alertFail("probe_c", 40, "handshake_failure"),
			d:               alertFail("probe_d", 70, "protocol_version"),
			fast:            false,
			wantStatus:      StatusClassicalTLS13Only,
			wantDowngrade:   DowngradeTLS13Enforced,
			wantLegacy12:    false,
			wantAnomalyCode: "CLASSICAL_PROBE_A_FAILED_PROBE_B_OK",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotStatus, gotDowngrade, gotLegacy12, gotAnomalies := ClassifyPQC(tc.a, tc.b, tc.c, tc.d, tc.fast)
			if gotStatus != tc.wantStatus {
				t.Fatalf("status = %q, want %q (anomalies=%v)", gotStatus, tc.wantStatus, gotAnomalies)
			}
			if gotDowngrade != tc.wantDowngrade {
				t.Fatalf("downgrade = %q, want %q", gotDowngrade, tc.wantDowngrade)
			}
			if gotLegacy12 != tc.wantLegacy12 {
				t.Fatalf("legacyTLS12 = %v, want %v", gotLegacy12, tc.wantLegacy12)
			}
			if tc.wantAnomalyCode != "" && !slices.Contains(gotAnomalies, tc.wantAnomalyCode) {
				t.Fatalf("anomalies = %v, want code %q", gotAnomalies, tc.wantAnomalyCode)
			}
			if tc.forbidAnomaly && len(gotAnomalies) != 0 {
				t.Fatalf("expected no anomalies, got %v", gotAnomalies)
			}
		})
	}
}

// newEphemeralServerCert generates an in-memory self-signed ECDSA P-256 leaf cert for loopback tests.
func newEphemeralServerCert(t *testing.T) tls.Certificate {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int serial: %v", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

// startLoopbackServerOn listens on the given network/address and passes accepted connections to handler.
func startLoopbackServerOn(t *testing.T, network, listenAddr string, handler func(context.Context, net.Conn)) (uint16, *atomic.Int64, error) {
	t.Helper()

	ln, err := net.Listen(network, listenAddr)
	if err != nil {
		return 0, nil, err
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	var accepted atomic.Int64
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(srvCtx, func() { _ = conn.Close() })
				defer stop()
				handler(srvCtx, conn)
			}(c)
		}
	}()

	t.Cleanup(func() {
		srvCancel()
		_ = ln.Close()
		wg.Wait()
	})

	return uint16(ln.Addr().(*net.TCPAddr).Port), &accepted, nil
}

// startLoopbackServer listens on 127.0.0.1:0 and passes accepted connections to handler.
func startLoopbackServer(t *testing.T, handler func(context.Context, net.Conn)) (uint16, *atomic.Int64) {
	t.Helper()
	port, accepted, err := startLoopbackServerOn(t, "tcp", "127.0.0.1:0", handler)
	if err != nil {
		t.Fatalf("net.Listen(127.0.0.1:0): %v", err)
	}
	return port, accepted
}

func startLoopbackTLSServerOn(t *testing.T, network, listenAddr string, tlsCfg *tls.Config) (uint16, *atomic.Int64, error) {
	t.Helper()
	return startLoopbackServerOn(t, network, listenAddr, func(ctx context.Context, conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		sc := tls.Server(conn, tlsCfg)
		if err := sc.HandshakeContext(ctx); err != nil {
			return
		}
		// Wait briefly for client close_notify/EOF so TLS 1.3 Finished/session messages settle cleanly.
		var buf [1]byte
		_, _ = sc.Read(buf[:])
		_ = sc.Close()
	})
}

func startLoopbackTLSServer(t *testing.T, tlsCfg *tls.Config) (uint16, *atomic.Int64) {
	t.Helper()
	port, accepted, err := startLoopbackTLSServerOn(t, "tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("net.Listen(127.0.0.1:0): %v", err)
	}
	return port, accepted
}

// startMTUMiddleboxProxy starts a local TCP proxy forwarding ClientHello records <= 1400 bytes
// to backendPort and delegating larger initial ClientHello connections to onLargeHello.
func startMTUMiddleboxProxy(t *testing.T, backendPort uint16, onLargeHello func(ctx context.Context, clientConn net.Conn)) uint16 {
	t.Helper()
	backendAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(backendPort)))
	proxyPort, _ := startLoopbackServer(t, func(ctx context.Context, clientConn net.Conn) {
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var hdr [5]byte
		if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
			return
		}
		if hdr[0] != 0x16 {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 16384 {
			return
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(clientConn, payload); err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		if 5+recLen > 1400 {
			onLargeHello(ctx, clientConn)
			return
		}

		dialer := net.Dialer{Timeout: 3 * time.Second}
		backendConn, err := dialer.DialContext(ctx, "tcp", backendAddr)
		if err != nil {
			return
		}
		defer backendConn.Close()
		stop := context.AfterFunc(ctx, func() { _ = backendConn.Close() })
		defer stop()

		if _, err := backendConn.Write(hdr[:]); err != nil {
			return
		}
		if _, err := backendConn.Write(payload); err != nil {
			return
		}

		var copyWG sync.WaitGroup
		copyWG.Add(2)
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(backendConn, clientConn)
			if tc, ok := backendConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(clientConn, backendConn)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		copyWG.Wait()
	})
	return proxyPort
}

func TestRunProbeLocalE2E(t *testing.T) {
	t.Parallel()
	cert := newEphemeralServerCert(t)

	t.Run("HybridPreferredWithTLS12", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCHybridPreferred {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCHybridPreferred)
		}
		if res.ProbeB.CurveID != 4588 {
			t.Fatalf("ProbeB.CurveID = %d, want 4588", res.ProbeB.CurveID)
		}
		if res.NegotiatedCurveHex != "0x11ec" {
			t.Fatalf("NegotiatedCurveHex = %q, want %q", res.NegotiatedCurveHex, "0x11ec")
		}
		if res.DowngradeSurface != DowngradeTLS12Accepted {
			t.Fatalf("DowngradeSurface = %q, want %q", res.DowngradeSurface, DowngradeTLS12Accepted)
		}
		if !res.LegacyTLS12 {
			t.Fatalf("LegacyTLS12 = false, want true")
		}
		if !res.ProbeB.Wire.MultiSegmentCH {
			t.Fatalf("ProbeB.Wire.MultiSegmentCH = false, want true")
		}
		if len(res.PeerCerts) == 0 {
			t.Fatalf("len(PeerCerts) = 0, want > 0")
		}
	})

	t.Run("StrictTLS13Hybrid", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCHybridPreferred {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCHybridPreferred)
		}
		if res.DowngradeSurface != DowngradeTLS13Enforced {
			t.Fatalf("DowngradeSurface = %q, want %q", res.DowngradeSurface, DowngradeTLS13Enforced)
		}
		if res.LegacyTLS12 {
			t.Fatalf("LegacyTLS12 = true, want false")
		}
	})

	t.Run("SupportedNotPreferred_HybridTheater", func(t *testing.T) {
		t.Parallel()
		baseCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		}
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				cfg := baseCfg.Clone()
				if slices.Contains(chi.SupportedCurves, tls.X25519) {
					cfg.CurvePreferences = []tls.CurveID{tls.X25519}
				} else {
					cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
				}
				return cfg, nil
			},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCSupportedNotPreferred {
			t.Fatalf("PQCStatus = %q, want %q (ProbeB=%+v ProbeC=%+v)", res.PQCStatus, StatusPQCSupportedNotPreferred, res.ProbeB, res.ProbeC)
		}
		if res.ProbeB.Status != "OK" || res.ProbeB.IsPQC {
			t.Fatalf("ProbeB = %+v, want OK classical", res.ProbeB)
		}
		if res.ProbeC.Status != "OK" || !res.ProbeC.IsPQC {
			t.Fatalf("ProbeC = %+v, want OK PQC", res.ProbeC)
		}
	})

	t.Run("ClassicalTLS13Only_NormalAndFast", func(t *testing.T) {
		t.Parallel()
		port, accepted := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		// Full mode
		resFull, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			Fast:           false,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe(full) failed: %v", err)
		}
		if resFull.PQCStatus != StatusClassicalTLS13Only {
			t.Fatalf("full PQCStatus = %q, want %q", resFull.PQCStatus, StatusClassicalTLS13Only)
		}
		if !resFull.ProbeC.Wire.AlertReceived {
			t.Fatalf("full ProbeC.Wire.AlertReceived = false, want true (%+v)", resFull.ProbeC.Wire)
		}

		// Fast mode: must make exactly 2 connections
		before := accepted.Load()
		resFast, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			Fast:           true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe(fast) failed: %v", err)
		}
		if gotConns := accepted.Load() - before; gotConns != 2 {
			t.Fatalf("fast mode connection count = %d, want 2", gotConns)
		}
		if resFast.PQCStatus != StatusClassicalTLS13Only {
			t.Fatalf("fast PQCStatus = %q, want %q", resFast.PQCStatus, StatusClassicalTLS13Only)
		}
		if resFast.ProbeC.Status != "NOT_TESTED_FAST_MODE" {
			t.Fatalf("fast ProbeC.Status = %q, want NOT_TESTED_FAST_MODE", resFast.ProbeC.Status)
		}
		if resFast.ProbeD.Status != "NOT_TESTED_FAST_MODE" {
			t.Fatalf("fast ProbeD.Status = %q, want NOT_TESTED_FAST_MODE", resFast.ProbeD.Status)
		}
		if resFast.DowngradeSurface != DowngradeNotTestedFast {
			t.Fatalf("fast DowngradeSurface = %q, want %q", resFast.DowngradeSurface, DowngradeNotTestedFast)
		}
	})

	t.Run("ClassicalTLS12Only", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusClassicalTLS12Only {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusClassicalTLS12Only)
		}
		if res.DowngradeSurface != DowngradeTLS12Accepted {
			t.Fatalf("DowngradeSurface = %q, want %q", res.DowngradeSurface, DowngradeTLS12Accepted)
		}
		if !res.LegacyTLS12 {
			t.Fatalf("LegacyTLS12 = false, want true")
		}
	})

	t.Run("HelloRetryRequestObserved", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCHybridPreferred {
			t.Fatalf("PQCStatus = %q, want %q (anomalies=%v)", res.PQCStatus, StatusPQCHybridPreferred, res.Anomalies)
		}
		if res.ProbeB.CurveID != 4587 {
			t.Fatalf("ProbeB.CurveID = %d, want 4587", res.ProbeB.CurveID)
		}
		if res.NegotiatedCurveHex != "0x11eb" {
			t.Fatalf("NegotiatedCurveHex = %q, want %q", res.NegotiatedCurveHex, "0x11eb")
		}
		if !res.ProbeB.Wire.HelloRetryRequest {
			t.Fatalf("ProbeB.Wire.HelloRetryRequest = false, want true")
		}
		if res.ProbeB.Wire.RetryClientHelloBytes <= 0 {
			t.Fatalf("ProbeB.Wire.RetryClientHelloBytes = %d, want > 0", res.ProbeB.Wire.RetryClientHelloBytes)
		}
	})

	t.Run("MiddleboxMTUDropper", func(t *testing.T) {
		t.Parallel()
		backendPort, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})
		proxyPort := startMTUMiddleboxProxy(t, backendPort, func(_ context.Context, clientConn net.Conn) {
			// Drop initial ClientHello records > 1400 bytes via immediate TCP RST/close without TLS Alert.
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = clientConn.Close()
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           proxyPort,
			Timeout:        3 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCMiddleboxOrMTUDrop {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCMiddleboxOrMTUDrop)
		}
		if res.ProbeA.Status != "OK" {
			t.Fatalf("ProbeA.Status = %q, want OK (%s)", res.ProbeA.Status, res.ProbeA.Error)
		}
		if res.ProbeB.Status != "FAILED" {
			t.Fatalf("ProbeB.Status = %q, want FAILED", res.ProbeB.Status)
		}
		if res.ProbeB.Wire.AlertReceived {
			t.Fatalf("ProbeB.Wire.AlertReceived = true, want false (%+v)", res.ProbeB.Wire)
		}
		if len(res.PeerCerts) == 0 {
			t.Fatalf("len(PeerCerts) = 0, want > 0 preserved from Probe A")
		}
	})

	t.Run("IPv6LoopbackE2E", func(t *testing.T) {
		t.Parallel()
		port, _, err := startLoopbackTLSServerOn(t, "tcp6", "[::1]:0", &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "::1",
			Port:           port,
			Timeout:        5 * time.Second,
			DisableSpacing: true,
			UseIPv6:        true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe(::1) failed: %v", err)
		}
		if res.IPFamily != "ipv6" {
			t.Fatalf("IPFamily = %q, want ipv6", res.IPFamily)
		}
		if !res.HasIPv6 {
			t.Fatalf("HasIPv6 = false, want true")
		}
		if res.PQCStatus != StatusPQCHybridPreferred {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCHybridPreferred)
		}
	})

	t.Run("TimeoutMiddleboxBlackhole", func(t *testing.T) {
		t.Parallel()
		backendPort, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		})
		proxyPort := startMTUMiddleboxProxy(t, backendPort, func(ctx context.Context, _ net.Conn) {
			// Blackhole large ClientHello (>1400 bytes) silently until client times out.
			<-ctx.Done()
		})

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           proxyPort,
			Timeout:        250 * time.Millisecond,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCMiddleboxOrMTUDrop {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCMiddleboxOrMTUDrop)
		}
		if res.ProbeA.Status != "OK" {
			t.Fatalf("ProbeA.Status = %q, want OK (%s)", res.ProbeA.Status, res.ProbeA.Error)
		}
		if res.ProbeB.Status != "FAILED" {
			t.Fatalf("ProbeB.Status = %q, want FAILED", res.ProbeB.Status)
		}
		if res.ProbeB.Wire.FailureKind != "TIMEOUT" {
			t.Fatalf("ProbeB.Wire.FailureKind = %q, want TIMEOUT (%+v)", res.ProbeB.Wire.FailureKind, res.ProbeB.Wire)
		}
		if res.ProbeB.Wire.AlertReceived {
			t.Fatalf("ProbeB.Wire.AlertReceived = true, want false")
		}
	})

	t.Run("UnreachableAndPlaintextHTTP", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackServer(t, func(ctx context.Context, conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			var hdr [5]byte
			if _, err := io.ReadFull(conn, hdr[:]); err == nil && hdr[0] == 0x16 {
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 0 && recLen <= 16384 {
					pay := make([]byte, recLen)
					_, _ = io.ReadFull(conn, pay)
				}
			}
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = conn.Close()
		})

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        2 * time.Second,
			DisableSpacing: true,
			allowLoopback:  true,
		})
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusUnreachableControlFailed {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusUnreachableControlFailed)
		}
		if res.DowngradeSurface != DowngradeUnknown {
			t.Fatalf("DowngradeSurface = %q, want %q", res.DowngradeSurface, DowngradeUnknown)
		}
		if !res.ProbeA.Wire.NonTLSResponse {
			t.Fatalf("ProbeA.Wire.NonTLSResponse = false, want true (%+v)", res.ProbeA.Wire)
		}
	})

	t.Run("SpacingFloorEnforced", func(t *testing.T) {
		t.Parallel()
		port, _ := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		})

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		res, err := RunProbe(ctx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        2 * time.Second,
			ProbeSpacing:   10 * time.Millisecond,
			DisableSpacing: false,
			Fast:           true,
			allowLoopback:  true,
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("RunProbe failed: %v", err)
		}
		if res.PQCStatus != StatusPQCHybridPreferred {
			t.Fatalf("PQCStatus = %q, want %q", res.PQCStatus, StatusPQCHybridPreferred)
		}
		if elapsed < 450*time.Millisecond {
			t.Fatalf("elapsed = %v, want >= 450ms due to 500ms spacing floor", elapsed)
		}
	})

	t.Run("ParentContextCancelled", func(t *testing.T) {
		t.Parallel()

		// Case 1: already-cancelled parent context
		preCtx, preCancel := context.WithCancel(t.Context())
		preCancel()
		if res, err := RunProbe(preCtx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           443,
			DisableSpacing: true,
			allowLoopback:  true,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled RunProbe err = %v (res=%+v), want context.Canceled", err, res)
		}

		// Case 2: cancelled after Probe A completes while spacing timer waits before Probe B
		midCtx, midCancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer midCancel()

		tlsCfg := &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		}
		port, _ := startLoopbackServer(t, func(ctx context.Context, conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			sc := tls.Server(conn, tlsCfg)
			if err := sc.HandshakeContext(ctx); err != nil {
				return
			}
			var buf [1]byte
			_, _ = sc.Read(buf[:])
			_ = sc.Close()
			midCancel()
		})

		res, err := RunProbe(midCtx, ProbeConfig{
			TargetHost:     "127.0.0.1",
			Port:           port,
			Timeout:        2 * time.Second,
			ProbeSpacing:   600 * time.Millisecond,
			DisableSpacing: false,
			Fast:           true,
			allowLoopback:  true,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("mid-run cancelled RunProbe err = %v (res=%+v), want context.Canceled", err, res)
		}
	})
}
