package check

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// RFC 4034 section 5.4 and RFC 4509 section 2.3: the DNSKEY of dskey.example.com and its DS digests.
func TestKeyTagAndDSDigestRFCExamples(t *testing.T) {
	pub, err := base64.StdEncoding.DecodeString("AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==")
	if err != nil {
		t.Fatal(err)
	}
	rdata := append([]byte{0x01, 0x00, 3, 5}, pub...) // flags 256, protocol 3, algorithm 5
	if got := dnskeyTag(rdata); got != 60485 {
		t.Fatalf("key tag %d, want 60485", got)
	}
	for _, c := range []struct {
		typ  uint8
		want string
	}{
		{1, "2bb183af5f22588179a53b0a98631fad1a292118"},
		{2, "d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a"},
	} {
		d, ok := dsDigest(c.typ, "dskey.example.com.", rdata)
		if !ok || hex.EncodeToString(d) != c.want {
			t.Errorf("digest type %d: %x", c.typ, d)
		}
	}
	if b := rsaBits(pub); b != 1024 {
		t.Errorf("RSA bits %d, want 1024", b)
	}
}

func TestAlgorithmTable(t *testing.T) {
	for n := 0; n < 256; n++ {
		a := LookupDNSSECAlgorithm(uint8(n))
		switch n {
		case 18, 19:
			if a.Quantum != PostQuantum {
				t.Errorf("%d: %s", n, a.Quantum)
			}
		case 1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 23:
			if a.Quantum != Classical {
				t.Errorf("%d: %s", n, a.Quantum)
			}
		default:
			if a.Quantum != Unknown {
				t.Errorf("%d should be unknown, got %s", n, a.Quantum)
			}
		}
	}
	for _, n := range []uint8{1, 3, 5, 6, 7, 12} {
		if LookupDNSSECAlgorithm(n).Signing != "MUST NOT" {
			t.Errorf("%d should be MUST NOT", n)
		}
	}
}

func TestParseTargetDNSSEC(t *testing.T) {
	tg, err := ParseTarget("dnssec://Example.COM.")
	if err != nil || tg.Kind != KindDNSSEC || tg.Host != "example.com" || tg.String() != "dnssec://example.com" {
		t.Fatalf("%+v %v", tg, err)
	}
	for _, bad := range []string{"dnssec://", "dnssec://a/b", "dnssec://a:53", "dnssec://" + strings.Repeat("a", 64) + ".com", "dnssec://a..b"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// --- a fake recursive resolver -------------------------------------------------------------------------------

type fakeAnswer struct {
	rcode     int
	ad        bool
	answer    []dnsRR
	authority []dnsRR
}

type fakeZone func(name string, qtype uint16, cd bool) fakeAnswer

func appendRR(b []byte, rr dnsRR) []byte {
	n, err := encodeName(rr.Name)
	if err != nil {
		panic(err)
	}
	b = append(b, n...)
	b = binary.BigEndian.AppendUint16(b, rr.Type)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 300)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rr.Data)))
	return append(b, rr.Data...)
}

// respond builds a response to query q; with truncate, it sends only the header and question with TC set.
func respond(q []byte, z fakeZone, truncate bool) []byte {
	id := binary.BigEndian.Uint16(q)
	qflags := binary.BigEndian.Uint16(q[2:])
	name, off, err := readName(q, 12)
	if err != nil {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[off:])
	a := z(name, qtype, qflags&flagCD != 0)
	flags := uint16(flagQR|flagRD|0x80) | uint16(a.rcode)
	if a.ad {
		flags |= flagAD
	}
	out := binary.BigEndian.AppendUint16(nil, id)
	if truncate {
		flags |= flagTC
		out = binary.BigEndian.AppendUint16(out, flags)
		out = append(out, 0, 1, 0, 0, 0, 0, 0, 0)
		return append(out, q[12:off+4]...)
	}
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, uint16(len(a.answer)))
	out = binary.BigEndian.AppendUint16(out, uint16(len(a.authority)))
	out = binary.BigEndian.AppendUint16(out, 0)
	out = append(out, q[12:off+4]...)
	for _, rr := range a.answer {
		out = appendRR(out, rr)
	}
	for _, rr := range a.authority {
		out = appendRR(out, rr)
	}
	return out
}

// serveDNS runs the fake resolver on 127.0.0.1 over UDP and TCP on the same port. truncateTypes are answered
// over UDP with TC set, so the client has to retry over TCP.
func serveDNS(t *testing.T, z fakeZone, truncateTypes ...uint16) string {
	t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	for i := 0; ; i++ {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err = net.ListenPacket("udp", ln.Addr().String())
		if err == nil {
			break
		}
		ln.Close()
		if i > 20 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			_, off, err := readName(q, 12)
			if err != nil {
				continue
			}
			trunc := false
			for _, ty := range truncateTypes {
				trunc = trunc || binary.BigEndian.Uint16(q[off:]) == ty
			}
			pc.WriteTo(respond(q, z, trunc), addr)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				r := respond(q, z, false)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
			}()
		}
	}()
	return ln.Addr().String()
}

// testKey makes DNSKEY RDATA with random key bytes (generated per test run; nothing is signed with them).
func testKey(flags uint16, alg uint8, n int) []byte {
	pub := make([]byte, n)
	rand.Read(pub)
	return append(binary.BigEndian.AppendUint16(nil, flags), append([]byte{3, alg}, pub...)...)
}

func testRSAKey(flags uint16, alg uint8, bits int) []byte {
	mod := make([]byte, bits/8)
	rand.Read(mod)
	mod[0] |= 0x80
	return append(binary.BigEndian.AppendUint16(nil, flags), append([]byte{3, alg, 3, 1, 0, 1}, mod...)...)
}

func testDS(zone string, key []byte, digestType uint8) []byte {
	d, _ := dsDigest(digestType, zone, key)
	b := binary.BigEndian.AppendUint16(nil, dnskeyTag(key))
	return append(append(b, key[3], digestType), d...)
}

func rrsigOver(covered uint16, alg uint8) []byte {
	return append(binary.BigEndian.AppendUint16(nil, covered), alg, 2, 0, 0, 1, 44)
}

// zoneSpec describes the fake world: a zone with keys and the DS records its parent publishes.
type zoneSpec struct {
	zone     string
	keys     [][]byte
	ds       [][]byte
	sigAlg   uint8
	ad       bool
	bogus    bool // SERVFAIL unless CD is set
	servfail bool // SERVFAIL always
	// SERVFAIL for DNSKEY queries, with or without CD
	keysServfail bool
	dsServfail   bool
}

func (s zoneSpec) answer(name string, qtype uint16, cd bool) fakeAnswer {
	soa := dnsRR{Name: s.zone, Type: typeSOA, Data: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}
	if s.servfail || (s.bogus && !cd) || (s.keysServfail && qtype == typeDNSKEY) || (s.dsServfail && qtype == typeDS) {
		return fakeAnswer{rcode: rcodeServFail}
	}
	if !strings.HasSuffix(name, s.zone) {
		return fakeAnswer{rcode: rcodeNXDomain}
	}
	switch {
	case qtype == typeSOA && name == s.zone:
		return fakeAnswer{answer: []dnsRR{soa}, ad: s.ad}
	case qtype == typeSOA:
		return fakeAnswer{authority: []dnsRR{soa}}
	case qtype == typeDNSKEY && name == s.zone:
		var a []dnsRR
		for _, k := range s.keys {
			a = append(a, dnsRR{Name: s.zone, Type: typeDNSKEY, Data: k})
		}
		if len(s.keys) > 0 {
			a = append(a, dnsRR{Name: s.zone, Type: typeRRSIG, Data: rrsigOver(typeDNSKEY, s.sigAlg)})
		}
		return fakeAnswer{answer: a, ad: s.ad && !cd, authority: map[bool][]dnsRR{true: {soa}}[len(a) == 0]}
	case qtype == typeDS && name == s.zone:
		var a []dnsRR
		for _, d := range s.ds {
			a = append(a, dnsRR{Name: s.zone, Type: typeDS, Data: d})
		}
		return fakeAnswer{answer: a}
	}
	return fakeAnswer{authority: []dnsRR{soa}}
}

func runDNSSEC(t *testing.T, spec zoneSpec, host string, truncate ...uint16) DNSSECResult {
	t.Helper()
	addr := serveDNS(t, spec.answer, truncate...)
	return CheckDNSSEC(context.Background(), host, DNSSECOptions{Options: Options{Timeout: 3 * time.Second}, Resolver: addr})
}

func TestDNSSECScenarios(t *testing.T) {
	const zone = "example.test."
	ksk13, zsk13 := testKey(257, 13, 64), testKey(256, 13, 64)
	ksk5 := testRSAKey(257, 5, 1024)
	ksk18 := testKey(257, 18, 1312)
	other := testKey(257, 13, 64)
	cases := []struct {
		name      string
		spec      zoneSpec
		host      string
		truncate  []uint16
		want      map[string]Level
		verdict   Level
		signed    bool
		validated bool
	}{
		{"signed, ECDSA, validated", zoneSpec{zone: zone, keys: [][]byte{ksk13, zsk13}, ds: [][]byte{testDS(zone, ksk13, 2)}, sigAlg: 13, ad: true},
			"www.example.test", nil, map[string]Level{"dnssec.classical": Info}, Info, true, true},
		{"signed, DNSKEY answer truncated over UDP", zoneSpec{zone: zone, keys: [][]byte{ksk13, zsk13}, ds: [][]byte{testDS(zone, ksk13, 4)}, sigAlg: 13},
			"example.test", []uint16{typeDNSKEY}, map[string]Level{"dnssec.classical": Info}, Info, true, false},
		{"unsigned", zoneSpec{zone: zone},
			"example.test", nil, map[string]Level{"dnssec.unsigned": Warn}, Warn, false, false},
		{"keys but no DS", zoneSpec{zone: zone, keys: [][]byte{ksk13}, sigAlg: 13},
			"example.test", nil, map[string]Level{"dnssec.no-ds": Warn, "dnssec.classical": Info}, Warn, false, false},
		{"DS for another key", zoneSpec{zone: zone, keys: [][]byte{ksk13}, ds: [][]byte{testDS(zone, other, 2)}, sigAlg: 13},
			"example.test", nil, map[string]Level{"dnssec.ds-mismatch": Fail, "dnssec.classical": Info}, Fail, false, false},
		{"DS but no keys", zoneSpec{zone: zone, ds: [][]byte{testDS(zone, other, 2)}},
			"example.test", nil, map[string]Level{"dnssec.ds-without-keys": Fail}, Fail, false, false},
		{"bogus", zoneSpec{zone: zone, keys: [][]byte{ksk13}, ds: [][]byte{testDS(zone, ksk13, 2)}, sigAlg: 13, bogus: true},
			"example.test", nil, map[string]Level{"dnssec.bogus": Fail, "dnssec.classical": Info}, Fail, false, false},
		{"RSA/SHA-1", zoneSpec{zone: zone, keys: [][]byte{ksk5}, ds: [][]byte{testDS(zone, ksk5, 1)}, sigAlg: 5},
			"example.test", nil, map[string]Level{"dnssec.deprecated-algorithm": Warn, "dnssec.classical": Info}, Warn, true, false},
		{"ML-DSA-44 only", zoneSpec{zone: zone, keys: [][]byte{ksk18}, ds: [][]byte{testDS(zone, ksk18, 2)}, sigAlg: 18},
			"example.test", nil, map[string]Level{"dnssec.pq-algorithm": Good, "dnssec.pq-only": Info}, Info, true, false},
		{"resolver fails", zoneSpec{zone: zone, servfail: true},
			"example.test", nil, map[string]Level{"dnssec.unreachable": Fail}, Fail, false, false},
		{"DS query fails", zoneSpec{zone: zone, keys: [][]byte{ksk13}, sigAlg: 13, dsServfail: true},
			"example.test", nil, map[string]Level{"dnssec.unreachable": Fail}, Fail, false, false},
		{"DNSKEY SERVFAIL even with checking disabled", zoneSpec{zone: zone, keysServfail: true},
			"example.test", nil, map[string]Level{"dnssec.servfail": Fail}, Fail, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runDNSSEC(t, c.spec, c.host, c.truncate...)
			got := codes(r.Findings)
			for code, lvl := range c.want {
				if got[code] != lvl {
					t.Errorf("%s: want %s, findings %v (%s)", code, lvl, got, r.Error)
				}
			}
			if len(got) != len(c.want) {
				t.Errorf("findings %v, want %v", got, c.want)
			}
			if r.Verdict != c.verdict || r.Signed != c.signed || r.Validated != c.validated {
				t.Errorf("verdict %s signed %t validated %t", r.Verdict, r.Signed, r.Validated)
			}
			if r.Zone != "" && r.Zone != zone {
				t.Errorf("zone %q", r.Zone)
			}
		})
	}
}

func TestDNSSECDetails(t *testing.T) {
	const zone = "example.test."
	ksk := testRSAKey(257, 8, 2048)
	zsk := testKey(256, 13, 64)
	notZone := testKey(0, 13, 64) // zone-key bit clear: ignored
	r := runDNSSEC(t, zoneSpec{zone: zone, keys: [][]byte{ksk, zsk, notZone}, ds: [][]byte{testDS(zone, ksk, 2), testDS(zone, ksk, 1)}, sigAlg: 8}, "a.b.example.test")
	if len(r.Keys) != 2 || r.Keys[0].Role != "KSK" || r.Keys[0].Bits != 2048 || r.Keys[1].Role != "ZSK" || r.Keys[1].Algorithm.Number != 13 {
		t.Fatalf("keys %+v", r.Keys)
	}
	if len(r.DS) != 2 || !r.DS[0].Matches || !r.DS[1].Matches {
		t.Fatalf("ds %+v", r.DS)
	}
	if len(r.SignedWith) != 1 || r.SignedWith[0].Number != 8 {
		t.Fatalf("signed with %+v", r.SignedWith)
	}
	if f := r.Findings[0]; !strings.Contains(f.Plain, "RSASHA256 (8), ECDSAP256SHA256 (13)") || !strings.Contains(f.Plain, "a.b.example.test is in zone example.test") || !strings.Contains(f.Plain, RegistryDate) {
		t.Errorf("plain: %s", f.Plain)
	}
}

func TestDNSSECNoServer(t *testing.T) {
	// a UDP port with nothing behind it: the query times out or is refused
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	r := CheckDNSSEC(context.Background(), "example.test", DNSSECOptions{Options: Options{Timeout: 300 * time.Millisecond}, Resolver: addr})
	if r.Reachable || r.Verdict != Fail || codes(r.Findings)["dnssec.unreachable"] != Fail {
		t.Fatalf("%+v", r)
	}
}

func TestParseMsgRejectsBrokenInput(t *testing.T) {
	q, _ := buildQuery(7, "example.test", typeDNSKEY, false)
	// a compression pointer to itself
	loop := append(append([]byte(nil), q[:12]...), 0xC0, 12, 0, 48, 0, 1)
	binary.BigEndian.PutUint16(loop[6:], 0)
	if _, err := parseMsg(loop); err == nil {
		t.Error("pointer loop accepted")
	}
	for i := 0; i < len(q); i++ {
		if _, err := parseMsg(q[:i]); err == nil && i < 12 {
			t.Errorf("truncated message of %d bytes accepted", i)
		}
	}
	// a record whose RDATA runs past the end
	m := respond(q, zoneSpec{zone: "example.test.", keys: [][]byte{testKey(257, 13, 64)}, sigAlg: 13}.answer, false)
	if _, err := parseMsg(m[:len(m)-3]); err == nil {
		t.Error("short RDATA accepted")
	}
	if _, err := parseMsg(m); err != nil {
		t.Error(err)
	}
}

func FuzzParseMsg(f *testing.F) {
	q, _ := buildQuery(1, "www.example.test", typeDS, true)
	f.Add(q)
	f.Add(respond(q, zoneSpec{zone: "example.test.", keys: [][]byte{testKey(257, 13, 64)}, sigAlg: 13}.answer, false))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseMsg(b)
		if err != nil {
			return
		}
		for _, rr := range append(m.Answer, m.Authority...) {
			if !bytes.HasSuffix([]byte(rr.Name), []byte(".")) {
				t.Fatalf("name %q", rr.Name)
			}
			if rr.Type == typeDNSKEY && len(rr.Data) >= 4 {
				dnskeyTag(rr.Data)
				rsaBits(rr.Data[4:])
			}
		}
	})
}
