package check

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// A minimal DNS client (RFC 1035, EDNS0 from RFC 6891, the DO and CD bits from RFC 4035 and RFC 6840): enough to
// ask a recursive resolver for SOA, DNSKEY, DS and RRSIG records. The standard library's resolver cannot ask for
// these types.

// DNS record types used here.
const (
	typeSOA    uint16 = 6
	typeOPT    uint16 = 41
	typeDS     uint16 = 43
	typeRRSIG  uint16 = 46
	typeDNSKEY uint16 = 48
)

// Response codes used here.
const (
	rcodeNoError  = 0
	rcodeServFail = 2
	rcodeNXDomain = 3
)

const (
	flagQR = 1 << 15
	flagTC = 1 << 9
	flagRD = 1 << 8
	flagAD = 1 << 5
	flagCD = 1 << 4
)

type dnsRR struct {
	Name  string // lower case, ending in "."
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

type dnsMsg struct {
	ID        uint16
	Flags     uint16
	Rcode     int
	Answer    []dnsRR
	Authority []dnsRR
}

func (m *dnsMsg) authenticated() bool { return m.Flags&flagAD != 0 }

// canonicalName lower-cases a name and makes it absolute.
func canonicalName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// encodeName writes a name in wire form (no compression). It rejects empty labels and labels or names that are too
// long.
func encodeName(name string) ([]byte, error) {
	name = canonicalName(name)
	if name == "." {
		return []byte{0}, nil
	}
	var b []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("bad DNS name %q", name)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	if len(b) > 255 {
		return nil, fmt.Errorf("DNS name too long: %q", name)
	}
	return b, nil
}

// buildQuery makes a query with recursion desired, the AD bit (asks the resolver to report validation, RFC 6840
// 5.7), optionally CD (checking disabled), and an EDNS0 OPT record with the DO bit (send DNSSEC records).
func buildQuery(id uint16, name string, qtype uint16, cd bool) ([]byte, error) {
	qname, err := encodeName(name)
	if err != nil {
		return nil, err
	}
	flags := uint16(flagRD | flagAD)
	if cd {
		flags |= flagCD
	}
	b := make([]byte, 12, 12+len(qname)+4+11)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1) // ARCOUNT (OPT)
	b = append(b, qname...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT: root name, type 41, UDP size 1232, extended rcode 0, version 0, DO bit, no options.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typeOPT)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = binary.BigEndian.AppendUint32(b, 0x00008000)
	b = binary.BigEndian.AppendUint16(b, 0)
	return b, nil
}

var errShort = errors.New("DNS message too short")

// readName reads a possibly compressed name starting at off and returns it with the offset after it.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1 // offset after the name in the original position
	jumps := 0
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, errShort
		}
		c := int(msg[off])
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				off++
				if next < 0 {
					next = off
				}
				if len(labels) == 0 {
					return ".", next, nil
				}
				return strings.ToLower(strings.Join(labels, ".")) + ".", next, nil
			}
			if off+1+c > len(msg) {
				return "", 0, errShort
			}
			total += c + 1
			if total > 255 {
				return "", 0, errors.New("DNS name too long")
			}
			labels = append(labels, string(msg[off+1:off+1+c]))
			off += 1 + c
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			if next < 0 {
				next = off + 2
			}
			jumps++
			if jumps > 64 {
				return "", 0, errors.New("DNS name compression loop")
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		default:
			return "", 0, errors.New("unsupported DNS label type")
		}
	}
}

func parseRRs(msg []byte, off, n int) ([]dnsRR, int, error) {
	out := make([]dnsRR, 0, min(n, 64))
	for i := 0; i < n; i++ {
		name, o, err := readName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if o+10 > len(msg) {
			return nil, 0, errShort
		}
		rr := dnsRR{
			Name:  name,
			Type:  binary.BigEndian.Uint16(msg[o:]),
			Class: binary.BigEndian.Uint16(msg[o+2:]),
			TTL:   binary.BigEndian.Uint32(msg[o+4:]),
		}
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		o += 10
		if o+rdlen > len(msg) {
			return nil, 0, errShort
		}
		rr.Data = msg[o : o+rdlen]
		out = append(out, rr)
		off = o + rdlen
	}
	return out, off, nil
}

// parseMsg reads a response. Answer and authority records are kept; additional records are skipped.
func parseMsg(msg []byte) (*dnsMsg, error) {
	if len(msg) < 12 {
		return nil, errShort
	}
	m := &dnsMsg{ID: binary.BigEndian.Uint16(msg), Flags: binary.BigEndian.Uint16(msg[2:])}
	m.Rcode = int(m.Flags & 0xF)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	ns := int(binary.BigEndian.Uint16(msg[8:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = o + 4
		if off > len(msg) {
			return nil, errShort
		}
	}
	var err error
	if m.Answer, off, err = parseRRs(msg, off, an); err != nil {
		return nil, err
	}
	if m.Authority, _, err = parseRRs(msg, off, ns); err != nil {
		return nil, err
	}
	return m, nil
}

// dnsClient asks one recursive resolver.
type dnsClient struct {
	server  string // host:port
	timeout time.Duration
}

// query sends one question over UDP and retries over TCP when the answer is truncated.
func (c dnsClient) query(ctx context.Context, name string, qtype uint16, cd bool) (*dnsMsg, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, err := buildQuery(id, name, qtype, cd)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	m, err := c.exchange(ctx, "udp", q, id)
	if err != nil {
		return nil, err
	}
	if m.Flags&flagTC != 0 {
		return c.exchange(ctx, "tcp", q, id)
	}
	return m, nil
}

func (c dnsClient) exchange(ctx context.Context, network string, q []byte, id uint16) (*dnsMsg, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, c.server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var raw []byte
	if network == "tcp" {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		raw = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, err
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == id {
				raw = buf[:n]
				break
			}
			// a stray datagram with another ID: keep waiting until the deadline
		}
	}
	m, err := parseMsg(raw)
	if err != nil {
		return nil, err
	}
	if m.ID != id || m.Flags&flagQR == 0 {
		return nil, errors.New("DNS response does not match the query")
	}
	return m, nil
}

// SystemResolver returns the first name server in /etc/resolv.conf as host:port, or "" when there is none (on
// Windows, for example; pass -resolver there).
func SystemResolver() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			host := f[1]
			if i := strings.IndexByte(host, '%'); i >= 0 { // IPv6 zone
				host = host[:i]
			}
			if net.ParseIP(host) != nil {
				return net.JoinHostPort(host, "53")
			}
		}
	}
	return ""
}
