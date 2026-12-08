package check

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"time"
)

// DNSSECAlgorithm describes one entry of IANA's "DNS Security Algorithm Numbers" registry.
type DNSSECAlgorithm struct {
	Number   uint8   `json:"number"`
	Mnemonic string  `json:"mnemonic"`
	Quantum  Quantum `json:"quantum"`
	// Signing is the registry's "Use for DNSSEC Signing" column (RFC 8624 and its updates).
	Signing string `json:"signing,omitempty"`
}

// RegistryDate is the "updated" date of the IANA registry the table below was copied from (read 2026-12-08).
const RegistryDate = "2026-12-03"

// dnssecAlgorithms is the signing part of the IANA registry as of RegistryDate. Every algorithm defined in an RFC
// is classical. 18 and 19 are post-quantum, assigned from Internet-Drafts (draft-westerbaan-dnssec-mldsa-03 and
// draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05).
var dnssecAlgorithms = map[uint8]DNSSECAlgorithm{
	1:  {1, "RSAMD5", Classical, "MUST NOT"},
	3:  {3, "DSA", Classical, "MUST NOT"},
	5:  {5, "RSASHA1", Classical, "MUST NOT"},
	6:  {6, "DSA-NSEC3-SHA1", Classical, "MUST NOT"},
	7:  {7, "RSASHA1-NSEC3-SHA1", Classical, "MUST NOT"},
	8:  {8, "RSASHA256", Classical, "RECOMMENDED"},
	10: {10, "RSASHA512", Classical, "NOT RECOMMENDED"},
	12: {12, "ECC-GOST", Classical, "MUST NOT"},
	13: {13, "ECDSAP256SHA256", Classical, "RECOMMENDED"},
	14: {14, "ECDSAP384SHA384", Classical, "MAY"},
	15: {15, "ED25519", Classical, "RECOMMENDED"},
	16: {16, "ED448", Classical, "MAY"},
	17: {17, "SM2SM3", Classical, "MAY"},
	18: {18, "MLDSA44", PostQuantum, "MAY"},
	19: {19, "MTLMLDSA44", PostQuantum, "MAY"},
	23: {23, "ECC-GOST12", Classical, "MAY"},
}

// LookupDNSSECAlgorithm returns the registry entry for an algorithm number; unknown numbers (private algorithms 253
// and 254 included) have quantum status Unknown.
func LookupDNSSECAlgorithm(n uint8) DNSSECAlgorithm {
	if a, ok := dnssecAlgorithms[n]; ok {
		return a
	}
	return DNSSECAlgorithm{Number: n, Mnemonic: fmt.Sprintf("ALG%d", n), Quantum: Unknown}
}

func (a DNSSECAlgorithm) String() string { return fmt.Sprintf("%s (%d)", a.Mnemonic, a.Number) }

// DNSKEY is one key of the zone's DNSKEY set. No key material is kept.
type DNSKEY struct {
	KeyTag    uint16          `json:"keyTag"`
	Flags     uint16          `json:"flags"`
	Role      string          `json:"role"` // "KSK" (SEP bit set) or "ZSK"
	Algorithm DNSSECAlgorithm `json:"algorithm"`
	Bits      int             `json:"bits,omitempty"` // RSA modulus size
}

// DSRecord is one DS record the parent zone publishes for the zone.
type DSRecord struct {
	KeyTag     uint16          `json:"keyTag"`
	Algorithm  DNSSECAlgorithm `json:"algorithm"`
	DigestType uint8           `json:"digestType"`
	// Matches is true when the digest was recomputed from one of the zone's DNSKEYs and is equal.
	Matches bool `json:"matches"`
}

// DNSSECResult describes a zone's DNSSEC setup as seen through one recursive resolver.
type DNSSECResult struct {
	Target    string     `json:"target"`
	Zone      string     `json:"zone,omitempty"`
	Resolver  string     `json:"resolver"`
	Reachable bool       `json:"reachable"`
	Error     string     `json:"error,omitempty"`
	Keys      []DNSKEY   `json:"keys,omitempty"`
	DS        []DSRecord `json:"ds,omitempty"`
	// SignedWith lists the algorithms of the RRSIG records over the DNSKEY set.
	SignedWith []DNSSECAlgorithm `json:"signedWith,omitempty"`
	// Signed is true when the zone has keys, the parent has a DS that matches one of them, and the resolver did not
	// fail validation.
	Signed bool `json:"signed"`
	// Validated is the resolver's AD bit on the DNSKEY answer: true only if that resolver validates DNSSEC.
	Validated bool      `json:"validated"`
	Bogus     bool      `json:"bogus"`
	Findings  []Finding `json:"findings"`
	Verdict   Level     `json:"verdict"`
	CheckedAt time.Time `json:"checkedAt"`
}

// DNSSECOptions configure CheckDNSSEC.
type DNSSECOptions struct {
	Options
	// Resolver is the recursive resolver to ask, as host:port. Default: the first name server in /etc/resolv.conf.
	Resolver string
}

// dnskeyTag computes the key tag of a DNSKEY RDATA (RFC 4034, appendix B).
func dnskeyTag(rdata []byte) uint16 {
	if len(rdata) >= 4 && rdata[3] == 1 { // RSA/MD5: the 16 bits before the last byte of the modulus
		if len(rdata) < 7 {
			return 0
		}
		return binary.BigEndian.Uint16(rdata[len(rdata)-3:])
	}
	var ac uint32
	for i, b := range rdata {
		if i&1 == 0 {
			ac += uint32(b) << 8
		} else {
			ac += uint32(b)
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac & 0xFFFF)
}

// rsaBits reads the modulus size from an RSA public key in DNSKEY form (RFC 3110): exponent length (1 byte, or 0
// and then 2 bytes), exponent, modulus.
func rsaBits(pub []byte) int {
	if len(pub) < 1 {
		return 0
	}
	elen, off := int(pub[0]), 1
	if elen == 0 {
		if len(pub) < 3 {
			return 0
		}
		elen, off = int(binary.BigEndian.Uint16(pub[1:])), 3
	}
	mod := pub[min(off+elen, len(pub)):]
	for len(mod) > 0 && mod[0] == 0 {
		mod = mod[1:]
	}
	if len(mod) == 0 {
		return 0
	}
	return (len(mod)-1)*8 + bits.Len8(mod[0])
}

func isRSA(alg uint8) bool { return alg == 1 || alg == 5 || alg == 7 || alg == 8 || alg == 10 }

// dsDigest computes a DS digest over owner name (wire form, lower case) and DNSKEY RDATA (RFC 4034 5.1.4).
func dsDigest(digestType uint8, owner string, dnskey []byte) ([]byte, bool) {
	name, err := encodeName(owner)
	if err != nil {
		return nil, false
	}
	data := append(name, dnskey...)
	switch digestType {
	case 1:
		h := sha1.Sum(data)
		return h[:], true
	case 2:
		h := sha256.Sum256(data)
		return h[:], true
	case 4:
		h := sha512.Sum384(data)
		return h[:], true
	}
	return nil, false
}

// parentOf returns the parent of an absolute name ("a.b.c." -> "b.c."), or "" for the root.
func parentOf(name string) string {
	if name == "." {
		return ""
	}
	i := strings.IndexByte(name, '.')
	if i == len(name)-1 {
		return "."
	}
	return name[i+1:]
}

// findZone walks up from the host until a name owns an SOA record: that name is the apex of the zone the host
// is in. CD is set so a zone with broken DNSSEC can still be found.
func findZone(ctx context.Context, c dnsClient, host string) (string, error) {
	name := host
	for i := 0; i < 16 && name != "" && name != "."; i++ {
		m, err := c.query(ctx, name, typeSOA, true)
		if err != nil {
			return "", err
		}
		if m.Rcode != rcodeNoError && m.Rcode != rcodeNXDomain {
			return "", fmt.Errorf("resolver answered SOA %s with rcode %d", name, m.Rcode)
		}
		for _, rr := range m.Answer {
			if rr.Type == typeSOA && rr.Name == name {
				return name, nil
			}
		}
		// The authority section of a negative answer names the zone directly.
		for _, rr := range m.Authority {
			if rr.Type == typeSOA && rr.Name != "." && (rr.Name == name || strings.HasSuffix(name, "."+rr.Name)) {
				return rr.Name, nil
			}
		}
		name = parentOf(name)
	}
	return "", fmt.Errorf("no zone found for %s", host)
}

// CheckDNSSEC asks a recursive resolver for the DNSKEY set of the zone that holds host, the DS records its parent
// publishes, and the signatures over the DNSKEY set, then says which algorithms are in use and whether the chain
// is complete. Read-only: a few ordinary DNS queries to the resolver.
func CheckDNSSEC(ctx context.Context, host string, opt DNSSECOptions) DNSSECResult {
	host = canonicalName(host)
	r := DNSSECResult{Target: strings.TrimSuffix(host, "."), Resolver: opt.Resolver, CheckedAt: time.Now().UTC()}
	fail := func(code, title, plain string, fix ...string) DNSSECResult {
		r.Findings = []Finding{{Level: Fail, Code: code, Title: title, Plain: plain, Fix: fix}}
		r.Verdict = Fail
		return r
	}
	if r.Resolver == "" {
		r.Resolver = SystemResolver()
	}
	if r.Resolver == "" {
		return fail("dnssec.no-resolver", "No DNS resolver to ask", "No name server was found in /etc/resolv.conf.",
			"Pass a resolver, for example -resolver 9.9.9.9:53 (a public validating resolver) or your own.")
	}
	if _, err := encodeName(host); err != nil {
		return fail("dnssec.bad-name", "Not a DNS name", err.Error())
	}
	c := dnsClient{server: r.Resolver, timeout: opt.timeout()}

	zone, err := findZone(ctx, c, host)
	if err != nil {
		r.Error = err.Error()
		return fail("dnssec.unreachable", "DNS lookup failed", fmt.Sprintf("Asking %s about %s failed: %s.", r.Resolver, r.Target, err))
	}
	r.Zone = zone
	r.Reachable = true

	keysMsg, err := c.query(ctx, zone, typeDNSKEY, false)
	if err == nil && keysMsg.Rcode == rcodeServFail {
		// A validating resolver answers SERVFAIL when validation fails. Ask again with checking disabled: if that
		// works, the zone's DNSSEC is broken (bogus), not the network.
		retry, err2 := c.query(ctx, zone, typeDNSKEY, true)
		if err2 == nil && retry.Rcode == rcodeNoError {
			r.Bogus = true
			keysMsg = retry
		}
	}
	if err != nil {
		r.Error = err.Error()
		return fail("dnssec.unreachable", "DNS lookup failed", fmt.Sprintf("Asking %s for the DNSKEY records of %s failed: %s.", r.Resolver, zone, err))
	}
	if keysMsg.Rcode == rcodeServFail {
		r.Error = "SERVFAIL"
		return fail("dnssec.servfail", "Resolver could not answer (SERVFAIL)",
			fmt.Sprintf("%s answered SERVFAIL for the DNSKEY records of %s, also with checking disabled. Either the zone's name servers are broken or unreachable, or this resolver does not honour checking-disabled (some home routers), so a DNSSEC failure cannot be told apart.", r.Resolver, zone),
			"Run the check again with a public validating resolver, for example -resolver 9.9.9.9:53.")
	}
	if keysMsg.Rcode != rcodeNoError {
		return fail("dnssec.unreachable", "DNS lookup failed", fmt.Sprintf("%s answered the DNSKEY query for %s with rcode %d.", r.Resolver, zone, keysMsg.Rcode))
	}
	r.Validated = !r.Bogus && keysMsg.authenticated()
	var rawKeys [][]byte
	sigAlgs := map[uint8]bool{}
	for _, rr := range keysMsg.Answer {
		switch {
		case rr.Type == typeDNSKEY && rr.Name == zone && len(rr.Data) >= 4:
			k := DNSKEY{KeyTag: dnskeyTag(rr.Data), Flags: binary.BigEndian.Uint16(rr.Data), Algorithm: LookupDNSSECAlgorithm(rr.Data[3]), Role: "ZSK"}
			if k.Flags&1 != 0 {
				k.Role = "KSK"
			}
			if isRSA(rr.Data[3]) {
				k.Bits = rsaBits(rr.Data[4:])
			}
			if k.Flags&0x0100 == 0 { // not a zone key (RFC 4034 2.1.1): cannot sign the zone
				continue
			}
			r.Keys = append(r.Keys, k)
			rawKeys = append(rawKeys, rr.Data)
		case rr.Type == typeRRSIG && rr.Name == zone && len(rr.Data) >= 3 && binary.BigEndian.Uint16(rr.Data) == typeDNSKEY:
			sigAlgs[rr.Data[2]] = true
		}
	}
	for _, a := range sortedAlgs(sigAlgs) {
		r.SignedWith = append(r.SignedWith, LookupDNSSECAlgorithm(a))
	}

	if zone != "." {
		dsMsg, err := c.query(ctx, zone, typeDS, true)
		if err != nil {
			r.Error = err.Error()
			return fail("dnssec.unreachable", "DNS lookup failed", fmt.Sprintf("Asking %s for the DS records of %s failed: %s.", r.Resolver, zone, err))
		}
		if dsMsg.Rcode != rcodeNoError {
			r.Error = fmt.Sprintf("DS rcode %d", dsMsg.Rcode)
			return fail("dnssec.unreachable", "DNS lookup failed", fmt.Sprintf("%s answered the DS query for %s with rcode %d, so the chain from the parent could not be read.", r.Resolver, zone, dsMsg.Rcode))
		}
		for _, rr := range dsMsg.Answer {
			if rr.Type != typeDS || rr.Name != zone || len(rr.Data) < 4 {
				continue
			}
			ds := DSRecord{KeyTag: binary.BigEndian.Uint16(rr.Data), Algorithm: LookupDNSSECAlgorithm(rr.Data[2]), DigestType: rr.Data[3]}
			for _, k := range rawKeys {
				if dnskeyTag(k) != ds.KeyTag || k[3] != rr.Data[2] {
					continue
				}
				if d, ok := dsDigest(ds.DigestType, zone, k); ok && bytes.Equal(d, rr.Data[4:]) {
					ds.Matches = true
				}
			}
			r.DS = append(r.DS, ds)
		}
	}

	matched := false
	for _, d := range r.DS {
		matched = matched || d.Matches
	}
	r.Signed = !r.Bogus && len(r.Keys) > 0 && matched
	r.Findings = dnssecFindings(&r)
	r.Verdict = Worst(r.Findings)
	return r
}

func sortedAlgs(m map[uint8]bool) []uint8 {
	out := make([]uint8, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func dnssecFindings(r *DNSSECResult) []Finding { // reads r only
	zone := strings.TrimSuffix(r.Zone, ".")
	if zone == "" {
		zone = "the root zone"
	}
	where := ""
	if r.Zone != canonicalName(r.Target) {
		where = fmt.Sprintf(" (%s is in zone %s)", r.Target, zone)
	}
	matched := false
	for _, d := range r.DS {
		matched = matched || d.Matches
	}
	algs := map[uint8]bool{}
	for _, k := range r.Keys {
		algs[k.Algorithm.Number] = true
	}
	var names, deprecated []string
	pq, classical := false, false
	for _, a := range sortedAlgs(algs) {
		info := LookupDNSSECAlgorithm(a)
		names = append(names, info.String())
		switch info.Quantum {
		case PostQuantum:
			pq = true
		case Classical:
			classical = true
		}
		if info.Signing == "MUST NOT" {
			deprecated = append(deprecated, info.String())
		}
	}
	using := strings.Join(names, ", ")
	enable := []string{
		"Turn on DNSSEC signing at your DNS host, with algorithm 13 (ECDSAP256SHA256) or 15 (ED25519).",
		"Publish the DS record it gives you at your registrar, then run this check again.",
	}

	var fs []Finding
	switch {
	case r.Bogus:
		fs = append(fs, Finding{Level: Fail, Code: "dnssec.bogus", Title: "DNSSEC validation fails",
			Plain: fmt.Sprintf("The resolver refused %s's keys (SERVFAIL) but answered with checking disabled: the zone's signatures or its DS record are broken%s. Every validating resolver will refuse names in it.", zone, where),
			Fix:   []string{"Check the zone with a DNSSEC debugger and fix the expired signatures or the DS record at the registrar that does not match a key.", "If you cannot fix it quickly, remove the DS record at the registrar first, then the keys."}})
	case len(r.Keys) == 0 && len(r.DS) == 0:
		fs = append(fs, Finding{Level: Warn, Code: "dnssec.unsigned", Title: "Zone is not signed (no DNSSEC)",
			Plain: fmt.Sprintf("%s has no DNSKEY records and no DS record at its parent%s. Anyone who can answer DNS queries on the path to a resolver can forge its records today. That is not a quantum problem, but a zone has to be signed before it can move to post-quantum DNSSEC.", zone, where),
			Fix:   enable})
		return fs
	case len(r.Keys) == 0:
		fs = append(fs, Finding{Level: Fail, Code: "dnssec.ds-without-keys", Title: "DS record but no keys",
			Plain: fmt.Sprintf("The parent publishes a DS record for %s, but the zone has no DNSKEY records%s. Validating resolvers will refuse names in it.", zone, where),
			Fix:   []string{"Remove the DS record at your registrar, or turn signing back on at your DNS host."}})
		return fs
	case len(r.DS) == 0:
		fs = append(fs, Finding{Level: Warn, Code: "dnssec.no-ds", Title: "Signed, but the chain is not published",
			Plain: fmt.Sprintf("%s has DNSKEY records but no DS record at its parent%s, so validators treat it as unsigned.", zone, where),
			Fix:   enable[1:]})
	case !matched:
		fs = append(fs, Finding{Level: Fail, Code: "dnssec.ds-mismatch", Title: "DS record matches no key",
			Plain: fmt.Sprintf("None of the parent's DS records for %s matches one of the zone's keys%s. Validating resolvers will refuse names in it.", zone, where),
			Fix:   []string{"Replace the DS record at your registrar with the one your DNS host shows for the current key-signing key."}})
	}
	if len(deprecated) > 0 {
		fs = append(fs, Finding{Level: Warn, Code: "dnssec.deprecated-algorithm", Title: "Deprecated DNSSEC algorithm",
			Plain: fmt.Sprintf("%s is signed with %s; IANA's registry (updated %s) says this algorithm MUST NOT be used for signing.", zone, strings.Join(deprecated, ", "), RegistryDate),
			Fix:   []string{"Do an algorithm rollover to 13 (ECDSAP256SHA256) or 15 (ED25519); most DNS hosts do it for you if you pick the new algorithm. RFC 6781 describes the steps."}})
	}
	validated := " The resolver did not mark the answer as validated (it may not check DNSSEC)."
	if r.Validated {
		validated = " The resolver validated the answer."
	}
	note := fmt.Sprintf("Every DNSSEC algorithm defined in an RFC is classical. IANA's registry (updated %s) also lists two post-quantum ones, 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44), assigned from Internet-Drafts. A validator that does not know a zone's algorithm treats the zone as unsigned.", RegistryDate)
	switch {
	case pq:
		fs = append(fs, Finding{Level: Good, Code: "dnssec.pq-algorithm", Title: "Post-quantum DNSSEC algorithm in use",
			Plain: fmt.Sprintf("%s uses %s%s.%s %s", zone, using, where, validated, note)})
		if !classical {
			fs = append(fs, Finding{Level: Info, Code: "dnssec.pq-only", Title: "Only a post-quantum algorithm",
				Plain: "Validators that do not implement it treat the zone as unsigned, so it is protected only for resolvers that do.",
				Fix:   []string{"Sign with a classical algorithm (13 or 15) as well until validator support is broad."}})
		}
	case classical:
		fs = append(fs, Finding{Level: Info, Code: "dnssec.classical", Title: "DNSSEC signed with a classical algorithm",
			Plain: fmt.Sprintf("%s is signed with %s%s.%s A large enough quantum computer could forge these signatures while the key is in use. Signatures protect answers as they arrive, so recorded DNS traffic is not at risk later. %s", zone, using, where, validated, note),
			Fix: []string{
				"Keep signing: it stops forgery today, and a signed zone can roll to a new algorithm without going unsigned.",
				"Prefer 13 (ECDSAP256SHA256) or 15 (ED25519); small signatures leave room in responses for larger post-quantum ones later.",
				"Find out whether your DNS host can do an algorithm rollover; that is how a zone would move to a post-quantum algorithm.",
			}})
	default:
		fs = append(fs, Finding{Level: Info, Code: "dnssec.unknown-algorithm", Title: "Unknown DNSSEC algorithm",
			Plain: fmt.Sprintf("%s uses %s%s, which is not in the registry table this tool knows (updated %s).", zone, using, where, RegistryDate)})
	}
	return fs
}
