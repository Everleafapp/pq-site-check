package cbom

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Everleafapp/pq-site-check/check"
)

func sample() *check.Report {
	r := check.NewReport()
	r.TLS = []check.TLSResult{{
		Target: "a.example:443", Reachable: true, Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
		NegotiatedGroup: "X25519MLKEM768", NegotiatedPQ: check.Hybrid, Verdict: check.Info,
		Groups: []check.GroupProbe{{Name: "X25519MLKEM768", Quantum: check.Hybrid, Accepted: true}, {Name: "X25519", Quantum: check.Classical, Accepted: true}, {Name: "MLKEM1024", Quantum: check.PostQuantum}},
		Chain:  []check.CertSummary{{Subject: "CN=a.example", Issuer: "CN=CA", KeyAlgorithm: "ECDSA P-256", SignatureAlgorithm: "ECDSA-SHA256", Quantum: check.Classical, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1e9, 0)}},
	}, {Target: "down.example:443"}}
	r.SSH = []check.SSHResult{{Target: "a.example:22", Reachable: true, Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"}, HostKeys: []string{"ssh-ed25519"}, Verdict: check.Info}}
	r.Finish()
	return r
}

func TestCBOMShape(t *testing.T) {
	b := FromReport(sample())
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != "1.6" || len(b.SerialNumber) != 45 {
		t.Fatalf("header %+v", b)
	}
	refs := map[string]Component{}
	for _, c := range b.Components {
		if c.Type != "cryptographic-asset" {
			t.Fatalf("type %s", c.Type)
		}
		if _, dup := refs[c.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = c
	}
	// every reference resolves
	for _, c := range b.Components {
		if p := c.CryptoProperties.ProtocolProperties; p != nil {
			for _, r := range p.CryptoRefArray {
				if _, ok := refs[r]; !ok {
					t.Fatalf("dangling ref %s", r)
				}
			}
		}
		if cp := c.CryptoProperties.CertificateProperties; cp != nil {
			if _, ok := refs[cp.SignatureAlgorithmRef]; !ok {
				t.Fatalf("dangling sig ref")
			}
		}
	}
	h := refs["crypto/algorithm/x25519mlkem768"]
	if h.CryptoProperties.AlgorithmProperties.Primitive != "kem" || *h.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 {
		t.Fatalf("hybrid %+v", h.CryptoProperties.AlgorithmProperties)
	}
	x := refs["crypto/algorithm/x25519"]
	if x.CryptoProperties.AlgorithmProperties.Primitive != "key-agree" || *x.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 0 {
		t.Fatalf("x25519 %+v", x.CryptoProperties.AlgorithmProperties)
	}
	if _, ok := refs["crypto/algorithm/mlkem1024"]; ok {
		t.Fatal("a rejected group must not be listed")
	}
	if _, ok := refs["crypto/algorithm/ext-info-s"]; ok {
		t.Fatal("protocol markers are not algorithms")
	}
	if _, ok := refs["crypto/protocol/tls/down.example:443"]; ok {
		t.Fatal("unreachable targets have no protocol asset")
	}
	if _, err := json.Marshal(b); err != nil {
		t.Fatal(err)
	}
}

func TestCBOMDNSSEC(t *testing.T) {
	r := check.NewReport()
	r.DNSSEC = []check.DNSSECResult{{Target: "example.test", Keys: []check.DNSKEY{{Algorithm: check.LookupDNSSECAlgorithm(13)}, {Algorithm: check.LookupDNSSECAlgorithm(18)}}}}
	b := FromReport(r)
	got := map[string]string{}
	for _, c := range b.Components {
		for _, p := range c.Properties {
			if p.Name == "pq-site-check:quantum" {
				got[c.Name] = p.Value
			}
		}
	}
	if got["DNSSEC ECDSAP256SHA256"] != "classical" || got["DNSSEC MLDSA44"] != "post-quantum" {
		t.Fatalf("%v", got)
	}
}
