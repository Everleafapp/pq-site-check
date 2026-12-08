// Package cbom writes a CycloneDX 1.6 cryptography bill of materials (CBOM) from a check report: one protocol asset
// per TLS or SSH target, one algorithm asset per algorithm seen, and one certificate asset per leaf certificate.
package cbom

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Everleafapp/pq-site-check/check"
)

type BOM struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []ToolComponent `json:"components"`
	} `json:"tools"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties CryptoProperties `json:"cryptoProperties"`
	Properties       []NameValue      `json:"properties,omitempty"`
}

type NameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	AlgorithmProperties   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties *CertificateProperties `json:"certificateProperties,omitempty"`
	ProtocolProperties    *ProtocolProperties    `json:"protocolProperties,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string `json:"subjectName"`
	IssuerName            string `json:"issuerName"`
	NotValidBefore        string `json:"notValidBefore"`
	NotValidAfter         string `json:"notValidAfter"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
	CertificateFormat     string `json:"certificateFormat"`
}

type ProtocolProperties struct {
	Type           string        `json:"type"`
	Version        string        `json:"version,omitempty"`
	CipherSuites   []CipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string      `json:"cryptoRefArray,omitempty"`
}

type CipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

func level(n int) *int { return &n }

// algorithm describes a known algorithm name for the CBOM.
func algorithm(name string, q check.Quantum, role string) AlgorithmProperties {
	n := strings.ToLower(name)
	a := AlgorithmProperties{Primitive: "other"}
	switch role {
	case "kex":
		if q == check.Hybrid || q == check.PostQuantum {
			a.Primitive = "kem"
			a.CryptoFunctions = []string{"keygen", "encapsulate", "decapsulate"}
		} else {
			a.Primitive = "key-agree"
			a.CryptoFunctions = []string{"keygen", "keyderive"}
		}
	case "sig", "cert-key", "hostkey":
		a.Primitive = "signature"
		a.CryptoFunctions = []string{"sign", "verify"}
	case "aead":
		a.Primitive = "ae"
		a.CryptoFunctions = []string{"encrypt", "decrypt", "tag"}
	}
	switch {
	case strings.Contains(n, "mlkem1024") || strings.Contains(n, "ml-kem-1024"):
		a.NISTQuantumSecurityLevel = level(5)
	case strings.Contains(n, "mlkem768") || strings.Contains(n, "ml-kem-768"):
		a.NISTQuantumSecurityLevel = level(3)
	case q == check.Classical:
		a.NISTQuantumSecurityLevel = level(0)
	}
	return a
}

type builder struct {
	bom  BOM
	seen map[string]bool
}

func (b *builder) algo(name string, q check.Quantum, role string) string {
	ref := "crypto/algorithm/" + strings.ReplaceAll(strings.ToLower(name), " ", "-")
	if b.seen[ref] {
		return ref
	}
	b.seen[ref] = true
	props := algorithm(name, q, role)
	c := Component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
		CryptoProperties: CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &props}}
	if q != "" {
		c.Properties = []NameValue{{Name: "pq-site-check:quantum", Value: string(q)}}
	}
	b.bom.Components = append(b.bom.Components, c)
	return ref
}

func serial() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// FromReport builds the CBOM.
func FromReport(r *check.Report) BOM {
	b := &builder{seen: map[string]bool{}}
	b.bom = BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: serial(), Version: 1}
	b.bom.Metadata.Timestamp = r.CheckedAt.Format(time.RFC3339)
	b.bom.Metadata.Tools.Components = []ToolComponent{{Type: "application", Name: r.Tool, Version: r.Version}}

	for _, t := range r.TLS {
		if !t.Reachable {
			continue
		}
		var refs []string
		for _, g := range t.Groups {
			if g.Accepted {
				refs = append(refs, b.algo(g.Name, g.Quantum, "kex"))
			}
		}
		suite := CipherSuite{Name: t.CipherSuite}
		if t.NegotiatedGroup != "" {
			suite.Algorithms = append(suite.Algorithms, b.algo(t.NegotiatedGroup, t.NegotiatedPQ, "kex"))
		}
		if len(t.Chain) > 0 {
			leaf := t.Chain[0]
			sig := b.algo(leaf.SignatureAlgorithm, check.Classical, "sig")
			key := b.algo(leaf.KeyAlgorithm, leaf.Quantum, "cert-key")
			refs = append(refs, sig, key)
			b.bom.Components = append(b.bom.Components, Component{
				Type: "cryptographic-asset", BOMRef: "crypto/certificate/" + t.Target, Name: leaf.Subject,
				CryptoProperties: CryptoProperties{AssetType: "certificate", CertificateProperties: &CertificateProperties{
					SubjectName: leaf.Subject, IssuerName: leaf.Issuer,
					NotValidBefore: leaf.NotBefore.Format(time.RFC3339), NotValidAfter: leaf.NotAfter.Format(time.RFC3339),
					SignatureAlgorithmRef: sig, CertificateFormat: "X.509",
				}},
			})
		}
		b.bom.Components = append(b.bom.Components, Component{
			Type: "cryptographic-asset", BOMRef: "crypto/protocol/tls/" + t.Target, Name: "TLS " + t.Target,
			CryptoProperties: CryptoProperties{AssetType: "protocol", ProtocolProperties: &ProtocolProperties{
				Type: "tls", Version: strings.TrimPrefix(t.Version, "TLS "), CipherSuites: []CipherSuite{suite}, CryptoRefArray: dedupe(refs),
			}},
			Properties: []NameValue{{Name: "pq-site-check:verdict", Value: string(t.Verdict)}},
		})
	}
	for _, s := range r.SSH {
		if !s.Reachable {
			continue
		}
		var refs []string
		for _, k := range s.Kex {
			if q := check.KexQuantum(k); q != "" {
				refs = append(refs, b.algo(k, q, "kex"))
			}
		}
		for _, h := range s.HostKeys {
			refs = append(refs, b.algo(h, check.Classical, "hostkey"))
		}
		b.bom.Components = append(b.bom.Components, Component{
			Type: "cryptographic-asset", BOMRef: "crypto/protocol/ssh/" + s.Target, Name: "SSH " + s.Target,
			CryptoProperties: CryptoProperties{AssetType: "protocol", ProtocolProperties: &ProtocolProperties{
				Type: "ssh", Version: "2.0", CryptoRefArray: dedupe(refs),
			}},
			Properties: []NameValue{{Name: "pq-site-check:verdict", Value: string(s.Verdict)}},
		})
	}
	for _, j := range r.JWKS {
		for _, k := range j.Keys {
			name := strings.TrimSpace(k.Kty + " " + k.Crv + " " + k.Alg)
			b.algo(name, k.Quantum, "sig")
		}
	}
	for _, d := range r.DNSSEC {
		for _, k := range d.Keys {
			b.algo("DNSSEC "+k.Algorithm.Mnemonic, k.Algorithm.Quantum, "sig")
		}
	}
	sort.SliceStable(b.bom.Components, func(i, k int) bool {
		return b.bom.Components[i].CryptoProperties.AssetType < b.bom.Components[k].CryptoProperties.AssetType
	})
	return b.bom
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
