package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Everleafapp/pq-site-check/check"
)

func TestTextAndHTML(t *testing.T) {
	r := check.NewReport()
	r.TLS = []check.TLSResult{{Target: "down.example:443", Verdict: check.Fail,
		Findings: []check.Finding{{Level: check.Fail, Code: "tls.unreachable", Title: "TLS connection failed", Plain: "</script><script>alert(1)</script>", Fix: []string{"Check the name."}}}}}
	r.Finish()
	var tb bytes.Buffer
	Text(&tb, r)
	for _, want := range []string{"down.example:443  TLS  [FAIL]", "fix: Check the name.", "overall: [FAIL]"} {
		if !strings.Contains(tb.String(), want) {
			t.Errorf("text missing %q:\n%s", want, tb.String())
		}
	}
	var hb bytes.Buffer
	if err := HTML(&hb, r); err != nil {
		t.Fatal(err)
	}
	if strings.Count(hb.String(), "</script>") != strings.Count(Page, "</script>") {
		t.Fatal("report data closed a script element")
	}
	if !strings.Contains(Page, placeholder) {
		t.Fatal("static page lost its placeholder")
	}
}

func TestTextDNSSEC(t *testing.T) {
	r := check.NewReport()
	r.DNSSEC = []check.DNSSECResult{{
		Target: "www.example.test", Zone: "example.test.", Resolver: "127.0.0.1:53", Reachable: true, Signed: true, Verdict: check.Info,
		Keys:     []check.DNSKEY{{KeyTag: 1, Role: "KSK", Algorithm: check.LookupDNSSECAlgorithm(8), Bits: 2048}},
		DS:       []check.DSRecord{{KeyTag: 1, Algorithm: check.LookupDNSSECAlgorithm(8), DigestType: 2, Matches: true}},
		Findings: []check.Finding{{Level: check.Info, Code: "dnssec.classical", Title: "DNSSEC signed with a classical algorithm", Plain: "x"}},
	}}
	r.Finish()
	var tb bytes.Buffer
	Text(&tb, r)
	for _, want := range []string{"www.example.test  DNSSEC  [INFO]", "KSK 1 RSASHA256 (8) 2048 bits", "1 alg 8 digest 2 (matches)", "signed true", "overall: [INFO]"} {
		if !strings.Contains(tb.String(), want) {
			t.Errorf("text missing %q:\n%s", want, tb.String())
		}
	}
	if !strings.Contains(Page, "r.dnssec") {
		t.Error("HTML page does not render DNSSEC results")
	}
}
