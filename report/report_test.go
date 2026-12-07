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
