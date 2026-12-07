// Package report renders a check report as plain text or as a self-contained HTML page.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/Everleafapp/pq-site-check/check"
)

func tag(l check.Level) string {
	return "[" + strings.ToUpper(string(l)) + "]"
}

func writeFindings(w io.Writer, fs []check.Finding) {
	for _, f := range fs {
		fmt.Fprintf(w, "  %-6s %s\n", tag(f.Level), f.Title)
		fmt.Fprintf(w, "         %s\n", f.Plain)
		for _, s := range f.Fix {
			fmt.Fprintf(w, "         fix: %s\n", s)
		}
	}
}

// Text writes a human-readable report.
func Text(w io.Writer, r *check.Report) {
	for _, t := range r.TLS {
		fmt.Fprintf(w, "%s  TLS  %s\n", t.Target, tag(t.Verdict))
		if t.Reachable {
			fmt.Fprintf(w, "  %s, %s, key exchange %s (%s)\n", t.Version, t.CipherSuite, orDash(t.NegotiatedGroup), orDash(string(t.NegotiatedPQ)))
			var acc []string
			for _, g := range t.Groups {
				mark := "no"
				if g.Accepted {
					mark = "yes"
				}
				acc = append(acc, g.Name+"="+mark)
			}
			fmt.Fprintf(w, "  groups offered alone: %s\n", strings.Join(acc, " "))
			if len(t.Chain) > 0 {
				fmt.Fprintf(w, "  certificate: %s, signed %s\n", t.Chain[0].KeyAlgorithm, t.Chain[0].SignatureAlgorithm)
			}
		}
		writeFindings(w, t.Findings)
		fmt.Fprintln(w)
	}
	for _, s := range r.SSH {
		fmt.Fprintf(w, "%s  SSH  %s\n", s.Target, tag(s.Verdict))
		if s.Reachable {
			fmt.Fprintf(w, "  %s\n  key exchange: %s\n  host keys: %s\n", s.Banner, strings.Join(s.Kex, ","), strings.Join(s.HostKeys, ","))
		}
		writeFindings(w, s.Findings)
		fmt.Fprintln(w)
	}
	for _, j := range r.JWKS {
		fmt.Fprintf(w, "%s  JWKS  %s\n", j.URL, tag(j.Verdict))
		writeFindings(w, j.Findings)
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "overall: %s  (pq-site-check %s, %s)\n", tag(r.Verdict), r.Version, r.CheckedAt.Format("2006-01-02 15:04 UTC"))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
