package check

import "time"

// Version of this tool.
const Version = "0.2.0"

// Report is one run over any number of targets.
type Report struct {
	Tool      string         `json:"tool"`
	Version   string         `json:"version"`
	CheckedAt time.Time      `json:"checkedAt"`
	TLS       []TLSResult    `json:"tls,omitempty"`
	SSH       []SSHResult    `json:"ssh,omitempty"`
	JWKS      []JWKSResult   `json:"jwks,omitempty"`
	DNSSEC    []DNSSECResult `json:"dnssec,omitempty"`
	Verdict   Level          `json:"verdict"`
}

// NewReport starts an empty report.
func NewReport() *Report {
	return &Report{Tool: "pq-site-check", Version: Version, CheckedAt: time.Now().UTC(), Verdict: Good}
}

// Finish sets the overall verdict to the worst verdict of any target.
func (r *Report) Finish() {
	w := Good
	up := func(l Level) {
		if Rank(l) > Rank(w) {
			w = l
		}
	}
	for _, t := range r.TLS {
		up(t.Verdict)
	}
	for _, s := range r.SSH {
		up(s.Verdict)
	}
	for _, j := range r.JWKS {
		up(j.Verdict)
	}
	for _, d := range r.DNSSEC {
		up(d.Verdict)
	}
	r.Verdict = w
}
