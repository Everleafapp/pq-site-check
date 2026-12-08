// Package check runs read-only post-quantum readiness checks against TLS and SSH servers, JWKS documents and DNS
// zones.
//
// Every check is a normal client action: a TLS handshake (no HTTP request), an SSH version exchange that stops after
// the server's key-exchange offer, a GET of a public key set, or a few DNS queries to a recursive resolver. Nothing
// is logged in, sent or changed.
package check

import (
	"context"
	"net"
	"time"
)

// Level ranks a finding. A result's verdict is its worst finding.
type Level string

const (
	Good Level = "good"
	Info Level = "info"
	Warn Level = "warn"
	Fail Level = "fail"
)

var rank = map[Level]int{Good: 0, Info: 1, Warn: 2, Fail: 3}

// Rank orders levels: good < info < warn < fail.
func Rank(l Level) int { return rank[l] }

// Worst returns the most serious level in a list of findings (Good when there are none).
func Worst(fs []Finding) Level {
	w := Good
	for _, f := range fs {
		if rank[f.Level] > rank[w] {
			w = f.Level
		}
	}
	return w
}

// Finding is one result in plain language, with steps to fix it when there is something to fix.
type Finding struct {
	Level Level    `json:"level"`
	Code  string   `json:"code"`
	Title string   `json:"title"`
	Plain string   `json:"plain"`
	Fix   []string `json:"fix,omitempty"`
}

// Quantum says how an algorithm stands against a future quantum computer.
type Quantum string

const (
	// Hybrid combines a classical and a post-quantum algorithm; it holds while either holds.
	Hybrid Quantum = "hybrid"
	// PostQuantum is a post-quantum algorithm on its own.
	PostQuantum Quantum = "post-quantum"
	// Classical can be broken by a large enough quantum computer (Shor's algorithm).
	Classical Quantum = "classical"
	// Unknown is a name this tool does not know.
	Unknown Quantum = "unknown"
)

// Options are shared by all checks.
type Options struct {
	Timeout time.Duration
	// Dial overrides how connections are made (tests). Default: net.Dialer with Timeout.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Second
	}
	return o.Timeout
}

func (o Options) dial(ctx context.Context, addr string) (net.Conn, error) {
	if o.Dial != nil {
		return o.Dial(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: o.timeout()}
	return d.DialContext(ctx, "tcp", addr)
}
