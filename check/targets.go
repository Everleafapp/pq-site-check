package check

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
)

// Kind of target.
type Kind string

const (
	KindTLS  Kind = "tls"
	KindSSH  Kind = "ssh"
	KindJWKS Kind = "jwks"
	// KindDNSSEC checks the DNSSEC setup of the zone that holds Host.
	KindDNSSEC Kind = "dnssec"
)

// Target is one thing to check.
type Target struct {
	Kind Kind
	Host string
	Port string
	URL  string // JWKS only
}

func (t Target) String() string {
	if t.Kind == KindJWKS {
		return t.URL
	}
	if t.Kind == KindDNSSEC {
		return "dnssec://" + t.Host
	}
	return string(t.Kind) + "://" + net.JoinHostPort(t.Host, t.Port)
}

// ParseTarget reads "host", "host:port", "https://host[:port]" (TLS, default port 443), "ssh://host[:port]" (SSH,
// default 22), "jwks+https://host/path" (a JWKS document fetched over HTTPS) or "dnssec://name" (the DNSSEC setup of
// the zone that holds name).
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	if rest, ok := strings.CutPrefix(s, "jwks+"); ok {
		u, err := url.Parse(rest)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return Target{}, fmt.Errorf("bad JWKS target %q (want jwks+https://host/path)", s)
		}
		return Target{Kind: KindJWKS, URL: rest}, nil
	}
	if rest, ok := strings.CutPrefix(s, "dnssec://"); ok {
		name := strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".")
		if name == "" || strings.ContainsAny(name, "/?#@ :") {
			return Target{}, fmt.Errorf("bad DNSSEC target %q (want dnssec://example.com)", s)
		}
		if _, err := encodeName(name); err != nil {
			return Target{}, err
		}
		return Target{Kind: KindDNSSEC, Host: strings.ToLower(name)}, nil
	}
	kind, port := KindTLS, "443"
	switch {
	case strings.HasPrefix(s, "ssh://"):
		kind, port, s = KindSSH, "22", strings.TrimPrefix(s, "ssh://")
	case strings.HasPrefix(s, "https://"):
		s = strings.TrimPrefix(s, "https://")
	case strings.Contains(s, "://"):
		return Target{}, fmt.Errorf("unsupported scheme in %q", s)
	}
	s = strings.TrimSuffix(s, "/")
	if strings.ContainsAny(s, "/?#@ ") {
		return Target{}, fmt.Errorf("bad target %q (want a host name, optionally with :port)", s)
	}
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	if host == "" {
		return Target{}, fmt.Errorf("bad target %q", s)
	}
	return Target{Kind: kind, Host: host, Port: port}, nil
}

// ParseList reads one target per line; blank lines and text after # are ignored.
func ParseList(r io.Reader) ([]Target, error) {
	var out []Target
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		t, err := ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, t)
	}
	return out, sc.Err()
}
