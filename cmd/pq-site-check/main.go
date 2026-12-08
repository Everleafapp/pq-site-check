// Command pq-site-check checks TLS, SSH and JWKS endpoints and DNSSEC zones for post-quantum readiness and explains
// the result in plain language. Every check is read-only: a handshake, a key-exchange offer, a GET of a public key
// set or a few DNS queries.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Everleafapp/pq-site-check/cbom"
	"github.com/Everleafapp/pq-site-check/check"
	"github.com/Everleafapp/pq-site-check/report"
)

const usage = `pq-site-check: post-quantum readiness of TLS, SSH, JWKS and DNSSEC (read-only)

Usage:
  pq-site-check [flags] target...

Targets:
  example.com             TLS on port 443
  example.com:8443        TLS on another port
  ssh://example.com[:22]  SSH key exchange offer
  jwks+https://example.com/.well-known/jwks.json
  dnssec://example.com    DNSSEC of the zone (asks the -resolver)

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pq-site-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hostsFile := fs.String("hosts", "", "file with one target per line (# comments allowed)")
	jsonOut := fs.String("json", "", "write the JSON report to this file (- for stdout)")
	cbomOut := fs.String("cbom", "", "write a CycloneDX 1.6 CBOM to this file")
	htmlOut := fs.String("html", "", "write a self-contained HTML report to this file")
	timeout := fs.Duration("timeout", 10*time.Second, "timeout per connection")
	failOn := fs.String("fail-on", "none", "exit 1 when the overall verdict is at least: warn, fail or none")
	quiet := fs.Bool("q", false, "no text report")
	parallel := fs.Int("parallel", 4, "targets checked at once")
	version := fs.Bool("version", false, "print the version")
	resolver := fs.String("resolver", "", "DNS resolver for dnssec:// targets, host:port (default: first nameserver in /etc/resolv.conf)")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version {
		fmt.Fprintln(stdout, check.Version)
		return 0
	}
	if *failOn != "none" && *failOn != "warn" && *failOn != "fail" {
		fmt.Fprintln(stderr, "-fail-on must be none, warn or fail")
		return 2
	}

	var targets []check.Target
	if *hostsFile != "" {
		f, err := os.Open(*hostsFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		ts, err := check.ParseList(f)
		f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", *hostsFile, err)
			return 2
		}
		targets = append(targets, ts...)
	}
	for _, a := range fs.Args() {
		t, err := check.ParseTarget(a)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		fs.Usage()
		return 2
	}

	rep := Run(context.Background(), targets, Config{Timeout: *timeout, Parallel: *parallel, Resolver: *resolver})

	if !*quiet && *jsonOut != "-" {
		report.Text(stdout, rep)
	}
	if err := write(*jsonOut, stdout, func(w io.Writer) error {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(rep)
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := write(*cbomOut, stdout, func(w io.Writer) error {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(cbom.FromReport(rep))
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := write(*htmlOut, stdout, func(w io.Writer) error { return report.HTML(w, rep) }); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *failOn != "none" && check.Rank(rep.Verdict) >= check.Rank(check.Level(*failOn)) {
		return 1
	}
	return 0
}

func write(path string, stdout io.Writer, fn func(io.Writer) error) error {
	if path == "" {
		return nil
	}
	if path == "-" {
		return fn(stdout)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Config holds the settings shared by every target of a run.
type Config struct {
	Timeout  time.Duration
	Parallel int
	Resolver string // for dnssec:// targets
}

// Run checks every target, at most cfg.Parallel at a time, and keeps the input order in the report.
func Run(ctx context.Context, targets []check.Target, cfg Config) *check.Report {
	timeout, parallel := cfg.Timeout, cfg.Parallel
	if parallel < 1 {
		parallel = 1
	}
	rep := check.NewReport()
	type slot struct {
		tls  *check.TLSResult
		ssh  *check.SSHResult
		jwks *check.JWKSResult
		dns  *check.DNSSECResult
	}
	res := make([]slot, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	opt := check.Options{Timeout: timeout}
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			switch t.Kind {
			case check.KindTLS:
				r := check.CheckTLS(ctx, t.Host, t.Port, check.TLSOptions{Options: opt})
				res[i].tls = &r
			case check.KindSSH:
				r := check.CheckSSH(ctx, t.Host, t.Port, opt)
				res[i].ssh = &r
			case check.KindJWKS:
				r := check.CheckJWKS(ctx, t.URL, nil, timeout)
				res[i].jwks = &r
			case check.KindDNSSEC:
				r := check.CheckDNSSEC(ctx, t.Host, check.DNSSECOptions{Options: opt, Resolver: cfg.Resolver})
				res[i].dns = &r
			}
		}()
	}
	wg.Wait()
	for _, s := range res {
		switch {
		case s.tls != nil:
			rep.TLS = append(rep.TLS, *s.tls)
		case s.ssh != nil:
			rep.SSH = append(rep.SSH, *s.ssh)
		case s.jwks != nil:
			rep.JWKS = append(rep.JWKS, *s.jwks)
		case s.dns != nil:
			rep.DNSSEC = append(rep.DNSSEC, *s.dns)
		}
	}
	rep.Finish()
	return rep
}
