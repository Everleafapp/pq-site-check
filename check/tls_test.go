package check

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func codes(fs []Finding) map[string]Level {
	m := map[string]Level{}
	for _, f := range fs {
		m[f.Code] = f.Level
	}
	return m
}

func accepted(r TLSResult) map[string]bool {
	m := map[string]bool{}
	for _, g := range r.Groups {
		m[g.Name] = g.Accepted
	}
	return m
}

// Known answers: servers built with Go's TLS stack in a fixed configuration, so the expected result is known.
func TestTLSMatrix(t *testing.T) {
	cert, pool := testPKI(t, 0)
	cases := []struct {
		name       string
		cfg        *tls.Config
		version    string
		negotiated string
		hybrid     map[string]bool
		verdict    Level
		code       string
	}{
		{
			name: "modern defaults (all hybrids)", cfg: &tls.Config{},
			version: "TLS 1.3", negotiated: "X25519MLKEM768",
			hybrid:  map[string]bool{"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true, "X25519": true},
			verdict: Info, code: "tls.hybrid",
		},
		{
			name: "X25519MLKEM768 only hybrid", cfg: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			version: "TLS 1.3", negotiated: "X25519MLKEM768",
			hybrid:  map[string]bool{"X25519MLKEM768": true, "SecP256r1MLKEM768": false, "SecP384r1MLKEM1024": false},
			verdict: Info, code: "tls.hybrid",
		},
		{
			name: "classical groups only", cfg: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
			version: "TLS 1.3", negotiated: "X25519",
			hybrid:  map[string]bool{"X25519MLKEM768": false, "SecP256r1MLKEM768": false, "X25519": true, "CurveP256": true},
			verdict: Warn, code: "tls.no-hybrid",
		},
		{
			name: "TLS 1.2 only", cfg: &tls.Config{MaxVersion: tls.VersionTLS12},
			version: "TLS 1.2", negotiated: "X25519",
			hybrid:  map[string]bool{"X25519MLKEM768": false, "X25519": false},
			verdict: Warn, code: "tls.version",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.cfg.Certificates = []tls.Certificate{cert}
			h, p := serveTLS(t, c.cfg)
			r := CheckTLS(context.Background(), h, p, TLSOptions{Options: Options{Timeout: 5 * time.Second}, RootCAs: pool})
			if !r.Reachable || !r.Verified {
				t.Fatalf("reachable=%v verified=%v err=%s verr=%s", r.Reachable, r.Verified, r.Error, r.VerifyError)
			}
			if r.Version != c.version || r.NegotiatedGroup != c.negotiated {
				t.Fatalf("got %s / %s", r.Version, r.NegotiatedGroup)
			}
			acc := accepted(r)
			for g, want := range c.hybrid {
				if acc[g] != want {
					t.Errorf("%s accepted=%v, want %v", g, acc[g], want)
				}
			}
			if r.Verdict != c.verdict {
				t.Errorf("verdict %s, want %s (%v)", r.Verdict, c.verdict, codes(r.Findings))
			}
			if _, ok := codes(r.Findings)[c.code]; !ok {
				t.Errorf("missing finding %s: %v", c.code, codes(r.Findings))
			}
			if codes(r.Findings)["cert.classical"] != Info {
				t.Errorf("certificate finding missing")
			}
		})
	}
}

func TestTLSHybridNotPreferred(t *testing.T) {
	// A Go server always prefers a hybrid it supports, so this case is checked on the finding logic directly.
	r := TLSResult{Version: "TLS 1.3", NegotiatedGroup: "X25519", NegotiatedPQ: Classical,
		Groups: []GroupProbe{{Name: "X25519MLKEM768", Quantum: Hybrid, Accepted: true}}}
	if codes(tlsFindings(r))["tls.hybrid-not-preferred"] != Info {
		t.Fatal("expected tls.hybrid-not-preferred")
	}
}

func TestTLSUntrustedAndWeakRSA(t *testing.T) {
	cert, _ := testPKI(t, 1024)
	h, p := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	r := CheckTLS(context.Background(), h, p, TLSOptions{Options: Options{Timeout: 5 * time.Second}})
	if !r.Reachable || r.Verified || r.VerifyError == "" {
		t.Fatalf("reachable=%v verified=%v verr=%q", r.Reachable, r.Verified, r.VerifyError)
	}
	c := codes(r.Findings)
	if c["cert.untrusted"] != Warn || c["cert.weak-rsa"] != Warn || c["tls.hybrid"] != Good {
		t.Fatalf("findings %v", c)
	}
	if r.Chain[0].KeySize != 1024 {
		t.Fatalf("key size %d", r.Chain[0].KeySize)
	}
}

func TestTLSUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := CheckTLS(context.Background(), "127.0.0.1", p, TLSOptions{Options: Options{Timeout: 2 * time.Second}})
	if r.Reachable || r.Verdict != Fail || codes(r.Findings)["tls.unreachable"] != Fail {
		t.Fatalf("%+v", r)
	}
}

func TestGroupQuantum(t *testing.T) {
	for name, want := range map[string]Quantum{
		"X25519MLKEM768": Hybrid, "SecP256r1MLKEM768": Hybrid, "SecP384r1MLKEM1024": Hybrid, "MLKEM1024": PostQuantum,
		"X25519": Classical, "CurveP256": Classical, "CurveID(9999)": Unknown,
	} {
		if got := GroupQuantum(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
