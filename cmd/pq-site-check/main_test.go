package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Everleafapp/pq-site-check/check"
)

func TestFlagsAndInput(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"-version"}, &out, &errb) != 0 || strings.TrimSpace(out.String()) != check.Version {
		t.Fatalf("version: %q", out.String())
	}
	if run(nil, &out, &errb) != 2 {
		t.Fatal("no targets should be a usage error")
	}
	if run([]string{"-fail-on", "maybe", "x.example"}, &out, &errb) != 2 {
		t.Fatal("bad -fail-on accepted")
	}
	if run([]string{"ftp://x.example"}, &out, &errb) != 2 {
		t.Fatal("bad target accepted")
	}
	if run([]string{"dnssec://bad/name"}, &out, &errb) != 2 {
		t.Fatal("bad DNSSEC target accepted")
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "hosts.txt")
	os.WriteFile(bad, []byte("a.example\nnot a host\n"), 0o600)
	errb.Reset()
	if run([]string{"-hosts", bad}, &out, &errb) != 2 || !strings.Contains(errb.String(), "line 2") {
		t.Fatalf("hosts file error: %s", errb.String())
	}
}

func TestPresetListParses(t *testing.T) {
	f, err := os.Open("../../presets/crypto-infra.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ts, err := check.ParseList(f)
	if err != nil || len(ts) < 10 {
		t.Fatalf("%d targets, %v", len(ts), err)
	}
}

func TestEndToEndOutputsAndExitCodes(t *testing.T) {
	srv := httptest.NewTLSServer(nil) // Go defaults: hybrid key exchange on, self-signed test certificate
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	target := "127.0.0.1:" + port
	dir := t.TempDir()
	j, c, h := filepath.Join(dir, "r.json"), filepath.Join(dir, "c.json"), filepath.Join(dir, "r.html")

	var out, errb bytes.Buffer
	code := run([]string{"-json", j, "-cbom", c, "-html", h, "-fail-on", "fail", target}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Hybrid post-quantum key exchange is available") {
		t.Fatalf("text report: %s", out.String())
	}
	var rep check.Report
	b, _ := os.ReadFile(j)
	if err := json.Unmarshal(b, &rep); err != nil || len(rep.TLS) != 1 || rep.Verdict != check.Warn {
		t.Fatalf("json: %v %+v", err, rep.Verdict)
	}
	cb, _ := os.ReadFile(c)
	if !bytes.Contains(cb, []byte(`"specVersion": "1.6"`)) {
		t.Fatal("cbom missing")
	}
	hb, _ := os.ReadFile(h)
	if bytes.Contains(hb, []byte("/*REPORT*/")) || !bytes.Contains(hb, []byte(`"tool":"pq-site-check"`)) {
		t.Fatal("html report did not embed the data")
	}
	// the self-signed certificate makes the verdict "warn"
	if run([]string{"-q", "-fail-on", "warn", target}, &out, &errb) != 1 {
		t.Fatal("-fail-on warn should exit 1")
	}
	out.Reset()
	if run([]string{"-json", "-", target}, &out, &errb) != 0 || !json.Valid(out.Bytes()) {
		t.Fatal("-json - should print only JSON")
	}
}

func TestDNSSECTargetUsesResolverFlag(t *testing.T) {
	// a UDP port with nothing behind it: the check must ask this resolver, fail, and say so
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	var out, errb bytes.Buffer
	code := run([]string{"-resolver", addr, "-timeout", "300ms", "-fail-on", "fail", "dnssec://example.test"}, &out, &errb)
	if code != 1 || !strings.Contains(out.String(), "example.test  DNSSEC  [FAIL]") || !strings.Contains(out.String(), addr) {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
}
