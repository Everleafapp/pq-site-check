package check

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	ok := map[string]Target{
		"example.com":              {Kind: KindTLS, Host: "example.com", Port: "443"},
		"example.com:8443":         {Kind: KindTLS, Host: "example.com", Port: "8443"},
		"https://example.com/":     {Kind: KindTLS, Host: "example.com", Port: "443"},
		"ssh://example.com":        {Kind: KindSSH, Host: "example.com", Port: "22"},
		"ssh://example.com:2222":   {Kind: KindSSH, Host: "example.com", Port: "2222"},
		"[2001:db8::1]:443":        {Kind: KindTLS, Host: "2001:db8::1", Port: "443"},
		"jwks+https://a.example/k": {Kind: KindJWKS, URL: "https://a.example/k"},
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "http://x", "example.com/path", "user@host", "jwks+http://a/k", "a b"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseList(t *testing.T) {
	ts, err := ParseList(strings.NewReader("# preset\nexample.com # web\n\nssh://example.com\n"))
	if err != nil || len(ts) != 2 || ts[1].Kind != KindSSH {
		t.Fatalf("%v %v", ts, err)
	}
	if _, err := ParseList(strings.NewReader("ok.example\nbad target\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("want line 2 error, got %v", err)
	}
}
