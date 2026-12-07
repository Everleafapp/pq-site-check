package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestJWKS(t *testing.T) {
	docs := map[string]string{
		"/classical": `{"keys":[{"kty":"RSA","alg":"RS256","kid":"a","n":"AQAB","e":"AQAB"},{"kty":"EC","crv":"P-256","alg":"ES256"}]}`,
		"/pq":        `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"},{"kty":"OKP","crv":"Ed25519"}]}`,
		"/empty":     `{"keys":[]}`,
		"/bad":       `not json`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, ok := docs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(d))
	}))
	defer srv.Close()
	for path, want := range map[string]struct {
		code  string
		level Level
	}{
		"/classical": {"jwks.classical", Info}, "/pq": {"jwks.pq", Good}, "/empty": {"jwks.empty", Warn},
		"/bad": {"jwks.unreachable", Fail}, "/missing": {"jwks.unreachable", Fail},
	} {
		r := CheckJWKS(context.Background(), srv.URL+path, srv.Client(), 3*time.Second)
		if codes(r.Findings)[want.code] != want.level || r.Verdict != want.level {
			t.Errorf("%s: %v", path, codes(r.Findings))
		}
	}
}
