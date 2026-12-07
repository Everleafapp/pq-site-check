package check

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// JWK is the part of a JSON Web Key this check reads. No key material is kept.
type JWK struct {
	Kid     string  `json:"kid,omitempty"`
	Kty     string  `json:"kty"`
	Alg     string  `json:"alg,omitempty"`
	Crv     string  `json:"crv,omitempty"`
	Use     string  `json:"use,omitempty"`
	Quantum Quantum `json:"quantum"`
}

// JWKSResult lists the key types a JWKS endpoint publishes (for example an OpenID Connect provider's signing keys).
type JWKSResult struct {
	URL       string    `json:"url"`
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`
	Keys      []JWK     `json:"keys,omitempty"`
	Findings  []Finding `json:"findings"`
	Verdict   Level     `json:"verdict"`
	CheckedAt time.Time `json:"checkedAt"`
}

// JWKQuantum classifies a key: RSA, EC and OKP are classical; "AKP" keys with an ML-DSA or SLH-DSA alg are
// post-quantum (draft-ietf-cose-dilithium uses kty "AKP").
func JWKQuantum(kty, alg string) Quantum {
	a := strings.ToUpper(alg)
	switch strings.ToUpper(kty) {
	case "RSA", "EC", "OKP":
		return Classical
	case "AKP":
		if strings.HasPrefix(a, "ML-DSA") || strings.HasPrefix(a, "SLH-DSA") {
			return PostQuantum
		}
	}
	return Unknown
}

// CheckJWKS fetches a JWKS document with a GET request and classifies each key.
func CheckJWKS(ctx context.Context, url string, client *http.Client, timeout time.Duration) JWKSResult {
	r := JWKSResult{URL: url, CheckedAt: time.Now().UTC()}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	fail := func(err error) JWKSResult {
		r.Error = err.Error()
		r.Findings = []Finding{{Level: Fail, Code: "jwks.unreachable", Title: "JWKS could not be read", Plain: fmt.Sprintf("Fetching %s failed: %s.", url, err)}}
		r.Verdict = Fail
		return r
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	var doc struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return fail(fmt.Errorf("not a JWKS document: %w", err))
	}
	r.Reachable = true
	pq := 0
	var kinds []string
	for _, k := range doc.Keys {
		k.Quantum = JWKQuantum(k.Kty, k.Alg)
		if k.Quantum == PostQuantum {
			pq++
		}
		r.Keys = append(r.Keys, k)
		kinds = append(kinds, strings.TrimSpace(k.Kty+" "+k.Crv+" "+k.Alg))
	}
	switch {
	case len(r.Keys) == 0:
		r.Findings = []Finding{{Level: Warn, Code: "jwks.empty", Title: "JWKS has no keys", Plain: "The document parsed but lists no keys."}}
	case pq > 0:
		r.Findings = []Finding{{Level: Good, Code: "jwks.pq", Title: "Post-quantum signing keys published", Plain: fmt.Sprintf("%d of %d keys are post-quantum (%s).", pq, len(r.Keys), strings.Join(kinds, "; "))}}
	default:
		r.Findings = []Finding{{
			Level: Info, Code: "jwks.classical", Title: "Token signing keys are classical",
			Plain: fmt.Sprintf("Keys: %s. A token can only be forged by someone holding a quantum computer while the key is in use, so rotating to a post-quantum key can wait until libraries support it; it does not protect recorded traffic.", strings.Join(kinds, "; ")),
		}}
	}
	r.Verdict = Worst(r.Findings)
	return r
}
