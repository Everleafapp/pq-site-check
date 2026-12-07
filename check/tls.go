package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// TLSOptions add certificate settings to Options.
type TLSOptions struct {
	Options
	// RootCAs verifies the certificate (tests). Default: the system roots.
	RootCAs *x509.CertPool
}

// GroupProbe is one key-exchange group offered on its own.
type GroupProbe struct {
	Name     string  `json:"name"`
	ID       uint16  `json:"id"`
	Quantum  Quantum `json:"quantum"`
	Accepted bool    `json:"accepted"`
	Error    string  `json:"error,omitempty"`
}

// CertSummary describes one certificate of the chain the server sent.
type CertSummary struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`
	KeySize            int       `json:"keySize,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	Quantum            Quantum   `json:"quantum"`
}

// TLSResult is everything the TLS check found for one host:port.
type TLSResult struct {
	Target          string        `json:"target"`
	ServerName      string        `json:"serverName"`
	Reachable       bool          `json:"reachable"`
	Error           string        `json:"error,omitempty"`
	Version         string        `json:"version,omitempty"`
	CipherSuite     string        `json:"cipherSuite,omitempty"`
	NegotiatedGroup string        `json:"negotiatedGroup,omitempty"`
	NegotiatedPQ    Quantum       `json:"negotiatedQuantum,omitempty"`
	Groups          []GroupProbe  `json:"groups,omitempty"`
	Verified        bool          `json:"certificateVerified"`
	VerifyError     string        `json:"verifyError,omitempty"`
	Chain           []CertSummary `json:"chain,omitempty"`
	Findings        []Finding     `json:"findings"`
	Verdict         Level         `json:"verdict"`
	CheckedAt       time.Time     `json:"checkedAt"`
}

// Groups probed one at a time. The hybrid ones are the IANA TLS groups from draft-ietf-tls-ecdhe-mlkem.
var probeGroups = []struct {
	id tls.CurveID
	q  Quantum
}{
	{tls.X25519MLKEM768, Hybrid},
	{tls.SecP256r1MLKEM768, Hybrid},
	{tls.SecP384r1MLKEM1024, Hybrid},
	{tls.MLKEM1024, PostQuantum},
	{tls.X25519, Classical},
	{tls.CurveP256, Classical},
}

// GroupQuantum classifies a TLS group name.
func GroupQuantum(name string) Quantum {
	n := strings.ToUpper(name)
	switch {
	case strings.Contains(n, "MLKEM") && (strings.Contains(n, "X25519") || strings.Contains(n, "SECP")):
		return Hybrid
	case strings.Contains(n, "MLKEM"):
		return PostQuantum
	case n == "X25519" || strings.HasPrefix(n, "CURVEP") || n == "X448" || strings.HasPrefix(n, "FFDHE"):
		return Classical
	}
	return Unknown
}

// CheckTLS connects to host:port, reads the negotiated parameters and certificate chain, then offers each probe
// group alone to see which the server accepts. It sends no application data.
func CheckTLS(ctx context.Context, host, port string, o TLSOptions) TLSResult {
	addr := net.JoinHostPort(host, port)
	r := TLSResult{Target: addr, ServerName: host, CheckedAt: time.Now().UTC()}

	// 1. A handshake like a current client's (Go's default groups include the hybrids), verifying the chain.
	st, err := handshake(ctx, addr, o, &tls.Config{ServerName: host, RootCAs: o.RootCAs})
	if err != nil {
		var verr *tls.CertificateVerificationError
		if errors.As(err, &verr) {
			r.VerifyError = verr.Err.Error()
			st, err = handshake(ctx, addr, o, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		}
	} else {
		r.Verified = true
	}
	if err != nil {
		r.Error = err.Error()
		r.Findings = []Finding{unreachable("TLS", addr, err)}
		r.Verdict = Fail
		return r
	}
	r.Reachable = true
	r.Version = tls.VersionName(st.Version)
	r.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if st.CurveID != 0 {
		r.NegotiatedGroup = st.CurveID.String()
		r.NegotiatedPQ = GroupQuantum(r.NegotiatedGroup)
	}
	for _, c := range st.PeerCertificates {
		r.Chain = append(r.Chain, summarize(c))
	}

	// 2. Each group alone. Hybrid groups exist only in TLS 1.3.
	for _, g := range probeGroups {
		p := GroupProbe{Name: g.id.String(), ID: uint16(g.id), Quantum: g.q}
		_, perr := handshake(ctx, addr, o, &tls.Config{
			ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{g.id},
		})
		if perr == nil {
			p.Accepted = true
		} else {
			p.Error = shortErr(perr)
		}
		r.Groups = append(r.Groups, p)
	}

	r.Findings = tlsFindings(r)
	r.Verdict = Worst(r.Findings)
	return r
}

func handshake(ctx context.Context, addr string, o TLSOptions, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	raw, err := o.dial(ctx, addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return c.ConnectionState(), nil
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 120 {
		s = s[i+2:]
	}
	return s
}

func summarize(c *x509.Certificate) CertSummary {
	s := CertSummary{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		KeyAlgorithm:       c.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		Quantum:            Classical,
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		s.KeySize = k.N.BitLen()
	case *ecdsa.PublicKey:
		s.KeySize = k.Curve.Params().BitSize
		s.KeyAlgorithm = "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		s.KeySize = 256
	default:
		// Go parses RSA, ECDSA and Ed25519 keys; anything else (for example ML-DSA) arrives as an unknown algorithm.
		s.Quantum = Unknown
	}
	return s
}

func unreachable(proto, addr string, err error) Finding {
	return Finding{
		Level: Fail, Code: strings.ToLower(proto) + ".unreachable",
		Title: proto + " connection failed",
		Plain: fmt.Sprintf("Could not complete a %s handshake with %s: %s. Nothing else was checked.", proto, addr, shortErr(err)),
		Fix:   []string{"Check the host name and port, and that the server is reachable from where this check ran."},
	}
}

func tlsFindings(r TLSResult) []Finding {
	var fs []Finding
	var hybrids []string
	for _, g := range r.Groups {
		if g.Accepted && (g.Quantum == Hybrid || g.Quantum == PostQuantum) {
			hybrids = append(hybrids, g.Name)
		}
	}

	switch {
	case r.Version != "TLS 1.3":
		fs = append(fs, Finding{
			Level: Warn, Code: "tls.version",
			Title: "No TLS 1.3, so no post-quantum key exchange",
			Plain: fmt.Sprintf("The server chose %s. Post-quantum and hybrid key exchange only exist in TLS 1.3, so traffic recorded today could be decrypted later by a large quantum computer.", r.Version),
			Fix: []string{
				"Enable TLS 1.3 (OpenSSL 1.1.1 or later; nginx: ssl_protocols TLSv1.2 TLSv1.3;).",
				"Then enable a hybrid group such as X25519MLKEM768 (see the next finding).",
			},
		})
	case len(hybrids) == 0:
		fs = append(fs, Finding{
			Level: Warn, Code: "tls.no-hybrid",
			Title: "Key exchange is classical only",
			Plain: "The server accepted none of the hybrid post-quantum groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Someone who records this traffic today could decrypt it once a large quantum computer exists (\"harvest now, decrypt later\").",
			Fix: []string{
				"OpenSSL 3.5 or later offers X25519MLKEM768 by default; upgrade the TLS library your server links against.",
				"nginx with OpenSSL 3.5+: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
				"Go 1.24 or later servers enable X25519MLKEM768 by default unless CurvePreferences is set; if it is, add tls.X25519MLKEM768.",
				"Behind a CDN or load balancer, the TLS settings that matter are the ones at the edge; check its documentation for hybrid key exchange.",
			},
		})
	default:
		fs = append(fs, Finding{
			Level: Good, Code: "tls.hybrid",
			Title: "Hybrid post-quantum key exchange is available",
			Plain: fmt.Sprintf("The server accepts %s. A hybrid key exchange stays safe while either its classical or its post-quantum part holds, so recorded traffic is protected against a future quantum computer.", strings.Join(hybrids, ", ")),
		})
		if r.NegotiatedPQ != Hybrid && r.NegotiatedPQ != PostQuantum && r.NegotiatedGroup != "" {
			fs = append(fs, Finding{
				Level: Info, Code: "tls.hybrid-not-preferred",
				Title: "A current client still got a classical group",
				Plain: fmt.Sprintf("When offered both, the server chose %s over its hybrid groups.", r.NegotiatedGroup),
				Fix:   []string{"Put the hybrid group first in the server's group list (nginx: ssl_ecdh_curve X25519MLKEM768:X25519:...; OpenSSL: Groups = X25519MLKEM768:...)."},
			})
		}
	}

	if len(r.Chain) > 0 {
		leaf := r.Chain[0]
		f := Finding{
			Level: Info, Code: "cert.classical",
			Title: "Certificate uses a classical signature",
			Plain: fmt.Sprintf("The certificate key is %s and it is signed with %s. A forged certificate only helps an attacker who has a quantum computer at the moment of the connection, so this is less urgent than key exchange, which protects recorded traffic.", leaf.KeyAlgorithm, leaf.SignatureAlgorithm),
			Fix:   []string{"Fix key exchange first. Plan to move to a post-quantum certificate when your certificate authority and your users' clients support one."},
		}
		if leaf.Quantum == Unknown {
			f = Finding{Level: Info, Code: "cert.unknown", Title: "Certificate key algorithm not recognised", Plain: fmt.Sprintf("The certificate key is %s, which this tool cannot classify.", leaf.KeyAlgorithm)}
		}
		fs = append(fs, f)
		if strings.HasPrefix(leaf.KeyAlgorithm, "RSA") && leaf.KeySize > 0 && leaf.KeySize < 2048 {
			fs = append(fs, Finding{
				Level: Warn, Code: "cert.weak-rsa",
				Title: "RSA key shorter than 2048 bits",
				Plain: fmt.Sprintf("The certificate key is RSA-%d, which is weak even against classical computers.", leaf.KeySize),
				Fix:   []string{"Issue a new certificate with an ECDSA P-256 key or RSA-2048 or longer."},
			})
		}
	}
	if !r.Verified && r.VerifyError != "" {
		fs = append(fs, Finding{
			Level: Warn, Code: "cert.untrusted",
			Title: "Certificate did not verify",
			Plain: "The chain did not verify against the trusted roots: " + r.VerifyError + ". The rest of this report still describes what the server offered.",
			Fix:   []string{"Serve a certificate from a trusted authority for this name, with the full intermediate chain."},
		})
	}
	return fs
}
