# Security

Please report vulnerabilities to **leaf@everleaf-app.xyz**. Do not open a public issue for a vulnerability.

Status: **beta, not audited.**

What the tool does on the network, and nothing more:

- **TLS:** up to eight TLS handshakes per target (one normal, a second one without verification if the certificate does not verify, and one per probed group). No HTTP request is sent.
- **SSH:** reads the server's version line and key-exchange offer, sends its own version line, and disconnects before
  any key exchange or login.
- **JWKS:** one HTTPS GET of the URL you give. Only key types and algorithm names are kept, never key material.

Only check systems you own or are allowed to test. The checks are ordinary client connections, but repeated runs
against someone else's servers may still be unwelcome.

The tool has no dependencies outside the Go standard library. Reports contain host names and certificate subjects;
treat them as you would any inventory of your systems.
