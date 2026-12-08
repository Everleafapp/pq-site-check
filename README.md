# pq-site-check

Is your server ready for quantum computers? `pq-site-check` connects to TLS, SSH and (optionally) JWKS endpoints,
looks up a domain's DNSSEC setup, reads what they offer, and says in plain language what is fine, what is not, and
how to fix it. It writes text,
JSON, a self-contained HTML page and a CycloneDX 1.6 cryptography bill of materials (CBOM).

**Who it is for:** anyone running web servers, APIs, RPC nodes or SSH hosts who wants to know whether traffic
recorded today could be decrypted by a quantum computer later ("harvest now, decrypt later"), and what to change.

**Status: beta, not audited.** Version 0.2.0. Go standard library only, no other dependencies.

## Quick start

Go 1.27 or later.

```sh
go install github.com/Everleafapp/pq-site-check/cmd/pq-site-check@latest
pq-site-check example.com ssh://example.com dnssec://example.com
pq-site-check -hosts my-hosts.txt -json report.json -html report.html -cbom cbom.json
```

Or from a clone:

```sh
git clone https://github.com/Everleafapp/pq-site-check && cd pq-site-check
go test ./...
go run ./cmd/pq-site-check example.com
```

Targets: `example.com` (TLS, port 443), `example.com:8443`, `ssh://example.com[:port]`,
`jwks+https://example.com/.well-known/jwks.json`, `dnssec://example.com` (the zone that holds the name). A hosts file has one target per line; `#` starts a comment.

| Flag | Meaning |
|---|---|
| `-hosts FILE` | read targets from a file |
| `-json FILE` | JSON report (`-` for stdout) |
| `-html FILE` | self-contained HTML report |
| `-cbom FILE` | CycloneDX 1.6 CBOM |
| `-fail-on LEVEL` | exit 1 when the overall verdict is at least `warn` or `fail` (default `none`) |
| `-timeout D` | per connection (default 10s) |
| `-parallel N` | targets checked at once (default 4) |
| `-q` | no text report |
| `-resolver HOST:PORT` | DNS resolver for `dnssec://` targets (default: first `nameserver` in /etc/resolv.conf) |

## What it checks

**TLS key exchange (the urgent part).** A normal handshake shows the version and the group a current client gets.
Then each group is offered on its own: the hybrids X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, pure
MLKEM1024, and the classical X25519 and P-256. A hybrid combines a classical and a post-quantum key exchange and
stays safe while either part holds. A server with no hybrid gets a **warn**: its recorded traffic could be decrypted
once a large quantum computer exists.

**TLS certificate.** Key and signature algorithms and key size of each certificate in the chain. A classical
certificate is **info**, not warn: forging one needs a quantum computer at the time of the connection, so it does
not put recorded traffic at risk. RSA keys under 2048 bits and chains that do not verify are **warn**.

**SSH key exchange.** The server's version line and its key-exchange offer (KEXINIT), read before any key exchange
or login. `mlkem768x25519-sha256` is **good**; only `sntrup761x25519-sha512` (a hybrid, but not the NIST-standard
ML-KEM) is **info**; no hybrid at all is **warn**. Host key types are listed as **info**.

**JWKS (optional).** The key types an OpenID Connect provider or API publishes for token signing. Classical keys
are **info**; ML-DSA or SLH-DSA keys (`kty` "AKP") are recognised as post-quantum.

**DNSSEC.** A few DNS queries to a recursive resolver (UDP, TCP when the answer is truncated): the zone that holds
the name, its DNSKEY set, the DS records its parent publishes (each digest recomputed from the keys), and the
algorithms that sign the DNSKEY set. A zone with no DNSSEC is **warn**: its answers can be forged today, and a zone
has to be signed before it can move to a post-quantum algorithm. Keys without a DS at the parent are **warn**; a DS
that matches no key, a DS without keys, or a zone the resolver refuses as bogus are **fail**. Algorithms the IANA
registry marks MUST NOT for signing (RSA/SHA-1, DSA, RSA/MD5, GOST 2001) are **warn**. A correctly signed zone
with a classical algorithm is **info**: signatures protect answers as they arrive, so recorded DNS traffic is not at
risk later, but a quantum computer could forge them while a key is in use.

Every DNSSEC algorithm defined in an RFC is classical. IANA's DNSSEC algorithm registry (checked 2026-12-08, last
updated 2026-12-03) also lists two post-quantum algorithms, 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44), assigned from
Internet-Drafts; this tool reports them as post-quantum (**good**), and adds an **info** when a zone uses only them,
because validators that do not implement an algorithm treat the zone as unsigned. The resolver's AD bit is shown as
"validated"; it only means something if that resolver validates (a resolver on a home router may not). If it answers
SERVFAIL even with checking disabled, run again with a public validating resolver (`-resolver 9.9.9.9:53`).

Not checked yet: QUIC/HTTP/3, mail servers (STARTTLS), client-certificate setups.

Each finding has a level (good, info, warn, fail), a code (`tls.no-hybrid`), a plain-language explanation and fix
steps. A target's verdict is its worst finding; the run's verdict is the worst target.

## Fixes, with dates

Checked on 2026-12-07:

- **OpenSSL 3.5.0** (released 2025-04-08) supports ML-KEM and sends an X25519MLKEM768 key share by default
  ([release notes](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)). nginx, HAProxy and others pick
  it up when built against it; with an explicit group list, put `X25519MLKEM768` first (nginx:
  `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`).
- **Go 1.24** and later enable X25519MLKEM768 in `crypto/tls` by default, unless `CurvePreferences` is set; Go 1.26
  adds SecP256r1MLKEM768 and SecP384r1MLKEM1024 ([crypto/tls docs](https://pkg.go.dev/crypto/tls#Config)).
- **OpenSSH 9.0** (2022-04-08) made the `sntrup761x25519-sha512` hybrid the default; **9.9** (2024-09-19) added
  `mlkem768x25519-sha256`; **10.0** (2025-04-09) made it the default
  ([release notes](https://www.openssh.com/releasenotes.html)).
- Behind a CDN or managed load balancer, the edge terminates TLS; its settings decide the result.

## GitHub Action

```yaml
- uses: Everleafapp/pq-site-check@main
  with:
    targets: example.com ssh://example.com dnssec://example.com
    fail-on: warn          # none, warn or fail
    output-dir: pq-report  # report.json, report.html, report.txt, cbom.json
    resolver: 9.9.9.9:53   # optional, for dnssec:// targets
```

The text report goes to the job summary and the overall verdict to the `verdict` output. Pin a commit hash
instead of `main` in production workflows.

## Static report page

`report/index.html` opens a JSON report in the browser without uploading it anywhere. `-html` writes the same page
with the report embedded.

## Preset list

`presets/crypto-infra.txt` lists public crypto-infrastructure host names (RPC gateways, explorers, wallet back
ends) to use as input: `pq-site-check -hosts presets/crypto-infra.txt`. It is a list of places to look, not a list
of results; this repository publishes no results about named companies.

## Known answers

- `go test ./...` starts Go TLS servers in fixed configurations (all hybrids, one hybrid, classical only, TLS 1.2
  only, untrusted RSA-1024) and fake SSH servers with fixed KEXINIT offers (ML-KEM, sntrup761 only, classical, and
  malformed packets), and checks each result.
- `matrix/local.sh` does the same with real binaries on 127.0.0.1: OpenSSL `s_server` with and without
  X25519MLKEM768, and OpenSSH `sshd` with default and classical-only key exchange. Recorded run:
  [runs/](runs/) (OpenSSL 3.6.2 and OpenSSH 10.2p1, 4 of 4 expected findings; its CBOM validates against the
  CycloneDX 1.6 schema).
- `go test ./check` also runs a fake DNS resolver on 127.0.0.1 with a signed zone, an unsigned one, keys without
  DS, a DS for another key, a DS without keys, a bogus zone, RSA/SHA-1, ML-DSA-44 only, SERVFAIL, and a DNSKEY
  answer truncated over UDP; the key tag and DS digest code is checked against the examples in RFC 4034 (5.4) and
  RFC 4509 (2.3); `FuzzParseMsg` fuzzes the DNS parser. Recorded run against the documentation zone example.com and
  the deliberately broken test zone dnssec-failed.org: [runs/](runs/).
- Limitation: the "old" servers are current binaries with the hybrids switched off. Testing real old OpenSSL and
  OpenSSH builds needs containers, which this matrix does not use yet.

## Layout

```
cmd/pq-site-check  command line
check/             TLS, SSH, JWKS and DNSSEC checks, a minimal DNS client, findings, target parsing
cbom/              CycloneDX 1.6 CBOM
report/            text and HTML reports, static page
matrix/            known-answer matrix with real server binaries
presets/           optional input lists
action.yml         GitHub Action
ci/                CI workflow (copy to .github/workflows/ to enable)
```

## License

MIT. See [LICENSE](LICENSE).
