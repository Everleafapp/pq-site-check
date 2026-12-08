# Changelog

## 0.2.0 (2026-12-08)

Beta, not audited.

- **DNSSEC check** (`dnssec://example.com`, `-resolver`): finds the zone that holds a name, reads its DNSKEY set,
  the parent's DS records (digests recomputed from the keys) and the algorithms signing the DNSKEY set, through a
  recursive resolver. Findings: unsigned (warn), keys without DS (warn), DS matching no key, DS without keys and
  bogus zones (fail), algorithms IANA marks MUST NOT for signing (warn), classical algorithms (info, with the note
  that every RFC-defined DNSSEC algorithm is classical), post-quantum algorithms 18 and 19 (good), SERVFAIL even
  with checking disabled (fail, with advice to try another resolver).
- A minimal DNS client in the standard library (EDNS0 with the DO bit, CD, TCP fallback on truncation), and a fuzz
  target for its parser.
- DNSSEC results in the text, JSON and HTML reports, and DNSSEC algorithms in the CBOM.
- GitHub Action: `resolver` input.
- `cmd/pq-site-check.Run` takes a `Config` (timeout, parallelism, resolver).

## 0.1.0 (2026-12-07)

First release. Beta, not audited.

- TLS: negotiated version, cipher suite and key-exchange group; each of X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024, MLKEM1024, X25519 and P-256 offered alone; certificate chain algorithms and key sizes.
- SSH: banner and KEXINIT lists, read before any key exchange; ML-KEM hybrid, sntrup761 hybrid or classical only.
- JWKS (optional): key types of a JSON Web Key Set, with ML-DSA / SLH-DSA "AKP" keys recognised.
- Plain-language findings with fix steps; text, JSON and self-contained HTML reports; a static report page.
- CycloneDX 1.6 CBOM output, validated against the CycloneDX 1.6 JSON schema.
- GitHub Action (`action.yml`) with a step summary and a `verdict` output.
- Known answers: in-process Go servers in `go test`, and `matrix/local.sh` with real OpenSSL and OpenSSH binaries.
- `presets/crypto-infra.txt`: an optional list of public crypto-infrastructure host names.
