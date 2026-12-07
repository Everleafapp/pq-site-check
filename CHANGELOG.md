# Changelog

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
