# Runs

Recorded runs of the known-answer matrix (`matrix/local.sh`: servers on 127.0.0.1 with throwaway keys), and a
DNSSEC check of two zones that exist for testing and documentation.

| File | What | Result |
|---|---|---|
| `matrix-2026-12-07.json` | report: OpenSSL 3.6.2 `s_server` with and without X25519MLKEM768, OpenSSH 10.2p1 `sshd` with default and classical-only KexAlgorithms | 4 of 4 expected findings |
| `matrix-2026-12-07.cbom.json` | the CycloneDX 1.6 CBOM of the same run | 20 components; 0 errors against the CycloneDX 1.6 JSON schema |

| `dnssec-2026-12-08.json` | DNSSEC check of the documentation zone example.com and the deliberately broken test zone dnssec-failed.org, through the public resolver 9.9.9.9 | example.com: signed with ECDSAP256SHA256 (13), DS matches, validated (info); dnssec-failed.org: bogus (fail), its DS matches no key |
| `dnssec-2026-12-08.cbom.json` | the CBOM of the same run | 1 component; 0 errors against the CycloneDX 1.6 JSON schema |

The DNSSEC algorithm table in `check/dnssec.go` was copied from IANA's "DNS Security Algorithm Numbers" registry
(`dns-sec-alg-numbers-1.csv`, registry updated 2026-12-03, read 2026-12-08, SHA-256 of the CSV
`d4329025f5429518b94e3084851a85a80a416b43e22b74d4eb774bff1db217ed`). Same day, the same check through two other
public resolvers (1.1.1.1 and 8.8.8.8) gave the same findings for both zones.

Apart from those two test zones, checks of other people's sites are not kept here.
