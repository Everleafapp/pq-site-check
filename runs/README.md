# Runs

Recorded runs of the known-answer matrix (`matrix/local.sh`): servers on 127.0.0.1 with throwaway keys.

| File | What | Result |
|---|---|---|
| `matrix-2026-12-07.json` | report: OpenSSL 3.6.2 `s_server` with and without X25519MLKEM768, OpenSSH 10.2p1 `sshd` with default and classical-only KexAlgorithms | 4 of 4 expected findings |
| `matrix-2026-12-07.cbom.json` | the CycloneDX 1.6 CBOM of the same run | 20 components; 0 errors against the CycloneDX 1.6 JSON schema |

Checks of other people's sites are not kept here.
