#!/bin/sh
# Known-answer matrix with real server binaries on this machine (no Docker needed).
#
#   OPENSSL=/path/to/openssl (3.5 or later) SSHD=/path/to/sshd sh matrix/local.sh [report.json [cbom.json]]
#
# Starts four servers on 127.0.0.1 with throwaway keys made in a temporary directory, runs pq-site-check against
# them and checks that each result has the expected finding:
#
#   TLS 18443  openssl s_server -groups X25519MLKEM768:X25519   -> hybrid accepted
#   TLS 18444  openssl s_server -groups X25519:P-256            -> no hybrid
#   SSH 18422  sshd, default KexAlgorithms                       -> ML-KEM if OpenSSH >= 9.9
#   SSH 18423  sshd, KexAlgorithms curve25519-sha256 only         -> no hybrid
#
# The TLS verdicts are also "warn" because the test certificate is self-signed; the check looks at finding codes.
# The second server of each pair stands in for an old OpenSSL or OpenSSH by switching the hybrids off; a real old
# binary would be the stronger test and needs a container.
set -eu
OPENSSL=${OPENSSL:-openssl}
SSHD=${SSHD:-/usr/sbin/sshd}
OUT=${1:-}
CBOM=${2:-}
tmp=$(mktemp -d)
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT INT TERM

"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=127.0.0.1 \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" >/dev/null 2>&1
"$OPENSSL" s_server -quiet -accept 127.0.0.1:18443 -cert "$tmp/cert.pem" -key "$tmp/key.pem" -tls1_3 \
  -groups X25519MLKEM768:X25519 -naccept 100 >/dev/null 2>&1 &
pids="$pids $!"
"$OPENSSL" s_server -quiet -accept 127.0.0.1:18444 -cert "$tmp/cert.pem" -key "$tmp/key.pem" \
  -groups X25519:P-256 -naccept 100 >/dev/null 2>&1 &
pids="$pids $!"

ssh-keygen -q -t ed25519 -N "" -f "$tmp/host_ed25519" >/dev/null
for port in 18422 18423; do
  cat > "$tmp/sshd_$port" <<CFG
ListenAddress 127.0.0.1
Port $port
HostKey $tmp/host_ed25519
PidFile $tmp/sshd_$port.pid
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
CFG
done
echo "KexAlgorithms curve25519-sha256" >> "$tmp/sshd_18423"
"$SSHD" -D -e -f "$tmp/sshd_18422" >/dev/null 2>&1 &
pids="$pids $!"
"$SSHD" -D -e -f "$tmp/sshd_18423" >/dev/null 2>&1 &
pids="$pids $!"
sleep 1

echo "openssl: $("$OPENSSL" version)"
echo "sshd:    $("$SSHD" -V 2>&1 | head -1)"
go run ./cmd/pq-site-check -q -timeout 5s -json "$tmp/r.json" -cbom "$tmp/c.json" \
  127.0.0.1:18443 127.0.0.1:18444 ssh://127.0.0.1:18422 ssh://127.0.0.1:18423 || true
if [ -n "$OUT" ]; then cp "$tmp/r.json" "$OUT"; fi
if [ -n "$CBOM" ]; then cp "$tmp/c.json" "$CBOM"; fi

python3 - "$tmp/r.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
want = {"127.0.0.1:18443": "tls.hybrid", "127.0.0.1:18444": "tls.no-hybrid",
        "127.0.0.1:18422": "ssh.mlkem", "127.0.0.1:18423": "ssh.no-hybrid"}
ok = True
for t in r.get("tls", []) + r.get("ssh", []):
    got = [f["code"] for f in t["findings"]]
    good = want[t["target"]] in got
    ok &= good
    print(("PASS " if good else "FAIL ") + t["target"] + "  verdict=" + t["verdict"] + "  " + ",".join(got))
sys.exit(0 if ok else 1)
PY
