#!/usr/bin/env bash
# Linux (ELF) TLS 1.3 interoperability checks, intended to run inside WSL/Linux.
# Host prerequisites (run on the Windows host before invoking this script):
#   php -d memory_limit=2048M bin/aot compile tests/fixtures/tls_client.php -o tests/_tls_client_linux --target elf
#   php -d memory_limit=2048M bin/aot compile tests/fixtures/tls_server.php -o tests/_tls_server_linux --target elf
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1

CERTS=${TLS_CERTS_DIR:-tests/_tls_certs_linux}
BASE=${TLS_PORT_BASE:-18453}
SSLPORT=$BASE
AOTPORT=$((BASE + 1))
A2APORT=$((BASE + 3))
CLIENT=tests/_tls_client_linux
SERVER=tests/_tls_server_linux
READY=$(mktemp)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  rm -f "$READY"
}
trap cleanup EXIT

[[ -x "$CLIENT" && -x "$SERVER" ]] || {
  echo "missing ELF binaries $CLIENT / $SERVER" >&2; exit 2;
}
bash tests/gen_tls_certs.sh "$CERTS" >/dev/null
echo "[1/4] Linux OpenSSL s_server <-> ELF AOT client (stream/http/curl)"
openssl s_server -accept "$SSLPORT" -cert "$CERTS/leaf.pem" -key "$CERTS/leaf.key" \
  -cert_chain "$CERTS/inter.pem" -CAfile "$CERTS/root.pem" -tls1_3 -www -quiet \
  >/dev/null 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$SSLPORT") 2>/dev/null; then break; fi
  sleep 0.1
done
for mode in stream http curl; do
  "$CLIENT" "$CERTS" "$SSLPORT" "$mode" 127.0.0.1
done

echo "[2/4] ELF AOT server <-> Linux OpenSSL s_client -tls1_3"
rm -f "$READY"
"$SERVER" "$CERTS" "$AOTPORT" "$READY" >tests/_aot_srv_linux.log 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [[ -s "$READY" ]] && break; sleep 0.1; done
[[ -s "$READY" ]] || { cat tests/_aot_srv_linux.log; exit 1; }
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_3 -connect "127.0.0.1:$AOTPORT" \
      -CAfile "$CERTS/root.pem" -quiet 2>/dev/null \
  | grep -q 'aot-tls13-server'
echo "s_client OK"

echo "[3/4] ELF AOT server <-> ELF AOT client"
rm -f "$READY"
"$SERVER" "$CERTS" "$A2APORT" "$READY" >tests/_aot_srv_linux2.log 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [[ -s "$READY" ]] && break; sleep 0.1; done
[[ -s "$READY" ]] || { cat tests/_aot_srv_linux2.log; exit 1; }
"$CLIENT" "$CERTS" "$A2APORT" stream 127.0.0.1 'aot-tls13-server'

echo "[4/4] wrong CA -> CURLE_PEER_FAILED_VERIFICATION=60"
"$CLIENT" "$CERTS" "$SSLPORT" badca 127.0.0.1
echo "Linux ELF TLS interop: ALL OK"
