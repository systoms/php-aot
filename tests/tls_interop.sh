#!/usr/bin/env bash
# Real TLS 1.3 interoperability checks:
#   AOT client (stream / http / curl) <-> OpenSSL s_server
#   OpenSSL s_client <-> AOT server
#   AOT client <-> AOT server
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1

PHP=${PHP:-php}
CERTS=${TLS_CERTS_DIR:-tests/_tls_certs}
BASE=${TLS_PORT_BASE:-18443}
SSLPORT=$BASE
AOTPORT=$((BASE + 1))
A2APORT=$((BASE + 3))
READY=$(mktemp)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  rm -f "$READY"
}
trap cleanup EXIT

bash tests/gen_tls_certs.sh "$CERTS" >/dev/null
echo "[1/5] compiling TLS fixtures"
"$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/tls_client.php -o tests/_tls_client.exe >/dev/null
"$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/tls_server.php -o tests/_tls_server.exe >/dev/null

echo "[2/5] OpenSSL s_server <-> AOT client (stream/http/curl)"
openssl s_server -accept "$SSLPORT" -cert "$CERTS/leaf.pem" -key "$CERTS/leaf.key" \
  -cert_chain "$CERTS/inter.pem" -CAfile "$CERTS/root.pem" -tls1_3 -www -quiet \
  >/dev/null 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$SSLPORT") 2>/dev/null; then break; fi
  sleep 0.1
done
for mode in stream http curl; do
  ./tests/_tls_client.exe "$CERTS" "$SSLPORT" "$mode" 127.0.0.1
done

echo "[3/5] AOT server <-> OpenSSL s_client -tls1_3"
rm -f "$READY"
./tests/_tls_server.exe "$CERTS" "$AOTPORT" "$READY" >tests/_aot_srv.log 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [[ -s "$READY" ]] && break; sleep 0.1; done
[[ -s "$READY" ]] || { cat tests/_aot_srv.log; exit 1; }
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_3 -connect "127.0.0.1:$AOTPORT" \
      -CAfile "$CERTS/root.pem" -quiet 2>/dev/null \
  | grep -q 'aot-tls13-server'
echo "s_client OK"

echo "[4/5] AOT server <-> AOT client"
rm -f "$READY"
./tests/_tls_server.exe "$CERTS" "$A2APORT" "$READY" >tests/_aot_srv2.log 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [[ -s "$READY" ]] && break; sleep 0.1; done
[[ -s "$READY" ]] || { cat tests/_aot_srv2.log; exit 1; }
./tests/_tls_client.exe "$CERTS" "$A2APORT" stream 127.0.0.1 'aot-tls13-server'

echo "[5/5] certificate verification failure (wrong CA -> CURLE_PEER_FAILED_VERIFICATION=60)"
./tests/_tls_client.exe "$CERTS" "$SSLPORT" badca 127.0.0.1
echo "TLS interop: ALL OK"
