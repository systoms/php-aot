#!/usr/bin/env bash
# HTTP/3 (QUIC v1 + TLS 1.3 + QPACK) client interoperability against aioquic:
#   - GET / POST (upload) / 150KB response over a full QUIC handshake
#   - real ACK range bookkeeping, flow control, connection close
#   - cURL CURLOPT_HTTP_VERSION_3 + CURLINFO_HTTP_VERSION
# Requires: python3 with aioquic (pip install aioquic); skipped otherwise.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
PHP=${PHP:-php}
BASE=${H3_PORT_BASE:-19540}
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
fail() { echo "HTTP3 INTEROP FAIL: $*" >&2; exit 1; }
wait_ready() { for _ in $(seq 1 120); do [[ -s "$1" ]] && return 0; sleep 0.1; done; return 1; }
expect_eq() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "--- expected: $expected" >&2
    echo "--- actual:   $actual" >&2
    fail "$name mismatch"
  fi
  echo "  ok $name"
}
if ! command -v python >/dev/null 2>&1; then
  echo "HTTP3 INTEROP: SKIPPED (python not found)"
  exit 0
fi
if ! python -c "import aioquic" >/dev/null 2>&1; then
  echo "HTTP3 INTEROP: SKIPPED (aioquic not installed; pip install aioquic)"
  exit 0
fi

bash tests/gen_tls_certs.sh tests/_tls_certs >/dev/null
CERTS=tests/_tls_certs
cat "$CERTS/leaf.pem" "$CERTS/inter.pem" > "$CERTS/server_chain.pem"

echo "[1/7] compiling fixtures"
"$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/http3_client.php -o tests/_http3_client.exe >/dev/null
"$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/http2_multi.php -o tests/_http2_multi.exe >/dev/null
"$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/http3_server.php -o tests/_http3_server.exe >/dev/null

echo "[2/7] HTTP/3 client <-> aioquic server (handshake, GET/POST/big, cURL)"
P=$BASE
rm -f tests/_h3_ready.txt
python tests/fixtures/h3_py_server.py "$CERTS" "$P" tests/_h3_ready.txt >tests/_h3_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h3_ready.txt || fail "aioquic h3 server did not start"
expect_eq "h3 get/post/big" $'get=200:3.0:hello-h3:/hello?x=1:abc:python:-\npost=201:18:echo:hello-h:-\nbig=200:150000:B:-\nplain=err' \
  "$(./tests/_http3_client.exe "https://127.0.0.1:$P" "$CERTS/root.pem")"
expect_eq "h3 via curl" "feat=Y:Y;h3=hello-h3:4:0:" \
  "$(./tests/_http2_multi.exe http3 "https://127.0.0.1:$P" "$CERTS/root.pem")"

echo "[3/7] native AOT HTTP/3 server (QUIC handshake + H3) with aioquic + AOT clients"
P=$((P+1))
rm -f tests/_h3srv_ready.txt
./tests/_http3_server.exe "$CERTS" "$P" tests/_h3srv_ready.txt 5 >tests/_h3srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h3srv_ready.txt || fail "aot h3 server did not start"
expect_eq "h3 server via aioquic client" "PY get status= 200 body= hello-h3:/hello:py
PY post status= 201 body= echo:py-post-body" \
  "$(python tests/fixtures/h3_py_client.py "$P" | tr -d '\r')"
expect_eq "h3 server via AOT client" $'get=200:3.0:hello-h3:/hello:abc:-:-\npost=201:18:echo:hello-h:-\nbig=200:150000:B:-\nplain=err' \
  "$(./tests/_http3_client.exe "https://127.0.0.1:$P" "$CERTS/root.pem")"

echo "[4/7] loss recovery: every Nth datagram dropped through a lossy UDP proxy"
P=$((P+1))
rm -f tests/_h3_ready.txt tests/_h3proxy_ready.txt
python tests/fixtures/h3_py_server.py "$CERTS" "$P" tests/_h3_ready.txt >tests/_h3_srv.log 2>&1 & PIDS+=($!)
python tests/fixtures/h3_lossy_proxy.py $((P+1)) "$P" 8 12 tests/_h3proxy_ready.txt >/dev/null 2>&1 & PIDS+=($!)
wait_ready tests/_h3_ready.txt || fail "aioquic server did not start"
wait_ready tests/_h3proxy_ready.txt || fail "lossy proxy did not start"
expect_eq "AOT client over lossy proxy" $'get=200:3.0:hello-h3:/hello?x=1:abc:python:-\npost=201:18:echo:hello-h:-\nplain=err' \
  "$(./tests/_http3_client.exe "https://127.0.0.1:$((P+1))" "$CERTS/root.pem" fast)"
P=$((P+2))
rm -f tests/_h3srv_ready.txt tests/_h3proxy2_ready.txt
./tests/_http3_server.exe "$CERTS" "$P" tests/_h3srv_ready.txt 4 >tests/_h3srv2.log 2>&1 & PIDS+=($!)
python tests/fixtures/h3_lossy_proxy.py $((P+1)) "$P" 8 14 tests/_h3proxy2_ready.txt >/dev/null 2>&1 & PIDS+=($!)
wait_ready tests/_h3srv_ready.txt || fail "aot h3 server did not start"
wait_ready tests/_h3proxy2_ready.txt || fail "lossy proxy did not start"
expect_eq "AOT server over lossy proxy" "PY get status= 200 body= hello-h3:/hello:py
PY post status= 201 body= echo:py-post-body" \
  "$(python tests/fixtures/h3_py_client.py $((P+1)) | tr -d '\r')"

echo "[5/7] TLS 1.3 session resumption over QUIC (full handshake then PSK resume)"
P=$((P+2))
rm -f tests/_h3srv_ready.txt
./tests/_http3_server.exe "$CERTS" "$P" tests/_h3srv_ready.txt 4 >tests/_h3srv3.log 2>&1 & PIDS+=($!)
wait_ready tests/_h3srv_ready.txt || fail "aot h3 server did not start"
ACTUAL_RES="$(./tests/_http3_client.exe "https://127.0.0.1:$P" "$CERTS/root.pem" resume)"
EXPECTED_RES="$(printf 'r1=resumed=N:-\nr2=resumed=Y:-')"
if [ "$ACTUAL_RES" != "$EXPECTED_RES" ]; then
  echo "--- expected: $EXPECTED_RES" >&2
  echo "--- actual:   $ACTUAL_RES" >&2
  fail "h3 session resumption mismatch"
fi
echo "  ok h3 session resumption"

echo "[6/7] TLS 1.3 0-RTT early data over QUIC (first-flight request)"
P=$((P+2))
rm -f tests/_h3srv_ready.txt
./tests/_http3_server.exe "$CERTS" "$P" tests/_h3srv_ready.txt 4 >tests/_h3srv4.log 2>&1 & PIDS+=($!)
wait_ready tests/_h3srv_ready.txt || fail "aot h3 server did not start"
ACTUAL_EARLY="$(./tests/_http3_client.exe "https://127.0.0.1:$P" "$CERTS/root.pem" early)"
EXPECTED_EARLY="$(printf 'e1=early=N:-\ne2=early=Y:-')"
if [ "$ACTUAL_EARLY" != "$EXPECTED_EARLY" ]; then
  echo "--- expected: $EXPECTED_EARLY" >&2
  echo "--- actual:   $ACTUAL_EARLY" >&2
  fail "h3 0-RTT early data mismatch"
fi
echo "  ok h3 0-RTT early data"

echo "[7/7] QUIC connection migration (PATH_CHALLENGE / PATH_RESPONSE, new client port)"
P=$((P+2))
rm -f tests/_h3srv_ready.txt
./tests/_http3_server.exe "$CERTS" "$P" tests/_h3srv_ready.txt 4 >tests/_h3srv5.log 2>&1 & PIDS+=($!)
wait_ready tests/_h3srv_ready.txt || fail "aot h3 server did not start"
expect_eq "h3 connection migration" "m=migrated=Y:-" \
  "$(./tests/_http3_client.exe "https://127.0.0.1:$P" "$CERTS/root.pem" migrate)"

echo "HTTP3 INTEROP: ALL OK"
