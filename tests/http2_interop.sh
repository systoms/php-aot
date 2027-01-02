#!/usr/bin/env bash
# HTTP/2 interoperability checks against Node.js:
#   - TLS 1.3 ALPN h2 (HPACK Huffman, dynamic table, big headers, DATA flow control)
#   - HTTP/1.1 fallback when the server does not negotiate h2
#   - HTTPS session resumption, Http::multi and curl_multi multiplexing
#   - h2c prior knowledge (GET, 100KB upload, multiplexing, cURL)
#   - h2c HTTP/1.1 Upgrade (AOT client + Node raw client) and fallback
#   - native AOT HttpServer h2c server against the Node http2 client
#   - HTTP/2 server push (PUSH_PROMISE) and CONNECT tunnels, both directions
#   - cURL HTTP version constants / HTTP/3 requirements
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
PHP=${PHP:-php}
BASE=${HTTP2_PORT_BASE:-18840}
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
fail() { echo "HTTP2 INTEROP FAIL: $*" >&2; exit 1; }
wait_ready() { for _ in $(seq 1 100); do [[ -s "$1" ]] && return 0; sleep 0.1; done; return 1; }
wait_log() { for _ in $(seq 1 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
expect_eq() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "--- expected: $expected" >&2
    echo "--- actual:   $actual" >&2
    fail "$name mismatch"
  fi
  echo "  ok $name"
}
expect_count() {
  local name="$1" file="$2" pattern="$3" expected="$4" actual
  actual=$(grep -c "$pattern" "$file" 2>/dev/null || true)
  if [[ "$actual" != "$expected" ]]; then fail "$name: $pattern count=$actual expected=$expected in $file"; fi
  echo "  ok $name"
}
if ! command -v node >/dev/null 2>&1; then
  echo "HTTP2 INTEROP: SKIPPED (node not found)"
  exit 0
fi

bash tests/gen_tls_certs.sh tests/_tls_certs >/dev/null
CERTS=tests/_tls_certs
cat "$CERTS/leaf.pem" "$CERTS/inter.pem" > "$CERTS/server_chain.pem"

echo "[1/11] compiling fixtures"
for f in http2_client http2_multi http2_server tls_server; do
  "$PHP" -d memory_limit=2048M bin/aot compile tests/fixtures/$f.php -o tests/_$f.exe >/dev/null
done

echo "[2/11] HTTP/2 over TLS 1.3 (ALPN h2, HPACK Huffman, DATA flow control) + HTTP/1.1 fallback"
P=$BASE
rm -f tests/_h2_ready.txt
node tests/fixtures/http2_node_server.js "$CERTS" "$P" tests/_h2_ready.txt >tests/_h2_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_ready.txt || fail "node h2 server did not start"
expect_eq "tls get" "status=200 len=23 head=hello-h2:/hello?x=1:abc echo=- err=" \
  "$(./tests/_http2_client.exe "https://127.0.0.1:$P/hello?x=1" get "$CERTS/root.pem")"
expect_eq "tls post" "status=201 len=20 head=echo:hello-post-body echo=15 err=" \
  "$(./tests/_http2_client.exe "https://127.0.0.1:$P/post" post "$CERTS/root.pem")"
expect_eq "tls big" "status=200 len=200000 head=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB echo=- err=" \
  "$(./tests/_http2_client.exe "https://127.0.0.1:$P/big" big "$CERTS/root.pem")"
expect_eq "tls big header" "status=200 len=17 head=hello-h2:/hdr:big echo=- err=" \
  "$(./tests/_http2_client.exe "https://127.0.0.1:$P/hdr" hdr "$CERTS/root.pem")"
P=$((P+1))
rm -f tests/_h2_fallback_ready.txt
./tests/_tls_server.exe "$CERTS" "$P" tests/_h2_fallback_ready.txt >tests/_h2_fallback_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_fallback_ready.txt || fail "aot tls server did not start"
expect_eq "tls http1 fallback" "status=200 len=16 head=aot-tls13-server echo=- err=" \
  "$(./tests/_http2_client.exe "https://127.0.0.1:$P/x" get "$CERTS/root.pem")"

echo "[3/11] HTTPS session resumption, Http::multi and curl_multi multiplexing"
P=$((P+1))
rm -f tests/_h2_multi_tls_ready.txt
node tests/fixtures/http2_node_server.js "$CERTS" "$P" tests/_h2_multi_tls_ready.txt >tests/_h2_multi_tls_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_multi_tls_ready.txt || fail "node h2 TLS server did not start"
expect_eq "https sequential requests" $'seq=200:2.0:B/-;200:2.0:B/-;' \
  "$(./tests/_http2_multi.exe https_seq "https://127.0.0.1:$P" "$CERTS/root.pem")"
expect_eq "https curl sequential" "curl=B:3:0;B:3:0;" \
  "$(./tests/_http2_multi.exe https_curl "https://127.0.0.1:$P" "$CERTS/root.pem")"
expect_eq "https multi + curl_multi" $'multi=200:2.0:B;200:2.0:B;200:2.0:B;200:2.0:B;\ncmulti=B/B/B/3:3' \
  "$(./tests/_http2_multi.exe https_multi "https://127.0.0.1:$P" "$CERTS/root.pem")"
sleep 0.5
expect_count "https sessions" tests/_h2_multi_tls_srv.log "^SESSION " 6
expect_count "https streams" tests/_h2_multi_tls_srv.log "^REQ " 11

echo "[4/11] h2c prior knowledge (GET, 100KB upload, Http::multi, curl_multi)"
P=$((P+1))
rm -f tests/_h2c_ready.txt
node tests/fixtures/http2_node_h2c_server.js "$P" tests/_h2c_ready.txt >tests/_h2c_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2c_ready.txt || fail "node h2c server did not start"
expect_eq "h2c single/post" $'single=200:2.0:B:-\npost=201:100000:100005:B:-' \
  "$(./tests/_http2_multi.exe h2c_single "http://127.0.0.1:$P")"
expect_eq "h2c multi/curl" $'multi=200:2.0:B;200:2.0:B;200:2.0:B;200:2.0:B;\ncurl=B:3:0\ncmulti=B/B/B/3:3' \
  "$(./tests/_http2_multi.exe h2c_multi "http://127.0.0.1:$P")"
sleep 0.5
expect_count "h2c sessions" tests/_h2c_srv.log "^SESSION " 5
expect_count "h2c streams" tests/_h2c_srv.log "^REQ " 10

echo "[5/11] h2c HTTP/1.1 Upgrade (AOT client -> AOT HttpServer)"
P=$((P+1))
rm -f tests/_h2_upg_ready.txt
./tests/_http2_server.exe "$P" tests/_h2_upg_ready.txt 1 >tests/_h2_upg_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_upg_ready.txt || fail "aot h2 server did not start"
expect_eq "h2c upgrade" "u=200:2.0:hello:/hello:-" \
  "$(./tests/_http2_multi.exe upgrade "http://127.0.0.1:$P/hello")"
wait_log tests/_h2_upg_srv.log "H2_SRV_DONE=1" || fail "aot h2 server did not finish upgrade request"

echo "[6/11] h2c Upgrade fallback to HTTP/1.1 (plain Node server)"
P=$((P+1))
rm -f tests/_h2_plain_ready.txt
node tests/fixtures/http2_node_plain_server.js "$P" tests/_h2_plain_ready.txt >tests/_h2_plain_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_plain_ready.txt || fail "node plain server did not start"
expect_eq "upgrade fallback http1.1" "u=200:1.1:plain-http1:-" \
  "$(./tests/_http2_multi.exe upgrade "http://127.0.0.1:$P/x")"

echo "[7/11] Node http2 client -> native AOT HttpServer (GET, POST 120KB, 150KB response, concurrent streams)"
P=$((P+1))
rm -f tests/_h2_aot_ready.txt
./tests/_http2_server.exe "$P" tests/_h2_aot_ready.txt 7 >tests/_h2_aot_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_aot_ready.txt || fail "aot h2 server did not start"
expect_eq "node client" $'r1=200:ok:hello:/hello\nr2=201:aot-h2:echo:POST:2.0:6\nr3=200:120000:120005\nr4=200:150000:S\nr5=200path:/c1,200path:/c2,200path:/c3' \
  "$(node tests/fixtures/http2_node_client.js "$P")"
wait_log tests/_h2_aot_srv.log "H2_SRV_DONE=7" || fail "aot h2 server did not finish 7 requests"

echo "[8/11] Node raw HTTP/1.1 Upgrade: h2c -> native AOT HttpServer"
P=$((P+1))
rm -f tests/_h2_upg2_ready.txt
./tests/_http2_server.exe "$P" tests/_h2_upg2_ready.txt 1 >tests/_h2_upg2_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_upg2_ready.txt || fail "aot h2 server did not start"
expect_eq "node raw upgrade" "UPGRADE OK hello:/hello" \
  "$(node tests/fixtures/http2_node_upgrade.js "$P")"
wait_log tests/_h2_upg2_srv.log "H2_SRV_DONE=1" || fail "aot h2 server did not finish node upgrade request"

echo "[9/11] cURL HTTP/2 + HTTP/3 version constants"
expect_eq "curl version/option checks" "feat=Y:Y;h3plain=1:HTTP/3 requires https" \
  "$(./tests/_http2_multi.exe http3 "http://127.0.0.1:1")"

echo "[10/11] HTTP/2 server push (PUSH_PROMISE) + CONNECT tunnel (AOT client -> Node server)"
P=$((P+1))
rm -f tests/_h2_push_ready.txt
node tests/fixtures/http2_node_push_server.js "$P" tests/_h2_push_ready.txt >tests/_h2_push_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_push_ready.txt || fail "node push server did not start"
expect_eq "client push + connect" $'push=200:node-main:1:/pushed=200:node-pushed:-\nconnect=200:node:-\ntunnel=echo:ping:open\ntunnel2=echo:quit' \
  "$(./tests/_http2_multi.exe push_connect "http://127.0.0.1:$P")"

echo "[11/11] HTTP/2 server push + CONNECT tunnel (Node client -> AOT HttpServer)"
P=$((P+1))
rm -f tests/_h2_push2_ready.txt
./tests/_http2_server.exe "$P" tests/_h2_push2_ready.txt 2 >tests/_h2_push2_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_h2_push2_ready.txt || fail "aot h2 server did not start"
expect_eq "node push client" $'main=main-body;push={"/pushed.js":"console.log(1)","/pushed.txt":"pushed-text"}\ncstatus=200:xt=aot\nchtml=tun:pingtun:quit' \
  "$(node tests/fixtures/http2_node_push_client.js "$P")"
wait_log tests/_h2_push2_srv.log "H2_SRV_DONE=2" || fail "aot h2 server did not finish push/connect requests"

echo "HTTP2 INTEROP: ALL OK"
