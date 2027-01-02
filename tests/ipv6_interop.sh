#!/usr/bin/env bash
# IPv6 interoperability checks: TCP sockets, TLS/HTTPS over ::1 with IPv6 SAN,
# PDO MySQL over IPv6.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
PHP=${PHP:-php}
BASE=${IPV6_PORT_BASE:-18820}
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
wait_ready() { for _ in $(seq 1 60); do [[ -s "$1" ]] && return 0; sleep 0.1; done; return 1; }

V6=tests/_v6_certs
mkdir -p "$V6"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$V6/root.key" -out "$V6/root.pem" -days 365 -sha256 \
  -subj '/CN=IPv6 Test Root' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout "$V6/leaf.key" -out "$V6/leaf.csr" \
  -subj '/CN=ipv6.example.test' 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:ipv6.example.test,IP:::1\n' > "$V6/leaf.ext"
openssl x509 -req -in "$V6/leaf.csr" -CA "$V6/root.pem" -CAkey "$V6/root.key" -CAcreateserial \
  -out "$V6/leaf.pem" -days 365 -sha256 -extfile "$V6/leaf.ext" 2>/dev/null
cat "$V6/leaf.pem" "$V6/root.pem" > "$V6/chain6.pem"

echo "[1/4] compiling fixtures"
for f in ipv6_net ipv6_tls pdo_mysql_v6; do
  "$PHP" -d memory_limit=2048M bin/aot compile "tests/fixtures/$f.php" -o "tests/_$f.exe" >/dev/null
done

echo "[2/4] IPv6 TCP loopback"
P=$BASE
rm -f tests/_ready_v6a.txt
./tests/_ipv6_net.exe "$P" server tests/_ready_v6a.txt >tests/_v6a_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_v6a.txt
./tests/_ipv6_net.exe "$P" client
grep -q SERVER_OK tests/_v6a_srv.log

echo "[3/4] IPv6 TLS and HTTPS (IPv6 SAN ::1)"
P=$((P+1))
rm -f tests/_ready_v6b.txt
./tests/_ipv6_tls.exe "$V6" "$P" server tests/_ready_v6b.txt >tests/_v6b_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_v6b.txt
./tests/_ipv6_tls.exe "$V6" "$P" client tls
P=$((P+1))
rm -f tests/_ready_v6c.txt
./tests/_ipv6_tls.exe "$V6" "$P" server tests/_ready_v6c.txt >tests/_v6c_srv.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_v6c.txt
./tests/_ipv6_tls.exe "$V6" "$P" client https

echo "[4/4] PDO MySQL over IPv6"
rm -f tests/_ready_v6mysql.txt
python tests/fixtures/mysql_v6_mock.py tests/_ready_v6mysql.txt >tests/_v6mysql.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_v6mysql.txt
./tests/_pdo_mysql_v6.exe tests/_ready_v6mysql.txt
echo "IPV6 INTEROP: ALL OK"
