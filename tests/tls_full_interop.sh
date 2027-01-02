#!/usr/bin/env bash
# Full TLS feature interoperability checks:
#   TLS 1.3 (RSA/ECDSA, mTLS, PSK resumption + 0-RTT, OCSP/CRL)
#   TLS 1.2 (ECDHE_RSA/ECDHE_ECDSA, mTLS)
#   PDO MySQL TLS
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
PHP=${PHP:-php}
BASE=${TLS_PORT_BASE:-18700}
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
wait_port() {
  for _ in $(seq 1 60); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done
  return 1
}
wait_ready() { for _ in $(seq 1 60); do [[ -s "$1" ]] && return 0; sleep 0.1; done; return 1; }

bash tests/gen_tls_certs.sh tests/_tls_certs >/dev/null
CERTS=tests/_tls_certs
cat "$CERTS/leaf.pem" "$CERTS/inter.pem" > "$CERTS/server_chain.pem"
openssl req -new -newkey rsa:2048 -nodes -keyout "$CERTS/client.key" -out "$CERTS/client.csr" -subj '/CN=mtls-client' 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$CERTS/client.ext"
openssl x509 -req -in "$CERTS/client.csr" -CA "$CERTS/root.pem" -CAkey "$CERTS/root.key" -CAcreateserial \
  -out "$CERTS/client_chain.pem" -days 365 -sha256 -extfile "$CERTS/client.ext" 2>/dev/null

EC=tests/_ec_certs
mkdir -p "$EC"
openssl ecparam -name prime256v1 -genkey -noout -out "$EC/ecroot.key"
openssl req -x509 -new -key "$EC/ecroot.key" -out "$EC/ecroot.pem" -days 365 -sha256 -subj '/CN=EC Root' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$EC/ecinter.key"
openssl req -new -key "$EC/ecinter.key" -out "$EC/ecinter.csr" -subj '/CN=EC Inter' 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' > "$EC/inter.ext"
openssl x509 -req -in "$EC/ecinter.csr" -CA "$EC/ecroot.pem" -CAkey "$EC/ecroot.key" -CAcreateserial \
  -out "$EC/ecinter.pem" -days 365 -sha256 -extfile "$EC/inter.ext" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$EC/ecleaf.key"
openssl req -new -key "$EC/ecleaf.key" -out "$EC/ecleaf.csr" -subj '/CN=api.example.test' 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.example.test,IP:127.0.0.1\n' > "$EC/leaf.ext"
openssl x509 -req -in "$EC/ecleaf.csr" -CA "$EC/ecinter.pem" -CAkey "$EC/ecinter.key" -CAcreateserial \
  -out "$EC/ecleaf.pem" -days 365 -sha256 -extfile "$EC/leaf.ext" 2>/dev/null
ECI=tests/_ec_interop
mkdir -p "$ECI"
cp "$EC/ecroot.pem" "$ECI/root.pem"
cp "$EC/ecleaf.key" "$ECI/leaf.key"
cat "$EC/ecleaf.pem" "$EC/ecinter.pem" > "$ECI/chain.pem"
cp "$EC/ecinter.pem" "$ECI/decoy.pem"

bash tests/gen_tls_feature_certs.sh >/dev/null
REV=tests/_revo_certs
RI=tests/_revo_interop
mkdir -p "$RI"
cp "$REV/root.pem" "$REV/good.pem" "$REV/good.resp" "$RI/"
cp "$REV/good.key" "$RI/leaf.key"
mv "$RI/good.pem" "$RI/chain.pem"

echo "[1/7] compiling fixtures"
for f in tls_client tls_server tls_resume_server tls_resume_client tls_revo_server tls_revo_client \
         tls12_resume_server tls12_resume_client pdo_mysql_tls; do
  "$PHP" -d memory_limit=2048M bin/aot compile "tests/fixtures/$f.php" -o "tests/_$f.exe" >/dev/null
done

echo "[2/7] TLS 1.3 RSA + ECDSA interop"
P=$BASE
openssl s_server -accept "$P" -cert "$CERTS/leaf.pem" -cert_chain "$CERTS/inter.pem" -key "$CERTS/leaf.key" -CAfile "$CERTS/root.pem" \
  -tls1_3 -www -quiet >/dev/null 2>&1 & PIDS+=($!)
wait_port "$P"
for m in stream http curl; do ./tests/_tls_client.exe "$CERTS" "$P" "$m" 127.0.0.1 s_server; done
P=$((P+1))
openssl s_server -accept "$P" -cert "$ECI/chain.pem" -cert_chain "$ECI/decoy.pem" -key "$ECI/leaf.key" \
  -CAfile "$ECI/root.pem" -tls1_3 -www -quiet >/dev/null 2>&1 & PIDS+=($!)
wait_port "$P"
for m in stream http curl; do ./tests/_tls_client.exe "$ECI" "$P" "$m" 127.0.0.1 s_server; done
P=$((P+1))
./tests/_tls_server.exe "$ECI" "$P" tests/_ready_full1.txt >tests/_full_srv1.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full1.txt
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_3 -connect "127.0.0.1:$P" -CAfile "$ECI/root.pem" -quiet 2>/dev/null | grep -q 'aot-tls13-server'

echo "[3/7] TLS 1.3 mutual authentication (mTLS)"
P=$((P+1))
openssl s_server -accept "$P" -cert "$CERTS/leaf.pem" -cert_chain "$CERTS/inter.pem" -key "$CERTS/leaf.key" -CAfile "$CERTS/root.pem" \
  -Verify 1 -tls1_3 -www -quiet >/dev/null 2>&1 & PIDS+=($!)
wait_port "$P"
./tests/_tls_client.exe "$CERTS" "$P" mtls 127.0.0.1 s_server
./tests/_tls_client.exe "$CERTS" "$P" curl_mtls 127.0.0.1 s_server
P=$((P+1))
./tests/_tls_server.exe "$CERTS" "$P" mtls tests/_ready_full2.txt >tests/_full_srv2.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full2.txt
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_3 -connect "127.0.0.1:$P" -CAfile "$CERTS/root.pem" \
      -cert "$CERTS/client_chain.pem" -key "$CERTS/client.key" -quiet 2>/dev/null | grep -q 'aot-tls13-server'

echo "[4/7] TLS 1.3 session resumption and 0-RTT"
P=$((P+1))
./tests/_tls_resume_server.exe "$CERTS" "$P" tests/_ready_full3.txt >tests/_full_srv3.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full3.txt
./tests/_tls_resume_client.exe "$CERTS" "$P"
grep -q 'conn1:psk=Y:early=Y:edata=ZERO_RTT_PAYLOAD' tests/_full_srv3.log

echo "[5/7] OCSP stapling / CRL revocation"
python -m http.server 18999 --directory "$REV" >/dev/null 2>&1 & PIDS+=($!)
P=$((P+1))
./tests/_tls_revo_server.exe "$RI" "$P" tests/_ready_full4.txt >tests/_full_srv4.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full4.txt
./tests/_tls_revo_client.exe "$RI" "$P" staple
P=$((P+1))
./tests/_tls_revo_server.exe "$RI" "$P" tests/_ready_full5.txt >tests/_full_srv5.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full5.txt
./tests/_tls_revo_client.exe "$RI" "$P" nostaple

echo "[6/7] TLS 1.2 interop and mTLS"
P=$((P+1))
openssl s_server -accept "$P" -cert "$CERTS/leaf.pem" -cert_chain "$CERTS/inter.pem" -key "$CERTS/leaf.key" -CAfile "$CERTS/root.pem" \
  -tls1_2 -www -quiet >/dev/null 2>&1 & PIDS+=($!)
wait_port "$P"
./tests/_tls_client.exe "$CERTS" "$P" tls12 127.0.0.1 s_server
./tests/_tls_client.exe "$CERTS" "$P" tls12_mtls 127.0.0.1 s_server
P=$((P+1))
./tests/_tls_server.exe "$CERTS" "$P" tls12 tests/_ready_full6.txt >tests/_full_srv6.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full6.txt
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_2 -connect "127.0.0.1:$P" -CAfile "$CERTS/root.pem" -quiet 2>/dev/null | grep -q 'aot-tls13-server'
P=$((P+1))
./tests/_tls_server.exe "$CERTS" "$P" tls12_mtls tests/_ready_full7.txt >tests/_full_srv7.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full7.txt
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' \
  | openssl s_client -tls1_2 -connect "127.0.0.1:$P" -CAfile "$CERTS/root.pem" \
      -cert "$CERTS/client_chain.pem" -key "$CERTS/client.key" -quiet 2>/dev/null | grep -q 'aot-tls13-server'

echo "[6b/7] TLS 1.2 session resumption and OCSP stapling"
P=$((P+1))
rm -f tests/_ready_full12res.txt
./tests/_tls12_resume_server.exe "$CERTS" "$P" tests/_ready_full12res.txt >tests/_full_srv12res.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full12res.txt
./tests/_tls12_resume_client.exe "$CERTS" "$P"
grep -q 'conn1:resumed=Y:sid=32' tests/_full_srv12res.log
P=$((P+1))
./tests/_tls_revo_server.exe "$RI" "$P" tests/_ready_full12revo.txt tls12 >tests/_full_srv12revo.log 2>&1 & PIDS+=($!)
wait_ready tests/_ready_full12revo.txt
./tests/_tls_revo_client.exe "$RI" "$P" staple tls12

echo "[7/7] PDO MySQL TLS"
rm -f tests/_mysql_tls_full_ready.txt
python tests/fixtures/mysql_tls_mock_py.py tests/_mysql_tls_full_ready.txt "$CERTS" >tests/_full_mysql.log 2>&1 & PIDS+=($!)
wait_ready tests/_mysql_tls_full_ready.txt
./tests/_pdo_mysql_tls.exe tests/_mysql_tls_full_ready.txt
rm -f tests/_mysql_tls_full_ready.txt
python tests/fixtures/mysql_tls_mock_py.py tests/_mysql_tls_full_ready.txt "$CERTS" >tests/_full_mysql2.log 2>&1 & PIDS+=($!)
wait_ready tests/_mysql_tls_full_ready.txt
./tests/_pdo_mysql_tls.exe tests/_mysql_tls_full_ready.txt badca
echo "TLS FULL INTEROP: ALL OK"
