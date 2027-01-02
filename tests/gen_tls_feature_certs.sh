#!/usr/bin/env bash
# Generate PKI fixtures for directoryName name constraints and OCSP/CRL tests.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1

DN=tests/_dn_certs
mkdir -p "$DN"
cat > "$DN/openssl.cnf" <<'EOF'
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
C = US
O = Example Root
CN = DN Root CA
[ v3_ca ]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical,permitted;dirName:dir_sect
[ dir_sect ]
C = US
O = Example Corp
[ v3_leaf ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:api.example.test,IP:127.0.0.1
EOF
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$DN/root.key" -out "$DN/root.pem" -days 365 -sha256 \
  -config "$DN/openssl.cnf" -extensions v3_ca 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout "$DN/good.key" -out "$DN/good.csr" \
  -subj '/C=US/O=Example Corp/OU=API/CN=api.example.test' 2>/dev/null
openssl x509 -req -in "$DN/good.csr" -CA "$DN/root.pem" -CAkey "$DN/root.key" -CAcreateserial \
  -out "$DN/good.pem" -days 365 -sha256 -extfile "$DN/openssl.cnf" -extensions v3_leaf 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout "$DN/bad.key" -out "$DN/bad.csr" \
  -subj '/C=US/O=Other Corp/CN=api.example.test' 2>/dev/null
openssl x509 -req -in "$DN/bad.csr" -CA "$DN/root.pem" -CAkey "$DN/root.key" -CAcreateserial \
  -out "$DN/bad.pem" -days 365 -sha256 -extfile "$DN/openssl.cnf" -extensions v3_leaf 2>/dev/null

RV=tests/_revo_certs
mkdir -p "$RV"
cat > "$RV/ca.cnf" <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = .
new_certs_dir = .
unique_subject = no
database = index.txt
serial = serial.txt
default_md = sha256
default_days = 365
policy = policy_any
crlnumber = crlnumber.txt
default_crl_days = 30
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = req_dn
prompt = no
[ req_dn ]
CN = placeholder
[ v3_leaf ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:api.example.test,IP:127.0.0.1
crlDistributionPoints = URI:http://127.0.0.1:18999/root.crl
authorityInfoAccess = OCSP;URI:http://127.0.0.1:18999/ocsp
EOF
(cd "$RV" && : > index.txt && echo 01 > serial.txt && echo 01 > crlnumber.txt && \
  openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 365 -sha256 \
    -subj '/CN=Revocation Root' -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null && \
  for n in good bad; do
    openssl req -new -newkey rsa:2048 -nodes -keyout "$n.key" -out "$n.csr" -subj '/CN=api.example.test' 2>/dev/null
    openssl ca -batch -config ca.cnf -cert root.pem -keyfile root.key -in "$n.csr" -out "$n.pem" \
      -extfile ca.cnf -extensions v3_leaf >/dev/null 2>&1
  done && \
  openssl ca -config ca.cnf -cert root.pem -keyfile root.key -revoke bad.pem >/dev/null 2>&1 && \
  openssl ca -config ca.cnf -cert root.pem -keyfile root.key -gencrl -out root.crl >/dev/null 2>&1 && \
  for n in good bad; do
    openssl ocsp -index index.txt -CA root.pem -rsigner root.pem -rkey root.key -no_nonce \
      -issuer root.pem -cert "$n.pem" -reqout "$n.req" >/dev/null 2>&1
    openssl ocsp -index index.txt -CA root.pem -rsigner root.pem -rkey root.key -no_nonce \
      -reqin "$n.req" -respout "$n.resp" >/dev/null 2>&1
  done)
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

echo "Feature PKI ready"
