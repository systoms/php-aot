#!/usr/bin/env bash
# Generate a deterministic test PKI for TLS 1.3 interop verification:
#   root (sha384WithRSAEncryption) -> intermediate (pathlen:0 + nameConstraints)
#   -> leaf (sha256WithRSAEncryption, SAN DNS + IP), plus a same-subject decoy
#   intermediate with a different key (for issuer-search/backtracking tests).
set -Eeuo pipefail
DIR=${1:-tests/_tls_certs}
mkdir -p "$DIR"
cd "$DIR"

openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 \
    -subj '/CN=Test Root CA' -sha384 \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' 2>/dev/null

openssl req -new -newkey rsa:2048 -nodes -keyout inter.key -out inter.csr \
    -subj '/CN=Test Intermediate CA' 2>/dev/null
cat > inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
nameConstraints=critical,permitted;DNS:.example.test,permitted;IP:127.0.0.0/255.0.0.0,permitted;IP:192.0.2.0/255.255.255.0
EOF
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial \
    -out inter.pem -days 1825 -sha384 -extfile inter.ext 2>/dev/null

openssl req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr \
    -subj '/CN=api.example.test' 2>/dev/null
cat > leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:api.example.test,IP:127.0.0.1,IP:192.0.2.10
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -CAcreateserial \
    -out leaf.pem -days 365 -sha256 -extfile leaf.ext 2>/dev/null

openssl req -new -newkey rsa:2048 -nodes -keyout decoy.key -out decoy.csr \
    -subj '/CN=Test Intermediate CA' 2>/dev/null
cat > decoy.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
openssl x509 -req -in decoy.csr -CA root.pem -CAkey root.key -CAcreateserial \
    -out decoy.pem -days 1825 -sha256 -extfile decoy.ext 2>/dev/null

cat leaf.pem inter.pem root.pem > chain.pem
openssl verify -CAfile root.pem -untrusted inter.pem leaf.pem
echo "PKI ready in $DIR"
