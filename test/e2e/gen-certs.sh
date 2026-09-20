#!/usr/bin/env bash
# Generate a test CA plus a TLS certificate for the ACME server itself.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs

if [ ! -f certs/ca.pem ]; then
  echo "==> generating CA"
  openssl genrsa -out certs/ca.key 4096 2>/dev/null
  cat >certs/ca.ext <<'EOF'
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  openssl req -new -key certs/ca.key \
    -subj "/C=US/ST=State/L=City/O=ACME Server/CN=ACME Test CA" \
    -out certs/ca.csr
  openssl x509 -req -in certs/ca.csr -signkey certs/ca.key -days 3650 -sha256 \
    -extfile certs/ca.ext -extensions v3_ca -out certs/ca.pem
fi

if [ ! -f certs/acme-server.pem ]; then
  echo "==> generating ACME server TLS certificate (SAN: acme, localhost)"
  openssl genrsa -out certs/acme-server.key 2048 2>/dev/null
  openssl req -new -key certs/acme-server.key -subj "/CN=acme" \
    -out certs/acme-server.csr
  cat >certs/acme-server.ext <<'EOF'
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:acme,DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
keyUsage = critical, digitalSignature, keyEncipherment
EOF
  openssl x509 -req -in certs/acme-server.csr \
    -CA certs/ca.pem -CAkey certs/ca.key -CAcreateserial \
    -out certs/acme-server.pem -days 3650 -sha256 \
    -extfile certs/acme-server.ext
fi

echo "==> done"
openssl x509 -in certs/ca.pem -noout -subject -ext basicConstraints,keyUsage
openssl x509 -in certs/acme-server.pem -noout -subject -ext subjectAltName
