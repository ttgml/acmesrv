#!/usr/bin/env bash
# Real HTTP-01 validation test: no --skip-http01 anywhere.
set -euo pipefail
cd "$(dirname "$0")"

echo "==> [0/3] generating test CA and ACME server TLS certificate"
../gen-certs.sh

echo "==> [1/3] starting ACME server (real HTTP-01), relay proxy and wrong-responder"
docker compose up -d acme proxy wrong
for _ in $(seq 1 60); do
  curl -fsSk https://localhost:18090/directory >/dev/null 2>&1 && break
  sleep 1
done
curl -fsSk https://localhost:18090/directory >/dev/null

echo "==> [2/3] starting Caddy, which requests a cert for real.test"
docker compose up -d caddy

echo "==> [3/3] waiting for the certificate to be issued via real HTTP-01"
ok=
for _ in $(seq 1 60); do
  if curl -fsS --cacert ../certs/ca.pem --resolve real.test:18453:127.0.0.1 \
       https://real.test:18453/ >/tmp/http01-body.txt 2>/dev/null; then
    ok=1
    break
  fi
  sleep 1
done

echo
if [ -z "$ok" ]; then
  echo "!!! certificate was not issued" >&2
  docker compose logs >&2
  exit 1
fi

echo "response: $(cat /tmp/http01-body.txt)"
echo
echo "=== ACME server HTTP-01 validation log ==="
docker compose logs acme 2>&1 | grep -Ei "HTTP-01 (validation|skipped)" || true
echo
echo "=== served certificate ==="
echo | openssl s_client -connect 127.0.0.1:18453 -servername real.test 2>/dev/null \
  | openssl x509 -noout -subject -issuer
