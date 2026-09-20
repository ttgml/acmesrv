#!/usr/bin/env bash
# Negative HTTP-01 test: an order for fail.test is answered with a wrong
# challenge body, so the ACME server must reject it (key authorization
# mismatch). Requires `./run.sh` to have brought the stack up first.
set -euo pipefail
cd "$(dirname "$0")"

NET=$(docker network ls --format '{{.Name}}' | grep -m1 'http01-net$')

echo "==> running negative HTTP-01 test against https://acme:8443 (network $NET)"
docker run --rm --network "$NET" \
  -e ACME_SERVER_URL=https://acme:8443 \
  -e REQUESTS_CA_BUNDLE=/certs/ca.pem \
  -e PYTHONPATH=/work \
  -v "$(cd ../.. && pwd)":/work \
  -v "$(cd .. && pwd)/certs":/certs \
  python:3-slim sh -c 'pip install -q requests cryptography && python /work/e2e/http01/negative.py'

echo
echo "==> reason recorded by the ACME server:"
docker compose logs acme 2>&1 | grep -i "key authorization mismatch" | tail -1
