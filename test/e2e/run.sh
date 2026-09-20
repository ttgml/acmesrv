#!/usr/bin/env bash
# Bring up the local ACME server and let Caddy / Traefik / nginx obtain
# certificates from it using each proxy's own built-in ACME client.
set -euo pipefail
cd "$(dirname "$0")"

echo "==> [0/3] generating test CA and ACME server TLS certificate"
./gen-certs.sh

wait_for_acme() {
  echo "==> waiting for ACME directory at https://localhost:18080/directory"
  for _ in $(seq 1 60); do
    if curl -fsSk https://localhost:18080/directory >/dev/null 2>&1; then
      echo "    ACME server is up:"
      curl -fsSk https://localhost:18080/directory
      echo
      return 0
    fi
    sleep 1
  done
  echo "!!! ACME server did not become ready" >&2
  docker compose logs acme >&2 || true
  return 1
}

echo "==> [1/3] starting ACME server"
docker compose up -d acme
wait_for_acme

echo "==> [2/3] starting Caddy, Traefik and nginx (all use their built-in ACME client)"
docker compose up -d caddy traefik whoami nginx

echo "==> [3/3] waiting for certificates to be issued"
sleep 5
docker compose ps

echo
echo "==> nginx ACME state (certificate obtained by ngx_http_acme_module):"
docker compose exec -T nginx ls -1 /var/cache/nginx/acme 2>/dev/null || true
