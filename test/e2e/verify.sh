#!/usr/bin/env bash
# Verify that every proxy is serving a certificate issued by the local ACME CA.
set -uo pipefail
cd "$(dirname "$0")"

OUT="out"
mkdir -p "$OUT"

echo "==> using the test CA certificate"
cp certs/ca.pem "$OUT/ca.pem"
openssl x509 -in "$OUT/ca.pem" -noout -subject -issuer

check() {
  local name="$1" port="$2" domain="$3"
  echo
  echo "===================================================================="
  echo " $name  ($domain:$port)"
  echo "===================================================================="

  # Traefik issues lazily on first handshake, so retry a few times.
  local i ok=
  for i in $(seq 1 20); do
    if curl -fsS --cacert "$OUT/ca.pem" \
         --resolve "$domain:$port:127.0.0.1" \
         "https://$domain:$port/" >"$OUT/$name.body" 2>"$OUT/$name.err"; then
      ok=1
      break
    fi
    sleep 1
  done

  if [ -z "$ok" ]; then
    echo "FAILED to fetch https://$domain:$port/"
    cat "$OUT/$name.err"
    return 1
  fi

  echo "HTTP response: $(cat "$OUT/$name.body")"

  # Dump the leaf certificate that the proxy actually served.
  openssl s_client -connect "127.0.0.1:$port" -servername "$domain" \
    -showcerts </dev/null 2>/dev/null \
    | openssl x509 -outform PEM >"$OUT/$name.leaf.pem" 2>/dev/null

  echo "leaf subject: $(openssl x509 -in "$OUT/$name.leaf.pem" -noout -subject)"
  echo "leaf issuer : $(openssl x509 -in "$OUT/$name.leaf.pem" -noout -issuer)"
  echo "leaf serial : $(openssl x509 -in "$OUT/$name.leaf.pem" -noout -serial)"
  echo "leaf dates  : $(openssl x509 -in "$OUT/$name.leaf.pem" -noout -dates | tr '\n' ' ')"

  echo -n "chain verification against acmesrv CA: "
  if openssl verify -CAfile "$OUT/ca.pem" "$OUT/$name.leaf.pem" >/dev/null 2>&1; then
    echo "OK"
  else
    echo "FAILED"
    return 1
  fi
}

rc=0
check caddy   18443 caddy.test    || rc=1
check traefik 19443 traefik.test  || rc=1
check nginx   20443 nginx.test    || rc=1

echo
if [ $rc -eq 0 ]; then
  echo "ALL CLIENTS OK: certificates issued by the local ACME server"
else
  echo "SOME CLIENTS FAILED"
fi
exit $rc
