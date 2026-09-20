# ACMESrv E2E: real clients (Caddy / Traefik / nginx)

This directory spins up the local ACMESrv instance together with three real
ACME clients and lets each of them obtain a certificate from it using its own
built-in ACME client.

| Client  | ACME client                            | Domain        | Published HTTPS |
| ------- | -------------------------------------- | ------------- | --------------- |
| Caddy   | built-in (`acme_ca`)                   | caddy.test    | 18443           |
| Traefik | built-in / lego                        | traefik.test  | 19443           |
| nginx   | built-in `ngx_http_acme_module` (1.29+) | nginx.test    | 20443           |

The ACME directory is published on <https://localhost:18080/directory>.

There is also a separate real-validation test in `http01/`, see below.

## Real HTTP-01 (no `--skip-http01`)

`http01/` exercises the server's **real** HTTP-01 validation. Because
`validateChallengeHost` refuses private/loopback addresses, it uses a small
relay: the ACME server maps the challenge domain to a public-looking IP (so the
SSRF guard is satisfied) and fetches the challenge through an `HTTP_PROXY` that
relays to the actual responder container. Production code is untouched.

```bash
cd http01
./run.sh        # Caddy obtains a cert via real HTTP-01 (positive)
./negative.sh   # fail.test is answered with a wrong body -> rejected
```

The server log proves the difference: `http01/` shows
`Performing HTTP-01 validation attempt` / `completed successfully` (and
`key authorization mismatch` for the negative case).

## Usage

```bash
./run.sh      # generate CA, start server, let all three clients get certs
./verify.sh   # curl each proxy and verify the chain against the test CA
docker compose down -v   # tear everything down (including volumes)
```

## nginx

The official `nginx:alpine` image ships `ngx_http_acme_module.so` as a dynamic
module (the build itself is not compiled with `--with-http_acme_module`, but the
prebuilt module is included). It is enabled with:

```nginx
load_module modules/ngx_http_acme_module.so;

http {
    resolver 127.0.0.11 valid=1s ipv6=off;   # Docker embedded DNS

    acme_issuer local {
        uri                     https://acme:8443/directory;
        contact                 admin@nginx.test;
        state_path              /var/cache/nginx/acme;
        ssl_trusted_certificate /certs/ca.pem;
        accept_terms_of_service;
    }

    acme_shared_zone zone=ngx_acme_shared:1M;

    server {
        listen 80 default_server;   # required for HTTP-01 challenges
        location / { return 404; }
    }

    server {
        listen 443 ssl;
        server_name nginx.test;
        acme_certificate      local;   # identifiers come from server_name
        ssl_certificate       $acme_certificate;
        ssl_certificate_key   $acme_certificate_key;
        ssl_certificate_cache max=2;
    }
}
```

After issuance the state directory contains the account key/URL and the issued
certificate + private key:

```
/var/cache/nginx/acme/
├── account.key
├── account.url
├── nginx.test-<hash>.crt
└── nginx.test-<hash>.key
```

## Why `--skip-http01 --skip-dns01`?

The server's challenge validator resolves the domain and **refuses private /
loopback addresses** (SSRF hardening, see `validateChallengeHost`). A local
Docker network is exactly that, so HTTP-01/DNS-01 cannot be validated against
containers. Only the out-of-band validation is skipped; the rest of the ACME
flow (directory, nonce, account, order, authz, challenge, finalize, certificate
download) runs for real.

## Why HTTPS for the ACME endpoint?

Caddy and lego (Traefik) refuse plain-HTTP ACME URLs for non-internal CAs, and
the nginx module verifies the ACME server certificate. `gen-certs.sh` therefore
produces a test CA plus a TLS certificate for the `acme` hostname, and every
client is told to trust that CA:

* Caddy: `acme_ca_root /certs/ca.pem`
* Traefik: `SSL_CERT_FILE=/certs/ca.pem`
* nginx: `ssl_trusted_certificate /certs/ca.pem`

The same CA is used to sign the issued end-entity certificates, which is what
`verify.sh` checks.

## Bugs this test surfaced (both fixed)

1. `internal/acme/certificate.go` — `validateCSRAgainstOrder` parsed the CSR
   SAN extension by hand with `encoding/asn1`, which failed to decode real
   client CSRs and rejected them with `badCSR`. It now uses the already-decoded
   `x509.CertificateRequest.DNSNames` / `.IPAddresses`.
2. `internal/server/handlers/helper_functions.go` — `SetCommonHeaders` used
   `Header().Set("Link", …)`, overwriting the `rel="up"` link that the
   challenge/authz handlers had attached. certbot requires that link and
   aborted with `"up" Link header missing`. It now uses `Header().Add(…)`
   (nginx's ACME module and lego/Caddy were unaffected, but the fix is
   spec-correct).
