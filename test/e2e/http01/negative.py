#!/usr/bin/env python3
"""Negative test for ACME HTTP-01 validation.

Creates an order for `fail.test` and answers the challenge. Nothing serves the
challenge token for that domain (the relay proxy forwards everything to the
Caddy container, which only knows about real.test), so the ACME server's real
HTTP-01 validation must reject it.

Run it from a container that can reach the ACME server, e.g.:

    docker run --rm --network <project>_http01-net \
      -e ACME_SERVER_URL=https://acme:8443 \
      -e REQUESTS_CA_BUNDLE=/certs/ca.pem \
      -e PYTHONPATH=/work \
      -v "$PWD/../..":/work -v "$PWD/../../e2e/certs":/certs \
      python:3-slim sh -c 'pip install -q requests cryptography && python /work/e2e/http01/negative.py'
"""

import json
import os
import sys
import time

from acme_test_utils import (
    create_account,
    create_order,
    generate_keypair,
    get_authorization,
    validate_challenge,
)

DOMAIN = "fail.test"


def main() -> int:
    print(f"ACME server: {os.environ.get('ACME_SERVER_URL')}")

    private_key, n_b64, e_b64 = generate_keypair()
    _, account_url = create_account(private_key, n_b64, e_b64, contact="neg@fail.test")
    print("account:", account_url)

    order, order_url = create_order(
        private_key, account_url, [{"type": "dns", "value": DOMAIN}]
    )
    print("order:", order_url)

    authz_url = order["authorizations"][0]
    authz = get_authorization(private_key, account_url, authz_url)
    challenge = next(c for c in authz["challenges"] if c["type"] == "http-01")
    print("http-01 challenge:", challenge["url"])

    # Tell the server we are ready. It will try to fetch the token for
    # fail.test and fail.
    validate_challenge(private_key, account_url, challenge["url"])

    # Poll the authorization (not the challenge) because the challenge endpoint
    # only accepts POSTs while the challenge is pending.
    deadline = time.time() + 90
    last = None
    while time.time() < deadline:
        authz = get_authorization(private_key, account_url, authz_url)
        last = authz.get("status")
        print("authz status:", last)
        if last == "invalid":
            err = next(
                (c.get("error") for c in authz["challenges"] if c.get("error")), None
            )
            print("NEGATIVE OK: challenge rejected ->", json.dumps(err, ensure_ascii=False))
            return 0
        if last == "valid":
            print("NEGATIVE FAILED: challenge unexpectedly became valid")
            return 1
        time.sleep(3)

    print("NEGATIVE FAILED: timed out, last status:", last)
    return 1


if __name__ == "__main__":
    sys.exit(main())
