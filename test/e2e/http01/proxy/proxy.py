#!/usr/bin/env python3
"""Minimal HTTP forward proxy used to exercise ACME HTTP-01 for real.

The ACME server is configured (through /etc/hosts + HTTP_PROXY) to fetch the
HTTP-01 challenge through this proxy. That lets the challenge *domain* resolve
to a public-looking IP (so the server's SSRF guard is satisfied) while the
actual HTTP request is relayed to the real challenge responder container
(reachable here as `real.test`).

Only the request target is rewritten, from absolute-form (proxy style) to
origin-form (server style); everything else is forwarded verbatim.
"""

import socket
import threading
from urllib.parse import urlsplit

UPSTREAM_HOST = "real.test"
UPSTREAM_PORT = 80
LISTEN_PORT = 3128

# Per-domain upstream override. fail.test is routed to a responder that
# returns a wrong challenge body, so the server's key-authorization check is
# what rejects it.
UPSTREAMS = {
    "fail.test": ("wrong", 80),
}
DEFAULT_UPSTREAM = (UPSTREAM_HOST, UPSTREAM_PORT)


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client: socket.socket) -> None:
    try:
        client.settimeout(15)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk

        head, body = buf.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        method, target, version = lines[0].decode().split(" ", 2)

        parts = urlsplit(target)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines[0] = f"{method} {path} {version}".encode()

        upstream_host, upstream_port = UPSTREAMS.get(
            (parts.hostname or "").lower(), DEFAULT_UPSTREAM
        )

        # Force a fresh upstream connection per request to keep this proxy
        # single-request-simple.
        header_lines = [
            ln
            for ln in lines[1:]
            if not ln.lower().startswith((b"connection:", b"proxy-connection:"))
        ]
        header_lines.append(b"Connection: close")
        forwarded = b"\r\n".join([lines[0]] + header_lines) + b"\r\n\r\n" + body

        upstream = socket.create_connection((upstream_host, upstream_port), timeout=15)
        upstream.settimeout(15)
        upstream.sendall(forwarded)
        print(f"relayed {method} {path} -> {upstream_host}:{upstream_port}", flush=True)

        to_upstream = threading.Thread(target=pump, args=(client, upstream), daemon=True)
        to_upstream.start()
        pump(upstream, client)
        to_upstream.join(timeout=5)
    except Exception as exc:  # noqa: BLE001
        print(f"proxy error: {exc}", flush=True)
    finally:
        client.close()


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(50)
    print(f"proxy listening on :{LISTEN_PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
