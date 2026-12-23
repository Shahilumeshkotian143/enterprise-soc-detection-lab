#!/usr/bin/env python3
"""A harmless stand-in for an internet server, used by the network scenarios.

It answers HTTP (default port 80) and accepts connections on a second TCP port
(default 4444). Uploads are read and thrown away, nothing received is stored or
executed, and /eicar.txt returns the EICAR antivirus test file.

Usage:  python3 sim_server.py --bind 203.0.113.50 [--http-port 80] [--tcp-port 4444]
Bind it only to a lab address.
"""
from __future__ import annotations

import argparse
import ipaddress
import logging
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = logging.getLogger("sim_server")
MAX_UPLOAD = 200 * 1024 * 1024

# Split so that this source file is not itself detected as the test file.
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


class Handler(BaseHTTPRequestHandler):
    server_version = "soclab-sim"
    sys_version = ""

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (name required by http.server)
        if self.path == "/eicar.txt":
            self._reply(200, EICAR)
        else:
            self._reply(200, b"ok\n")

    def do_POST(self) -> None:  # noqa: N802
        try:
            remaining = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._reply(400, b"bad length\n")
            return
        if not 0 <= remaining <= MAX_UPLOAD:
            self._reply(413, b"too large\n")
            return
        received = 0
        while remaining:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
            received += len(chunk)
        self._reply(200, f"received {received} bytes\n".encode())

    do_PUT = do_POST

    def log_message(self, fmt: str, *args: object) -> None:
        LOG.info("%s %s", self.client_address[0], fmt % args)


class Sink(socketserver.BaseRequestHandler):
    """Accept, read a little, close: enough for a connection to be 'established'."""

    def handle(self) -> None:
        self.request.settimeout(5)
        try:
            data = self.request.recv(4096)
            self.request.sendall(b"ok\n")
        except (socket.timeout, ConnectionError):
            return
        LOG.info("%s sent %d bytes to the TCP sink", self.client_address[0], len(data))


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind", required=True, help="IPv4 address to listen on")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--tcp-port", type=int, default=4444)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    try:
        address = ipaddress.IPv4Address(args.bind)
    except ValueError:
        LOG.error("--bind must be an IPv4 address")
        return 2
    documentation_range = ipaddress.ip_network("203.0.113.0/24")
    if not (address.is_private or address.is_loopback or address in documentation_range):
        LOG.error("refusing to listen on a public address")
        return 2

    try:
        http_server = ThreadingHTTPServer((args.bind, args.http_port), Handler)
        sink = ReusableTCPServer((args.bind, args.tcp_port), Sink)
    except OSError as exc:
        LOG.error("cannot listen: %s", exc)
        return 1
    threading.Thread(target=sink.serve_forever, daemon=True).start()
    LOG.info("listening on %s: HTTP %d, TCP %d", args.bind, args.http_port, args.tcp_port)
    try:
        http_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        http_server.server_close()
        sink.shutdown()
        sink.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
