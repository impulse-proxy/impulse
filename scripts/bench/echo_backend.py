#!/usr/bin/env python3
"""Small deterministic HTTP/1.1 backend for the local ingress benchmark."""

from argparse import ArgumentParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(self.server.body)))
        self.end_headers()
        self.wfile.write(self.server.body)

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


def main():
    parser = ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19201)
    parser.add_argument("--body-bytes", type=int, default=128)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.address, args.port), Handler)
    server.body = b"x" * args.body_bytes
    server.serve_forever()


if __name__ == "__main__":
    main()
