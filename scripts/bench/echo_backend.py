#!/usr/bin/env python3
"""Small deterministic HTTP/1.1 backend for the local ingress benchmark."""

from argparse import ArgumentParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    # The default listen backlog is 5, which drops SYNs during connection bursts
    # and shows up as proxy connect timeouts instead of measuring the proxy.
    request_queue_size = 1024
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def drain_request_body(self):
        # A GET may still carry a body (Content-Length or chunked). Read it so the
        # next request on this keep-alive connection starts at a request line.
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return
                self.rfile.read(size + 2)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)

    def do_GET(self):
        self.drain_request_body()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(self.server.body)))
        self.end_headers()
        self.wfile.write(self.server.body)

    def do_HEAD(self):
        self.drain_request_body()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(self.server.body)))
        self.end_headers()

    def log_message(self, *_):
        pass


def main():
    parser = ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19201)
    parser.add_argument("--body-bytes", type=int, default=128)
    args = parser.parse_args()
    server = Server((args.address, args.port), Handler)
    server.body = b"x" * args.body_bytes
    server.serve_forever()


if __name__ == "__main__":
    main()
