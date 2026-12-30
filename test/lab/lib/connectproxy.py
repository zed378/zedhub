#!/usr/bin/env python3
"""CONNECT fixture for test/lab/proxy.sh. All endpoints are numeric lab addresses."""

import argparse
import base64
import hmac
import ipaddress
import os
import select
import socket
import socketserver
import ssl
import sys
import time


def endpoint(value):
    host, port = value.split(":")
    ipaddress.IPv4Address(host)
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("invalid port")
    return host, int(port)


def read_head(client):
    deadline = time.monotonic() + 5
    head = bytearray()
    # Leave any following TLS bytes on the socket for the tunnel or SSLContext.
    while len(head) < 8192:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout
        client.settimeout(remaining)
        byte = client.recv(1)
        if not byte:
            raise ValueError
        head.extend(byte)
        if head.endswith(b"\r\n\r\n"):
            return bytes(head[:-4]).split(b"\r\n")
    raise ValueError


def tunnel(client, upstream):
    client.settimeout(10)
    upstream.settimeout(10)
    while True:
        ready, _, _ = select.select([client, upstream], [], [], 90)
        if not ready:
            return
        for src in ready:
            data = src.recv(32768)
            if not data:
                return
            dst = upstream if src is client else client
            dst.sendall(data)


class Connect(socketserver.BaseRequestHandler):
    target = "-"

    def log(self, result):
        # One write per request. Never log a raw request line, headers or errors.
        os.write(1, f"target={self.target} result={result}\n".encode("ascii"))

    def reject(self, status):
        self.log(status)
        challenge = b'Proxy-Authenticate: Basic realm="zhlab"\r\n' if status == 407 else b""
        self.request.settimeout(2)
        try:
            self.request.sendall(b"HTTP/1.1 %d Refused\r\n" % status + challenge + b"Content-Length: 0\r\n\r\n")
        except OSError:
            pass

    def handle(self):
        try:
            lines = read_head(self.request)
            method, target, version = lines[0].split(b" ")
            if method != b"CONNECT":
                return self.reject(405)
            if version not in (b"HTTP/1.0", b"HTTP/1.1"):
                return self.reject(400)
            # Only a parsed numeric authority is safe to include in a refusal log.
            host, port = endpoint(target.decode("ascii"))
            self.target = f"{host}:{port}"
            if target not in self.server.allowed:
                return self.reject(403)
            headers = {}
            for line in lines[1:]:
                name, value = line.split(b":", 1)
                name = name.lower()
                if not name or name in headers or name.strip() != name:
                    return self.reject(400)
                headers[name] = value.strip()
            if self.server.auth is not None and not hmac.compare_digest(
                headers.get(b"proxy-authorization", b""), self.server.auth
            ):
                return self.reject(407)
        except socket.timeout:
            return self.reject(408)
        except (ValueError, OSError):
            return self.reject(400)

        self.request.settimeout(5)
        established = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        if self.server.tls is not None:
            try:
                self.request.sendall(established)
                with self.server.tls.wrap_socket(self.request, server_side=True):
                    self.log("tls_accepted")
            except ssl.SSLError as err:
                # A closed probe or a handshake timeout is not a certificate refusal.
                if err.reason in ("SSLV3_ALERT_BAD_CERTIFICATE", "TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_CERTIFICATE_UNKNOWN"):
                    self.log("cert_refused")
                else:
                    self.log("tls_error")
            except OSError:
                self.log("closed")
            return

        try:
            upstream = socket.create_connection(self.server.allowed[target], timeout=5)
        except OSError:
            return self.reject(502)
        with upstream:
            try:
                self.request.sendall(established)
            except OSError:
                return self.log("closed")
            self.log(200)
            try:
                tunnel(self.request, upstream)
            except OSError:
                pass


class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True, type=endpoint)
    parser.add_argument("--allow", required=True, action="append", type=endpoint)
    parser.add_argument("--credentials-file")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be supplied together")
    with Proxy(args.listen, Connect) as server:
        server.allowed = {f"{host}:{port}".encode("ascii"): (host, port) for host, port in args.allow}
        server.auth = None
        if args.credentials_file:
            with open(args.credentials_file, "rb") as f:
                line = f.read(1025)
            if len(line) > 1024:
                parser.error("expected one user:password line")
            if line.endswith(b"\n"):
                line = line[:-1]
                if line.endswith(b"\r"):
                    line = line[:-1]
            if line.find(b":") <= 0 or b"\r" in line or b"\n" in line:
                parser.error("expected one user:password line")
            server.auth = b"Basic " + base64.b64encode(line)
        server.tls = None
        if args.cert:
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.minimum_version = ssl.TLSVersion.TLSv1_3
            server.tls.set_alpn_protocols(["h2", "zedhub-relay/1"])
            server.tls.load_cert_chain(args.cert, args.key)
        print("proxy listening", file=sys.stderr, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
