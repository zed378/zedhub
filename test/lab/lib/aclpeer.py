#!/usr/bin/env python3
"""TCP and UDP echo peer of test/lab/acl.sh."""
import hashlib
import os
import socket
import sys
import threading
import time

LOCK = threading.Lock()


def note(text):
    with LOCK:
        print(f"{time.monotonic():.3f} {text}", flush=True)


def echo_tcp(conn, port):
    with conn:
        while data := conn.recv(65536):
            conn.sendall(data)
    note(f"closed tcp {port}")


def serve_tcp(family, port):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("", port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        note(f"arrived tcp {port}")
        threading.Thread(target=echo_tcp, args=(conn, port), daemon=True).start()


def serve_udp(address, port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((address, port))
    while True:
        data, peer = s.recvfrom(65536)
        note(f"arrived udp {port}")
        s.sendto(data, peer)


def serve(tcp_ports, udp_ports, udp_addresses="0.0.0.0,::"):
    """Name the UDP addresses if the kernel would answer from another one."""
    for family in (socket.AF_INET, socket.AF_INET6):
        for port in tcp_ports.split(","):
            threading.Thread(target=serve_tcp, args=(family, int(port)), daemon=True).start()
    for address in udp_addresses.split(","):
        for port in udp_ports.split(","):
            threading.Thread(target=serve_udp, args=(address, int(port)), daemon=True).start()
    time.sleep(0.3)
    note("ready")
    threading.Event().wait()


def tcp(address, port, size):
    """Send size random bytes, and require the same bytes back."""
    data = os.urandom(int(size))
    with socket.create_connection((address, int(port)), timeout=3) as s:
        s.settimeout(20)
        sender = threading.Thread(target=s.sendall, args=(data,), daemon=True)
        sender.start()
        got, digest = 0, hashlib.sha256()
        while got < len(data):
            part = s.recv(65536)
            if not part:
                sys.exit("connection closed early")
            got += len(part)
            digest.update(part)
        sender.join()
    if digest.digest() != hashlib.sha256(data).digest():
        sys.exit("wrong bytes")


def udp(address, port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    data = os.urandom(32)
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.connect((address, int(port)))
        s.send(data)
        if s.recv(64) != data:
            sys.exit("wrong bytes")


def stream(address, port):
    """Keep one connection open and note every answer."""
    with socket.create_connection((address, int(port)), timeout=5) as s:
        s.settimeout(0.2)
        note("open")
        while True:
            s.send(b"x")
            try:
                if not s.recv(4096):
                    return
                note("answer")
            except TimeoutError:
                continue
            time.sleep(0.1)


COMMANDS = {"serve": serve, "tcp": tcp, "udp": udp, "stream": stream}
if __name__ == "__main__":
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except OSError as err:
        sys.exit(f"{type(err).__name__}")
