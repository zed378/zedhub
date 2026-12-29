#!/usr/bin/env python3
"""DNS servers of test/lab/dns.sh and test/lab/exit.sh: ADDRESS [ANSWER]."""

import socket, struct, sys, threading

def serve(port, address, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((sys.argv[1], port))
    print(f"{tag} ready", flush=True)
    while True:
        q, peer = s.recvfrom(4096)
        labels, i = [], 12
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
            i += q[i] + 1
        end = i + 5
        qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
        print(f"{tag} {'.'.join(labels).lower()}", flush=True)
        answers = b""
        if qtype == 1:
            answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
        s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answers else 0, 0, 0) + q[12:end] + answers, peer)

threading.Thread(target=serve, args=(5353, "192.0.2.53", "split"), daemon=True).start()
serve(53, sys.argv[2] if len(sys.argv) > 2 else "192.0.2.80", "previous")
