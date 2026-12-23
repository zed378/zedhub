#!/usr/bin/env python3
"""Print the IPv4 UDP conntrack entries of the current network namespace.

The lab host has neither /proc/net/nf_conntrack nor the conntrack tool, so this
reads the table through ctnetlink. Output uses the field names of `conntrack -L`.
With the argument "flush" it empties the table instead.
"""
import socket
import struct
import sys

NETLINK_NETFILTER = 12
CT_GET = (1 << 8) | 1  # NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET
CT_DELETE = (1 << 8) | 2
REQUEST_ACK = 0x1 | 0x4
REQUEST_DUMP = 0x1 | 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLA_TYPE_MASK = 0x3FFF
TUPLE_ORIG, TUPLE_REPLY = 1, 2
MAX_DATAGRAMS = 4096


def attrs(data):
    out, off = {}, 0
    while off + 4 <= len(data):
        length, kind = struct.unpack_from("=HH", data, off)
        if length < 4 or off + length > len(data):
            raise ValueError("bad netlink attribute")
        out[kind & NLA_TYPE_MASK] = data[off + 4:off + length]
        off += (length + 3) & ~3
    return out


def tuple_text(data):
    outer = attrs(data)
    ip, proto = attrs(outer[1]), attrs(outer[2])
    if proto[1][0] != socket.IPPROTO_UDP:
        return None
    sport, dport = struct.unpack("!H", proto[2])[0], struct.unpack("!H", proto[3])[0]
    return "src=%s dst=%s sport=%d dport=%d" % (
        socket.inet_ntoa(ip[1]), socket.inet_ntoa(ip[2]), sport, dport)


def flush():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as s:
        s.settimeout(5)
        s.bind((0, 0))
        body = struct.pack("=BBH", socket.AF_INET, 0, 0)
        s.sendto(struct.pack("=IHHII", 16 + len(body), CT_DELETE, REQUEST_ACK, 1, 0) + body, (0, 0))
        data = s.recv(1 << 16)
        kind, code = struct.unpack_from("=H", data, 4)[0], struct.unpack_from("=i", data, 16)[0]
        if kind != NLMSG_ERROR or code != 0:
            raise OSError("ctnetlink refused the flush: %d" % code)
    return 0


def main():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as s:
        s.settimeout(5)
        s.bind((0, 0))
        body = struct.pack("=BBH", socket.AF_INET, 0, 0)
        s.sendto(struct.pack("=IHHII", 16 + len(body), CT_GET, REQUEST_DUMP, 1, 0) + body, (0, 0))
        for _ in range(MAX_DATAGRAMS):
            data, off = s.recv(1 << 18), 0
            while off + 16 <= len(data):
                length, kind = struct.unpack_from("=IH", data, off)
                if length < 16 or off + length > len(data):
                    raise ValueError("bad netlink message")
                if kind == NLMSG_DONE:
                    return 0
                if kind == NLMSG_ERROR:
                    raise OSError("ctnetlink refused the dump")
                entry = attrs(data[off + 20:off + length])
                orig, reply = tuple_text(entry[TUPLE_ORIG]), tuple_text(entry[TUPLE_REPLY])
                if orig and reply:
                    print("udp", orig, reply)
                off += (length + 3) & ~3
    raise ValueError("conntrack dump did not end")


if __name__ == "__main__":
    try:
        sys.exit(flush() if sys.argv[1:] == ["flush"] else main())
    except (KeyError, IndexError, OSError, ValueError, struct.error) as err:
        print("ctdump: %s" % err, file=sys.stderr)
        sys.exit(1)
