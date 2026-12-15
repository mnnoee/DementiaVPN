#!/usr/bin/env python3
"""Minimal RFC 5389 STUN Binding responder (UDP 3478) for the benign UDP mix."""
import os
import socket
import struct

MAGIC = 0x2112A442
COOKIE = struct.pack("!I", MAGIC)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 3478))
    while True:
        data, addr = s.recvfrom(2048)
        if len(data) < 20:
            continue
        mtype, mlen, cookie = struct.unpack("!HHI", data[:8])
        if mtype != 0x0001 or cookie != MAGIC:
            continue
        txid = data[8:20]
        # XOR-MAPPED-ADDRESS (0x0020), IPv4
        xport = (addr[1] ^ (MAGIC >> 16)) & 0xFFFF
        ip = socket.inet_aton(addr[0])
        xaddr = bytes(a ^ b for a, b in zip(ip, COOKIE))
        attr = struct.pack("!HHBBH", 0x0020, 8, 0, 1, xport) + xaddr
        # SOFTWARE attribute
        sw = b"dementia-lab-stun"
        pad = (4 - len(sw) % 4) % 4
        sw_attr = struct.pack("!HH", 0x8022, len(sw)) + sw + b"\x00" * pad
        attrs = attr + sw_attr
        hdr = struct.pack("!HHI", 0x0101, len(attrs), MAGIC) + txid
        s.sendto(hdr + attrs, addr)


if __name__ == "__main__":
    main()
