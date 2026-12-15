#!/usr/bin/env python3
import socket, sys, os

name = sys.argv[1]
data = "\n".join(sys.argv[2:])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(f"/var/run/amneziawg/{name}.sock")
s.sendall(("set=1\n" + data + "\n\n").encode())
s.shutdown(socket.SHUT_WR)
out = b""
while True:
    c = s.recv(4096)
    if not c:
        break
    out += c
print(out.decode().strip())
if not out.startswith(b"errno=0"):
    sys.exit(1)
