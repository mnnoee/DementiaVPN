#!/usr/bin/env python3
import socket, sys
name=sys.argv[1]
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect(f"/var/run/amneziawg/{name}.sock")
s.sendall(b"get=1\n\n")
s.shutdown(socket.SHUT_WR)
data=b""
while True:
    c=s.recv(4096)
    if not c: break
    data+=c
print(data.decode(errors="replace"))
