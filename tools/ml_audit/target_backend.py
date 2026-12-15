#!/usr/bin/env python3
"""Minimal SSE + WebSocket backend behind Nginx on the target CT (CT 412).

Used only by the ML evasion benchmark as the realistic benign web workload:
Nginx terminates TLS/HTTP2/HTTP3 and proxies /sse and /ws to this server.
"""
import asyncio
import base64
import hashlib
import json
import struct
import time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def read_http_request(reader):
    line = await reader.readline()
    if not line:
        return None
    parts = line.decode("latin1").strip().split()
    if len(parts) < 2:
        return None
    method, path, version = parts[0], parts[1], parts[2] if len(parts) > 2 else "HTTP/1.1"
    headers = {}
    while True:
        h = await reader.readline()
        if not h or h in (b"\r\n", b"\n"):
            break
        k, _, v = h.decode("latin1").partition(":")
        headers[k.strip().lower()] = v.strip()
    return method, path, version, headers


async def handle_sse(reader, writer, path):
    q = {}
    if "?" in path:
        _, qs = path.split("?", 1)
        for kv in qs.split("&"):
            k, _, v = kv.partition("=")
            q[k] = v
    try:
        count = int(q.get("n", "20"))
    except ValueError:
        count = 20
    try:
        interval_ms = int(q.get("ms", "100"))
    except ValueError:
        interval_ms = 100
    hdr = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n"
        "X-Accel-Buffering: no\r\n\r\n"
    )
    writer.write(hdr.encode())
    await writer.drain()
    for i in range(count):
        payload = {"seq": i, "ts": round(time.time(), 3), "path": "sse"}
        try:
            writer.write(f"data: {json.dumps(payload)}\n\n".encode())
            await writer.drain()
        except (ConnectionError, BrokenPipeError):
            break
        await asyncio.sleep(interval_ms / 1000.0)
    try:
        writer.close()
    except Exception:
        pass


async def ws_send(writer, opcode, payload):
    hdr = bytearray([0x80 | opcode])
    n = len(payload)
    if n <= 125:
        hdr.append(n)
    elif n <= 65535:
        hdr.append(126)
        hdr += struct.pack("!H", n)
    else:
        hdr.append(127)
        hdr += struct.pack("!Q", n)
    writer.write(bytes(hdr) + payload)
    await writer.drain()


async def ws_read(reader):
    h = await reader.readexactly(2)
    b0, b1 = h[0], h[1]
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack("!H", await reader.readexactly(2))[0]
    elif n == 127:
        n = struct.unpack("!Q", await reader.readexactly(8))[0]
    mask = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(n))
    if masked:
        for i in range(n):
            data[i] ^= mask[i % 4]
    return opcode, bytes(data)


async def handle_ws(reader, writer, headers):
    key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    writer.write(resp.encode())
    await writer.drain()
    try:
        while True:
            opcode, payload = await asyncio.wait_for(ws_read(reader), timeout=10)
            if opcode == 0x8:
                break
            if opcode == 0x9:
                await ws_send(writer, 0xA, payload)
            elif opcode in (0x1, 0x2):
                await ws_send(writer, opcode, payload)
    except Exception:
        pass
    try:
        writer.close()
    except Exception:
        pass


async def handle_client(reader, writer):
    try:
        req = await asyncio.wait_for(read_http_request(reader), timeout=5)
    except Exception:
        writer.close()
        return
    if not req:
        writer.close()
        return
    method, path, version, headers = req
    if path.startswith("/sse") and method == "GET":
        await handle_sse(reader, writer, path)
    elif path.startswith("/ws") and headers.get("upgrade", "").lower() == "websocket":
        await handle_ws(reader, writer, headers)
    else:
        body = b"not found\n"
        writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()


async def main():
    server = await asyncio.start_server(handle_client, "127.0.0.1", 8081)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
