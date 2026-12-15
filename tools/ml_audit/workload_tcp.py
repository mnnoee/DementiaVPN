#!/usr/bin/env python3
"""Realistic HTTPS/HTTP2 + SSE + WebSocket mix for the TCP ML benchmark.

Runs on CT 411.  Each action uses the same target hostname (target.home.arpa)
and explicit target IP, so the exact same script works both on the direct route
and through wg0 over the Nginx-first HTTP carrier.
"""
import argparse
import base64
import hashlib
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SMALL_PATHS = ["/", "/index.html", "/health", "/data.json"]
SIZES = [65536, 262144, 524288, 1048576, 4194304]


def ws_session(host, ip, ca, rng):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((ip, 443), timeout=5)
    ss = ctx.wrap_socket(raw, server_hostname=host)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        ss.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = ss.recv(4096)
            if not chunk:
                raise RuntimeError("ws handshake eof")
            resp += chunk
        if b" 101 " not in resp.split(b"\r\n")[0]:
            raise RuntimeError("ws upgrade failed")
        for i in range(4 + rng.randrange(4)):
            payload = os.urandom(16 + rng.randrange(64))
            mask = os.urandom(4)
            masked = bytes(b ^ mask[j % 4] for j, b in enumerate(payload))
            opcode = 0x9 if i == 0 else 0x2
            hdr = bytes([0x80 | opcode])
            if len(payload) <= 125:
                hdr += bytes([0x80 | len(payload)])
            else:
                hdr += bytes([0x80 | 126]) + struct.pack("!H", len(payload))
            ss.sendall(hdr + mask + masked)
            ss.settimeout(2)
            try:
                ss.recv(4096)
            except socket.timeout:
                pass
            time.sleep(rng.uniform(0.05, 0.25))
        # masked close frame
        mask = os.urandom(4)
        ss.sendall(bytes([0x88, 0x80]) + mask)
    finally:
        try:
            ss.close()
        except Exception:
            pass


def run_curl(args, timeout):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except subprocess.TimeoutExpired:
        return 124, ""
    except Exception as e:
        return 1, str(e)


def worker(idx, args, rng, stats, lock, deadline):
    host, ip, ca = args.host, args.ip, args.ca
    counts = {"ok": 0, "fail": 0, "bytes": 0, "actions": {}}
    resolve = f"{host}:443:{ip}"
    while time.time() < deadline:
        r = rng.random()
        t0 = time.time()
        if r < 0.50:
            path = rng.choice(SMALL_PATHS)
            cmd = [
                "curl", "--cacert", ca, "--http2", "-sS", "--max-time", "10",
                "--resolve", resolve, "-o", "/dev/null",
                "-w", "%{http_code} %{size_download} %{http_version}",
                f"https://{host}{path}",
            ]
            rc, out = run_curl(cmd, 15)
            parts = out.split()
            ok = rc == 0 and len(parts) >= 2 and parts[0] in ("200", "206")
            act = "https_small"
            nbytes = int(parts[1]) if ok else 0
        elif r < 0.82:
            size = rng.choice(SIZES)
            cmd = [
                "curl", "--cacert", ca, "--http2", "-sS", "--max-time", "30",
                "--resolve", resolve, "-r", f"0-{size - 1}",
                "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                f"https://{host}/test-4m.bin",
            ]
            rc, out = run_curl(cmd, 35)
            parts = out.split()
            ok = rc == 0 and len(parts) >= 2 and parts[0] in ("200", "206")
            act = f"https_get_{size}"
            nbytes = int(parts[1]) if ok else 0
        elif r < 0.91:
            n = rng.choice([5, 10, 20])
            ms = rng.choice([50, 100, 150])
            cmd = [
                "curl", "--cacert", ca, "--http2", "-sS", "--max-time", "8",
                "--resolve", resolve, "-o", "/dev/null",
                "-w", "%{http_code} %{size_download}",
                f"https://{host}/sse?n={n}&ms={ms}",
            ]
            rc, out = run_curl(cmd, 12)
            parts = out.split()
            ok = rc == 0 and len(parts) >= 2 and parts[0] == "200"
            act = "sse"
            nbytes = int(parts[1]) if ok else 0
        else:
            try:
                ws_session(host, ip, ca, rng)
                ok, nbytes = True, 100
            except Exception:
                ok, nbytes = False, 0
            act = "websocket"
        with lock:
            counts["actions"][act] = counts["actions"].get(act, 0) + 1
            if ok:
                counts["ok"] += 1
                counts["bytes"] += nbytes
            else:
                counts["fail"] += 1
        stats.setdefault(f"worker{idx}", []).append(
            {"act": act, "ok": ok, "bytes": nbytes, "dur": round(time.time() - t0, 4)}
        )
        time.sleep(rng.uniform(0.05, 3.0))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=110.0)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--host", default="target.home.arpa")
    ap.add_argument("--ip", default="10.30.2.20")
    ap.add_argument("--ca", default="/root/ca.crt")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    stats = {}
    lock = threading.Lock()
    deadline = time.time() + a.duration
    threads = []
    for i in range(a.workers):
        wrng = random.Random(a.seed * 1000 + i)
        t = threading.Thread(target=worker, args=(i, a, wrng, stats, lock, deadline))
        t.start()
        threads.append(t)
    t0 = time.time()
    for t in threads:
        t.join()
    summary = {"elapsed_s": round(time.time() - t0, 2)}
    totals = {"ok": 0, "fail": 0, "bytes": 0, "actions": {}}
    for idx, items in stats.items():
        for it in items:
            totals["actions"][it["act"]] = totals["actions"].get(it["act"], 0) + 1
            if it["ok"]:
                totals["ok"] += 1
                totals["bytes"] += it["bytes"]
            else:
                totals["fail"] += 1
    summary.update(totals)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
