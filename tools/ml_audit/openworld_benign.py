#!/usr/bin/env python3
"""Diverse benign workload for the open-world ML experiment.

Profiles (fresh 5-tuples per flow):
  * https_small : many short HTTPS/1.1 connections to 4 target IPs, varied paths
  * https_video : throttled Range downloads (~0.5-2 MiB) resembling video playback
  * https_bulk  : fast full/partial downloads (bulk TCP)
  * tcp_interactive : echo ping-pong with small payloads for 2-4 s
  * udp_video  : 30 fps variable 900-1300 B RTP-like packets to UDP echo
  * udp_game   : 25-50 pps 64-120 B packets
  * udp_short  : many short 1-4 packet UDP flows (DNS/STUN-like sizes)
Each profile runs concurrently until --duration seconds elapse.
"""
import argparse
import json
import os
import random
import socket
import ssl
import struct
import threading
import time


def deadline_loop(fn, deadline):
    while time.monotonic() < deadline:
        fn()


def https_request(ip, host, ca, path, headers="", throttle=None, max_bytes=0):
    ctx = ssl.create_default_context(cafile=ca)
    # The lab CA lacks a KeyUsage extension understood by Python 3.13+;
    # curl accepts it, Python strict verification does not.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((ip, 443), timeout=4)
    ss = ctx.wrap_socket(raw, server_hostname=host)
    try:
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"Connection: close\r\n{headers}\r\n")
        ss.sendall(req.encode())
        total = 0
        while True:
            if throttle:
                # simulate segmented video chunks with short pauses
                chunk = ss.recv(16384)
                if not chunk:
                    break
                total += len(chunk)
                time.sleep(throttle)
                if max_bytes and total >= max_bytes:
                    break
            else:
                chunk = ss.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
        return total
    finally:
        try:
            ss.close()
        except Exception:
            pass


def tcp_interactive(ip, port, rng):
    s = socket.create_connection((ip, port), timeout=3)
    s.settimeout(0.5)
    try:
        end = time.monotonic() + rng.uniform(2.0, 4.0)
        while time.monotonic() < end:
            n = rng.randint(40, 240)
            s.sendall(os.urandom(n))
            try:
                s.recv(4096)
            except socket.timeout:
                pass
            time.sleep(rng.uniform(0.05, 0.30))
    finally:
        s.close()


def udp_stream(ip, port, rng, mode):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.05)
    try:
        end = time.monotonic() + rng.uniform(2.0, 4.0)
        nxt = time.monotonic()
        while time.monotonic() < end:
            now = time.monotonic()
            if now >= nxt:
                if mode == "video":
                    size = rng.randint(900, 1300)
                    interval = 0.033
                else:
                    size = rng.randint(64, 120)
                    interval = rng.uniform(0.02, 0.04)
                pkt = struct.pack("!BBHII", 0x80, 96, rng.randint(0, 65535),
                                  rng.randint(0, 0xffffffff), rng.randint(1, 1 << 30))
                pkt += os.urandom(max(0, size - len(pkt)))
                try:
                    s.sendto(pkt, (ip, port))
                except OSError:
                    pass
                nxt += interval
            try:
                s.recvfrom(4096)
            except (socket.timeout, BlockingIOError):
                pass
            time.sleep(0.001)
    finally:
        s.close()


def udp_short(ip, port, rng):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.2)
    try:
        for _ in range(rng.randint(1, 4)):
            size = rng.randint(48, 300)
            pkt = os.urandom(size)
            try:
                s.sendto(pkt, (ip, port))
                s.recvfrom(4096)
            except OSError:
                pass
            time.sleep(rng.uniform(0.01, 0.05))
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--host", default="target.home.arpa")
    ap.add_argument("--ips", default="10.30.2.20,10.30.2.21,10.30.2.22,10.30.2.23")
    ap.add_argument("--ca", default="/root/ca.crt")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    ips = [x.strip() for x in a.ips.split(",") if x.strip()]
    deadline = time.monotonic() + a.duration
    lock = threading.Lock()
    stats = {"flows": {}, "bytes": 0, "ok": 0, "fail": 0}

    def rec(kind, ok, nbytes=0):
        with lock:
            d = stats["flows"].setdefault(kind, {"flows": 0, "ok": 0, "fail": 0, "bytes": 0})
            d["flows"] += 1
            if ok:
                d["ok"] += 1
                d["bytes"] += nbytes
                stats["ok"] += 1
            else:
                d["fail"] += 1
                stats["fail"] += 1
            stats["bytes"] += nbytes

    def worker_small(seed):
        rng = random.Random(seed)
        while time.monotonic() < deadline:
            ip = rng.choice(ips)
            path = rng.choice(["/health", "/", "/index.html", "/data.json"])
            try:
                n = https_request(ip, a.host, a.ca, path)
                rec("https_small", True, n)
            except Exception:
                rec("https_small", False)
            time.sleep(rng.uniform(0.08, 0.20))

    def worker_video(seed):
        rng = random.Random(seed)
        while time.monotonic() < deadline:
            ip = rng.choice(ips)
            start = rng.randint(0, 2 * 1024 * 1024)
            end = start + rng.randint(524288, 1572864)
            try:
                n = https_request(ip, a.host, a.ca, "/test-4m.bin",
                                  headers=f"Range: bytes={start}-{end}\r\n",
                                  throttle=rng.uniform(0.005, 0.03),
                                  max_bytes=end - start + 1)
                rec("https_video", True, n)
            except Exception:
                rec("https_video", False)

    def worker_bulk(seed):
        rng = random.Random(seed)
        while time.monotonic() < deadline:
            ip = rng.choice(ips)
            try:
                n = https_request(ip, a.host, a.ca, "/test-4m.bin",
                                  headers="Range: bytes=0-262143\r\n")
                time.sleep(0.2)
                rec("https_bulk", True, n)
            except Exception:
                rec("https_bulk", False)

    def worker_tcp_inter(seed):
        rng = random.Random(seed)
        while time.monotonic() < deadline:
            ip = rng.choice(ips)
            try:
                tcp_interactive(ip, 5009, rng)
                rec("tcp_interactive", True)
            except Exception:
                rec("tcp_interactive", False)

    def worker_udp(seed, kind, port):
        rng = random.Random(seed)
        while time.monotonic() < deadline:
            ip = rng.choice(ips)
            try:
                if kind == "udp_short":
                    udp_short(ip, port, rng)
                    rec(kind, True)
                else:
                    udp_stream(ip, port, rng, kind)
                    rec(kind, True)
            except Exception:
                rec(kind, False)

    threads = []
    for i in range(6):
        threads.append(threading.Thread(target=worker_small, args=(a.seed * 100 + i,)))
    for i in range(2):
        threads.append(threading.Thread(target=worker_video, args=(a.seed * 100 + 20 + i,)))
    for i in range(1):
        threads.append(threading.Thread(target=worker_bulk, args=(a.seed * 100 + 30 + i,)))
    for i in range(6):
        threads.append(threading.Thread(target=worker_tcp_inter, args=(a.seed * 100 + 40 + i,)))
    for i in range(6):
        threads.append(threading.Thread(target=worker_udp, args=(a.seed * 100 + 50 + i, "udp_video", 5006)))
    for i in range(6):
        threads.append(threading.Thread(target=worker_udp, args=(a.seed * 100 + 60 + i, "udp_game", 5007)))
    for i in range(4):
        threads.append(threading.Thread(target=worker_udp, args=(a.seed * 100 + 70 + i, "udp_short", 5008)))
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out = {"elapsed_s": round(a.duration, 2), **stats}
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
