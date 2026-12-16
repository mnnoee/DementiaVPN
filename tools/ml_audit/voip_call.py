#!/usr/bin/env python3
"""Generate N bursts of real 20 ms VoIP/RTP calls (G.711 mu-law frames) to a peer.

Each call is a fresh client UDP 5-tuple; it sends 172-byte RTP packets at 50 pps
for --duration seconds and drains the peer's return stream. --waves repeats a
burst with a small gap so one capture can contain many independent call flows.
"""
import argparse
import hashlib
import json
import os
import random
import socket
import struct
import threading
import time


def run_call(idx, wave, args, audio, results, lock):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    sock.setblocking(False)
    sport = sock.getsockname()[1]
    rng = random.Random(args.seed * 100003 + wave * 1009 + idx)
    if args.duration_list:
        dur = rng.choice(args.duration_list)
    elif args.duration_max > args.duration_min > 0:
        dur = rng.uniform(args.duration_min, args.duration_max)
    else:
        dur = args.duration
    n = max(1, int(round(dur / 0.02)))
    off = (idx * 160 + wave * 160 + 12) % max(1, len(audio) - 160)
    ssrc = 0x44440000 + idx + wave * 1000
    sent = recv = 0
    t0 = time.monotonic()
    next_t = t0
    for i in range(n):
        while True:
            try:
                data, _ = sock.recvfrom(4096)
                if len(data) >= 12:
                    recv += 1
            except BlockingIOError:
                break
            except OSError:
                break
        payload = audio[(off + i * 160) % max(1, len(audio) - 160):
                        (off + i * 160) % max(1, len(audio) - 160) + 160]
        if len(payload) < 160:
            payload = payload + b"\xff" * (160 - len(payload))
        pt = 0x80 if i == n - 1 else 0x00  # RTP marker on the final packet
        hdr = struct.pack("!BBHII", 0x80, pt, i & 0xFFFF, (i * 160) & 0xFFFFFFFF, ssrc & 0xFFFFFFFF)
        try:
            sock.sendto(hdr + payload, (args.dst, args.port))
            sent += 1
        except OSError:
            pass
        next_t += 0.02
        delay = next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
    # Drain replies for a short window so the last peer frames count.
    end = time.monotonic() + 0.08
    while time.monotonic() < end:
        while True:
            try:
                data, _ = sock.recvfrom(4096)
                if len(data) >= 12:
                    recv += 1
            except BlockingIOError:
                end = min(end, time.monotonic() + 0.005)
                break
            except OSError:
                break
        time.sleep(0.002)
    elapsed = round(time.monotonic() - t0, 4)
    sock.close()
    with lock:
        results.append({"flow": idx, "wave": wave, "src_port": sport,
                        "sent": sent, "recv": recv, "elapsed_s": elapsed})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dst", default="10.30.2.20")
    ap.add_argument("--port", type=int, default=5004)
    ap.add_argument("--file", required=True)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--duration-min", type=float, default=0.0)
    ap.add_argument("--duration-max", type=float, default=0.0)
    ap.add_argument("--duration-list-file", default="")
    ap.add_argument("--duration-list", type=float, nargs="*", default=[])
    ap.add_argument("--flows", type=int, default=20)
    ap.add_argument("--waves", type=int, default=1)
    ap.add_argument("--gap", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    if a.duration_list_file:
        with open(a.duration_list_file) as f:
            a.duration_list = [float(x) for x in f.read().split() if x.strip()]
    with open(a.file, "rb") as f:
        audio = f.read()
    results = []
    lock = threading.Lock()
    t0 = time.monotonic()
    for wave in range(a.waves):
        threads = []
        for i in range(a.flows):
            t = threading.Thread(target=run_call, args=(i, wave, a, audio, results, lock))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        if wave + 1 < a.waves:
            time.sleep(a.gap)
    summary = {
        "elapsed_s": round(time.monotonic() - t0, 2),
        "calls": len(results),
        "sent": sum(r["sent"] for r in results),
        "recv": sum(r["recv"] for r in results),
        "min_sent": min((r["sent"] for r in results), default=0),
        "max_sent": max((r["sent"] for r in results), default=0),
    }
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"summary": summary, "calls": results}, f, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
