#!/usr/bin/env python3
"""Generate bidirectional Opus VBR + 2-state Markov VAD/DTX VoIP/RTP calls.

Each call uses a fresh UDP 5-tuple and sends real Opus VBR frame sizes
(pre-extracted from libopus -application voip -vbr on, +22 B RTP/SRTP overhead)
at ~20 ms intervals during talkspurts and 64-byte DTX comfort-noise packets at
--dtx-ms intervals during silence.
"""
import argparse
import json
import os
import random
import socket
import struct
import threading
import time


def run_call(idx, wave, args, sizes, payload_buf, results, lock):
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

    p_talk_init = args.talk_mean_ms / (args.talk_mean_ms + args.silence_mean_ms)
    talking = rng.random() < p_talk_init
    p_leave = args.interval_ms / args.talk_mean_ms
    p_enter = args.dtx_ms / args.silence_mean_ms

    ssrc = 0x44440000 + idx + wave * 1000
    s_idx = rng.randrange(len(sizes))
    buf_n = len(payload_buf)
    sent = recv = 0
    seq = 0
    ts = 0

    t0 = time.monotonic()
    deadline_end = t0 + dur
    next_t = t0

    while True:
        while True:
            try:
                data, _ = sock.recvfrom(4096)
                if len(data) >= 12:
                    recv += 1
            except (BlockingIOError, OSError):
                break

        now = time.monotonic()
        if talking:
            pkt_len = sizes[s_idx % len(sizes)]
            s_idx += 1
            base_iv = args.interval_ms / 1000.0
            if rng.random() < p_leave:
                talking = False
        else:
            pkt_len = args.dtx_size
            base_iv = args.dtx_ms / 1000.0
            if rng.random() < p_enter:
                talking = True

        jitter = rng.uniform(-args.jitter_ms, args.jitter_ms) / 1000.0 if args.jitter_ms > 0 else 0.0
        step = max(0.001, base_iv + jitter)
        is_last = (next_t + step >= deadline_end)

        pt = 0x80 | 111 if is_last else 111  # Opus dynamic PT 111, marker on final packet
        pay_len = max(0, pkt_len - 12)
        off = (seq * 97 + idx * 31) % max(1, buf_n - pay_len - 1)
        payload = payload_buf[off:off + pay_len]
        if len(payload) < pay_len:
            payload = payload + b"\xaa" * (pay_len - len(payload))
        hdr = struct.pack("!BBHII", 0x80, pt, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc & 0xFFFFFFFF)
        try:
            sock.sendto(hdr + payload, (args.dst, args.port))
            sent += 1
        except OSError:
            pass
        seq += 1
        ts = (ts + 960) & 0xFFFFFFFF

        if is_last:
            break
        next_t += step
        delay = next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    end = time.monotonic() + 0.08
    while time.monotonic() < end:
        while True:
            try:
                data, _ = sock.recvfrom(4096)
                if len(data) >= 12:
                    recv += 1
            except (BlockingIOError, OSError):
                end = min(end, time.monotonic() + 0.005)
                break
        time.sleep(0.002)

    elapsed = round(time.monotonic() - t0, 4)
    sock.close()
    with lock:
        results.append({
            "flow": idx, "wave": wave, "src_port": sport,
            "sent": sent, "recv": recv, "elapsed_s": elapsed,
        })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dst", default="10.30.2.20")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--sizes-json", required=True)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--duration-min", type=float, default=2.0)
    ap.add_argument("--duration-max", type=float, default=8.0)
    ap.add_argument("--duration-list-file", default="")
    ap.add_argument("--interval-ms", type=float, default=20.0)
    ap.add_argument("--jitter-ms", type=float, default=0.5)
    ap.add_argument("--talk-mean-ms", type=float, default=1200.0)
    ap.add_argument("--silence-mean-ms", type=float, default=800.0)
    ap.add_argument("--dtx-ms", type=float, default=200.0)
    ap.add_argument("--dtx-size", type=int, default=64)
    ap.add_argument("--flows", type=int, default=20)
    ap.add_argument("--waves", type=int, default=5)
    ap.add_argument("--gap", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    a.duration_list = []
    if a.duration_list_file:
        with open(a.duration_list_file) as f:
            a.duration_list = [float(x) for x in f.read().split() if x.strip()]

    with open(a.sizes_json) as f:
        sizes = json.load(f)
    payload_buf = os.urandom(65536)

    results = []
    lock = threading.Lock()
    t0 = time.monotonic()
    for wave in range(a.waves):
        threads = []
        for i in range(a.flows):
            t = threading.Thread(target=run_call, args=(i, wave, a, sizes, payload_buf, results, lock))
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
