#!/usr/bin/env python3
"""Bidirectional Opus VBR + 2-state Markov VAD/DTX VoIP/RTP peer."""
import argparse
import hashlib
import json
import os
import random
import signal
import socket
import struct
import threading
import time

stop_event = threading.Event()
sock = None
stats_lock = threading.Lock()
stats = {"started": 0, "active": 0, "completed": 0, "sent_frames": 0, "recv_frames": 0}
out_path = ""


def save_stats():
    if not out_path:
        return
    with stats_lock:
        data = dict(stats)
    tmp = out_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, out_path)


class Session:
    def __init__(self, addr, sizes, payload_buf, args):
        self.addr = addr
        self.sizes = sizes
        self.payload_buf = payload_buf
        self.args = args
        self.last_seen = time.monotonic()
        self.stop = threading.Event()
        h = hashlib.sha1(repr(addr).encode()).digest()
        self.seed = int.from_bytes(h[:4], "big")
        self.thread = threading.Thread(target=self.run, daemon=True)
        with stats_lock:
            stats["started"] += 1
            stats["active"] += 1

    def run(self):
        rng = random.Random(self.seed ^ int(time.monotonic() * 1000))
        a = self.args
        p_talk_init = a.talk_mean_ms / (a.talk_mean_ms + a.silence_mean_ms)
        talking = rng.random() < p_talk_init
        p_leave = a.interval_ms / a.talk_mean_ms
        p_enter = a.dtx_ms / a.silence_mean_ms

        s_idx = rng.randrange(len(self.sizes))
        buf_n = len(self.payload_buf)
        seq = 0
        ts = 0
        ssrc = 0x51560000 ^ (self.addr[1] & 0xFFFF)
        next_t = time.monotonic()

        while not stop_event.is_set() and not self.stop.is_set():
            now = time.monotonic()
            if now - self.last_seen > 1.2:
                break
            delay = next_t - now
            if delay > 0:
                if self.stop.wait(min(delay, 0.05)):
                    break
                continue

            if talking:
                pkt_len = self.sizes[s_idx % len(self.sizes)]
                s_idx += 1
                base_iv = a.interval_ms / 1000.0
                if rng.random() < p_leave:
                    talking = False
            else:
                pkt_len = a.dtx_size
                base_iv = a.dtx_ms / 1000.0
                if rng.random() < p_enter:
                    talking = True

            jitter = rng.uniform(-a.jitter_ms, a.jitter_ms) / 1000.0 if a.jitter_ms > 0 else 0.0
            step = max(0.001, base_iv + jitter)

            pay_len = max(0, pkt_len - 12)
            off = (seq * 131 + self.seed) % max(1, buf_n - pay_len - 1)
            payload = self.payload_buf[off:off + pay_len]
            if len(payload) < pay_len:
                payload = payload + b"\x55" * (pay_len - len(payload))
            hdr = struct.pack("!BBHII", 0x80, 111, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
            try:
                sock.sendto(hdr + payload, self.addr)
            except OSError:
                break
            seq += 1
            ts = (ts + 960) & 0xFFFFFFFF
            next_t += step
            with stats_lock:
                stats["sent_frames"] += 1

        self.stop.set()
        with stats_lock:
            stats["active"] -= 1
            stats["completed"] += 1
        save_stats()


def main():
    global sock, out_path
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--sizes-json", required=True)
    ap.add_argument("--interval-ms", type=float, default=20.0)
    ap.add_argument("--jitter-ms", type=float, default=0.5)
    ap.add_argument("--talk-mean-ms", type=float, default=1200.0)
    ap.add_argument("--silence-mean-ms", type=float, default=800.0)
    ap.add_argument("--dtx-ms", type=float, default=200.0)
    ap.add_argument("--dtx-size", type=int, default=64)
    ap.add_argument("--out", default="/root/voip_opus_peer_stats.json")
    a = ap.parse_args()
    out_path = a.out

    with open(a.sizes_json) as f:
        sizes = json.load(f)
    payload_buf = os.urandom(65536)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", a.port))
    sock.settimeout(0.05)

    def handle_sig(signum, frame):
        stop_event.set()
        try:
            sock.close()
        except Exception:
            pass

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)
    sessions = {}
    last_cleanup = 0.0
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            data = None
        except OSError:
            break
        if data is not None and len(data) >= 12:
            sess = sessions.get(addr)
            if sess is None:
                sess = Session(addr, sizes, payload_buf, a)
                sessions[addr] = sess
                sess.thread.start()
            sess.last_seen = time.monotonic()
            if data[1] & 0x80:  # RTP marker: call ended
                sess.stop.set()
            with stats_lock:
                stats["recv_frames"] += 1
        now = time.monotonic()
        if now - last_cleanup > 0.25:
            last_cleanup = now
            for ad in list(sessions):
                s = sessions[ad]
                if now - s.last_seen > 1.5:
                    s.stop.set()
                    del sessions[ad]
            save_stats()
    for s in sessions.values():
        s.stop.set()
    stop_event.set()
    save_stats()


if __name__ == "__main__":
    main()
