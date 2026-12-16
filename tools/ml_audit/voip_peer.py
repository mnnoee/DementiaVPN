#!/usr/bin/env python3
"""Bidirectional 20 ms VoIP/RTP peer for the ML lab.

Listens on UDP PORT. For every new client 5-tuple it starts a 50 pps sender
thread streaming 160-byte G.711 u-law frames from --file (RTP header + payload
= 172 bytes), while receiving the client's own 20 ms stream. This models a real
two-way VoIP call instead of an echo endpoint.
"""
import argparse
import hashlib
import json
import os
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
    def __init__(self, addr, audio, port):
        self.addr = addr
        self.audio = audio
        self.port = port
        self.last_seen = time.monotonic()
        self.recv_frames = 0
        self.stop = threading.Event()
        self.target_count = None
        self.sent_count = 0
        h = hashlib.sha1(repr(addr).encode()).digest()
        off = int.from_bytes(h[:4], "big") % max(1, len(audio) - 160)
        self.offset = off
        self.thread = threading.Thread(target=self.run, daemon=True)
        with stats_lock:
            stats["started"] += 1
            stats["active"] += 1

    def run(self):
        seq = 0
        ts = 0
        ssrc = 0x51560000 ^ (self.addr[1] & 0xFFFF)
        next_t = time.monotonic()
        n = len(self.audio)
        while not stop_event.is_set():
            now = time.monotonic()
            if self.stop.is_set():
                if self.target_count is not None and self.sent_count >= self.target_count:
                    break
                # marker arrived: finish reaching the marker sequence count
            elif now - self.last_seen > 0.06:
                break
            delay = next_t - now
            if delay > 0:
                if self.stop.wait(min(delay, 0.05)):
                    break
                continue
            off = (self.offset + seq * 160) % max(1, n - 160)
            payload = self.audio[off:off + 160]
            if len(payload) < 160:
                payload = payload + b"\xff" * (160 - len(payload))
            hdr = struct.pack("!BBHII", 0x80, 0, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
            try:
                sock.sendto(hdr + payload, self.addr)
            except OSError:
                break
            self.sent_count += 1
            seq += 1
            ts = (ts + 160) & 0xFFFFFFFF
            next_t += 0.02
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
    ap.add_argument("--port", type=int, default=5004)
    ap.add_argument("--file", required=True)
    ap.add_argument("--out", default="/root/voip_peer_stats.json")
    a = ap.parse_args()
    out_path = a.out
    with open(a.file, "rb") as f:
        audio = f.read()
    if len(audio) < 160:
        raise SystemExit("audio file too short")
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
                sess = Session(addr, audio, a.port)
                sessions[addr] = sess
                sess.thread.start()
            sess.last_seen = time.monotonic()
            sess.recv_frames += 1
            if data[1] & 0x80:  # RTP marker: stop after sending the final frame
                try:
                    mseq = struct.unpack("!H", data[2:4])[0]
                except Exception:
                    mseq = 249
                sess.target_count = mseq + 1
                sess.stop.set()
            with stats_lock:
                stats["recv_frames"] += 1
        now = time.monotonic()
        if now - last_cleanup > 0.25:
            last_cleanup = now
            for ad in list(sessions):
                s = sessions[ad]
                if now - s.last_seen > 0.5:
                    s.stop.set()
                    del sessions[ad]
            save_stats()
    for s in sessions.values():
        s.stop.set()
    stop_event.set()
    save_stats()


if __name__ == "__main__":
    main()
