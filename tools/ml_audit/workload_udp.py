#!/usr/bin/env python3
"""Realistic benign UDP workload: real HTTP/3 (QUIC) + 20 ms RTP + STUN.

Runs on CT 411.  Every logical flow uses a fresh 5-tuple; the same script is
used for the direct capture and for the capture through the adaptive UDP
Dementia tunnel.
"""
import argparse
import concurrent.futures
import json
import os
import random
import socket
import struct
import subprocess
import threading
import time


def quic_request(idx, size, args, rng):
    resolve = f"{args.host}:443:{args.ip}"
    cmd = [
        "curl", "--cacert", args.ca, "--http3-only", "-sS", "--max-time", "40",
        "--resolve", resolve, "-r", f"0-{size - 1}",
        "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{http_version}",
        f"https://{args.host}/test-4m.bin",
    ]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        parts = p.stdout.strip().split()
        ok = p.returncode == 0 and len(parts) >= 2 and parts[0] in ("200", "206")
        nbytes = int(parts[1]) if ok else 0
        return {"kind": "quic", "size": size, "ok": ok, "bytes": nbytes,
                "version": parts[2] if len(parts) > 2 else ""}
    except Exception as e:
        return {"kind": "quic", "size": size, "ok": False, "bytes": 0, "error": str(e)}


def rtp_flow(idx, duration_s, args):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.05)
    sent = recv = 0
    ssrc = 0x10000000 + idx
    seq = 0
    ts = 0
    nxt = time.monotonic()
    end = nxt + duration_s
    try:
        while time.monotonic() < end:
            now = time.monotonic()
            if now >= nxt:
                # RTP v2, PT 96 (dynamic), 160-byte G.711-like payload
                hdr = struct.pack("!BBHII", 0x80, 96, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
                pkt = hdr + bytes([0xA5]) * 160
                try:
                    s.sendto(pkt, (args.ip, args.rtp_port))
                    sent += 1
                except OSError:
                    pass
                seq += 1
                ts += 160
                nxt += 0.020
            try:
                s.recvfrom(2048)
                recv += 1
            except (BlockingIOError, socket.timeout):
                pass
            time.sleep(0.001)
    finally:
        s.close()
    return {"kind": "rtp", "ok": sent > 0, "sent": sent, "recv": recv, "bytes": sent * 172}


def stun_flow(idx, args):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    ok = 0
    bytes_total = 0
    try:
        for _ in range(2):
            txid = os.urandom(12)
            req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
            s.sendto(req, (args.ip, args.stun_port))
            try:
                data, _addr = s.recvfrom(2048)
                if len(data) >= 20 and data[:2] == b"\x01\x01" and data[8:20] == txid:
                    ok += 1
                    bytes_total += len(req) + len(data)
            except socket.timeout:
                pass
            time.sleep(0.05)
    finally:
        s.close()
    return {"kind": "stun", "ok": ok > 0, "responses": ok, "bytes": bytes_total}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=0.0,
                    help="optional time cap for the QUIC queue (0 = all scheduled)")
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--host", default="target.home.arpa")
    ap.add_argument("--ip", default="10.30.2.20")
    ap.add_argument("--ca", default="/root/ca.crt")
    ap.add_argument("--rtp-port", type=int, default=5004)
    ap.add_argument("--stun-port", type=int, default=3478)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="")
    ap.add_argument("--quic-flows", type=int, default=140)
    ap.add_argument("--rtp-flows", type=int, default=30)
    ap.add_argument("--stun-flows", type=int, default=30)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    t0 = time.time()

    # Fixed per-session schedule: ~210 MB of real QUIC downloads split across
    # 140 flows + 30 RTP sessions + 30 STUN sessions.
    sizes = []
    for i in range(a.quic_flows):
        if i < 24:
            sizes.append(4194304)
        elif i < 60:
            sizes.append(1048576)
        elif i < 100:
            sizes.append(262144)
        else:
            sizes.append(65536)
    rng.shuffle(sizes)

    tasks = []
    tasks.extend(("quic", i, sz) for i, sz in enumerate(sizes))
    tasks.extend(("rtp", i, None) for i in range(a.rtp_flows))
    tasks.extend(("stun", i, None) for i in range(a.stun_flows))

    results = []
    lock = threading.Lock()

    def run(task):
        kind, i, extra = task
        if kind == "quic":
            res = quic_request(i, extra, a, rng)
        elif kind == "rtp":
            res = rtp_flow(i, 0.8, a)
        else:
            res = stun_flow(i, a)
        with lock:
            results.append(res)
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.concurrency) as ex:
        futs = [ex.submit(run, t) for t in tasks]
        for f in concurrent.futures.as_completed(futs):
            f.result()

    summary = {"elapsed_s": round(time.time() - t0, 2), "flows": len(results),
               "kinds": {}}
    for kind in ("quic", "rtp", "stun"):
        items = [r for r in results if r["kind"] == kind]
        summary["kinds"][kind] = {
            "total": len(items),
            "ok": sum(1 for r in items if r["ok"]),
            "bytes": sum(r.get("bytes", 0) for r in items),
        }
    summary["ok"] = sum(1 for r in results if r.get("ok"))
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"summary": summary, "details": results}, f, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
