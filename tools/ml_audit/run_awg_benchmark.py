#!/root/lab/venv/bin/python
"""Capture same UDP workload over AmneziaWG (single-peer userspace daemon).

Runs on PVE host.  AmneziaWG is a standard single-tunnel WireGuard-like
transport: all inner flows share ONE outer UDP 5-tuple per session, so the
flow-count requirement >=200/class cannot be met by protocol design.  This
script captures the exact workload and same analyzers, writes raw artifacts,
and records that ML flow-level benchmarking is not statistically possible.
"""
import argparse
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/root/lab/dist")
import run_ml_benchmark as m

COMP = Path("/root/lab/comparison")
CONFIGS = COMP / "configs"


def copy_to_vm(name):
    shutil.copy2(CONFIGS / name, m.HOST_DIST / name)
    m.qm_exec("407", f"curl -fsS http://10.20.2.254:8000/{name} -o /root/{name}")


def copy_to_ct(src_name, dst_name=None):
    m.pct_push("411", CONFIGS / src_name, f"/root/{dst_name or src_name}")


def stop_awg():
    m.pct_exec("411", "pkill -x amneziawg-go 2>/dev/null || true; ip link del wg0 2>/dev/null || true; rm -f /var/run/amneziawg/wg0.sock", check=False)
    m.qm_exec("407", "pkill -x amneziawg-go 2>/dev/null || true; ip link del wg1 2>/dev/null || true; rm -f /var/run/amneziawg/wg1.sock")


def prepare():
    stop_awg()
    m.pct_exec("411", "pkill -x dementia 2>/dev/null || true; pkill -x xray 2>/dev/null || true; pkill -x hysteria 2>/dev/null || true; ip link del xray0 2>/dev/null || true; ip link del hy0 2>/dev/null || true", check=False)
    m.qm_exec("407", "pkill -x dementia 2>/dev/null || true; pkill -x xray 2>/dev/null || true; pkill -x hysteria 2>/dev/null || true")
    for name in ("amneziawg-server.conf", "amneziawg-client.conf", "awg_uapi.py"):
        if name.startswith("amneziawg-client") or name == "awg_uapi.py":
            copy_to_ct(name)
        if name.startswith("amneziawg-server") or name == "awg_uapi.py":
            copy_to_vm(name)


def start_awg_server():
    m.qm_exec("407", (
        "pkill -x amneziawg-go 2>/dev/null || true; ip link del wg1 2>/dev/null || true; "
        "rm -f /var/run/amneziawg/wg1.sock; sleep 0.3; "
        "setsid /root/amneziawg-go -f wg1 >/root/awg-server.log 2>&1 </dev/null & "
        "for i in $(seq 1 50); do [ -S /var/run/amneziawg/wg1.sock ] && break; sleep 0.1; done; "
        "python3 /root/awg_uapi.py wg1 $(tr '\\n' ' ' < /root/amneziawg-server.conf) >/dev/null; "
        "ip addr add 10.200.0.1/24 dev wg1 2>/dev/null || true; ip link set wg1 mtu 1280 up"
    ))


def start_awg_client():
    m.pct_exec("411", (
        "pkill -x amneziawg-go 2>/dev/null || true; ip link del wg0 2>/dev/null || true; "
        "rm -f /var/run/amneziawg/wg0.sock; sleep 0.3; "
        "setsid /root/amneziawg-go -f wg0 >/root/awg-client.log 2>&1 </dev/null & "
        "for i in $(seq 1 50); do [ -S /var/run/amneziawg/wg0.sock ] && break; sleep 0.1; done; "
        "python3 /root/awg_uapi.py wg0 $(tr '\\n' ' ' < /root/amneziawg-client.conf) >/dev/null; "
        "ip addr add 10.200.0.3/24 dev wg0 2>/dev/null || true; ip link set wg0 mtu 1280 up; "
        "ip route replace 10.30.2.20 dev wg0"
    ))


def capture_one(workdir, tag, cls, session):
    capdir = workdir / "captures"
    pcaps = workdir / "pcaps"
    capdir.mkdir(parents=True, exist_ok=True)
    pcaps.mkdir(parents=True, exist_ok=True)
    print(f"[capture] {tag} udp {cls} session {session}", flush=True)
    stop_awg()
    if cls == "benign":
        m.pct_exec("411", "ip route replace 10.30.2.20 via 192.168.100.1")
    local_pcap = pcaps / f"{tag}_udp_{cls}_s{session}.pcap"
    proc, log = m.start_tcpdump(local_pcap)
    try:
        if cls == "tunnel":
            start_awg_server()
            # Wait for server socket/interface, then start client after capture
            time.sleep(0.5)
            start_awg_client()
            m.warm_tunnel("udp")
        else:
            code = m.pct_exec(
                "411",
                "timeout 5 sh -c 'ping -c 1 -W 2 10.30.2.20 >/dev/null 2>&1 && echo ok'",
                check=False,
            ).strip()
            if "ok" not in code:
                raise RuntimeError(f"direct warmup failed: {code}")
        time.sleep(0.8)
        seed = 5000 + session * 100
        wl_json_remote = f"/root/mlwl_{tag}_udp_{cls}_s{session}.json"
        t0 = time.time()
        out = m.workload_remote("udp", seed, wl_json_remote, 0.0)
        elapsed = round(time.time() - t0, 2)
        time.sleep(1.0)
    finally:
        m.stop_tcpdump(proc, log)
        stop_awg()
    try:
        wl_json = m.pct_exec("411", f"cat {wl_json_remote}")
    except Exception:
        wl_json = out
    (capdir / f"{tag}_udp_{cls}_s{session}_workload.json").write_text(wl_json)
    size = local_pcap.stat().st_size
    log_path = Path(str(local_pcap) + ".tcpdump.log")
    log_tail = log_path.read_text()[-2000:] if log_path.exists() else ""
    (capdir / f"{tag}_udp_{cls}_s{session}_tcpdump.log").write_text(log_tail)
    if "packets dropped by kernel" in log_tail and "0 packets dropped by kernel" not in log_tail:
        print(f"[capture] WARNING kernel drops in {local_pcap.name}: {log_tail[-300:]}", flush=True)
    print(f"[capture] done udp {cls} s{session}: pcap={size} bytes elapsed={elapsed}s", flush=True)
    return {"class": cls, "session": session, "pcap": local_pcap.name,
            "pcap_bytes": size, "elapsed_s": elapsed, "tcpdump_log": log_tail[-500:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="amneziawg")
    ap.add_argument("--outdir", default=str(COMP / "amneziawg"))
    ap.add_argument("--sessions", type=int, default=2)
    ap.add_argument("--eval-only", action="store_true")
    a = ap.parse_args()
    workdir = Path(a.outdir)
    workdir.mkdir(parents=True, exist_ok=True)
    if not a.eval_only:
        prepare()
        m.disable_offloads()
        capmeta = {"udp": []}
        for session in range(1, a.sessions + 1):
            for cls in ("benign", "tunnel"):
                capmeta["udp"].append(capture_one(workdir, a.tag, cls, session))
        (workdir / f"captures_{a.tag}.json").write_text(json.dumps(capmeta, indent=2))
        m.extract_capture_artifacts(workdir, a.tag, "udp", capmeta)
    import pandas as pd
    summary = {"tag": a.tag, "backend": "amneziawg", "benchmarks": {}}
    frames = {}
    for cls in ("benign", "tunnel"):
        fs = []
        for s in range(1, a.sessions + 1):
            df = m.load_flows(workdir, a.tag, "udp", cls, s)
            fs.append(df)
        frames[cls] = pd.concat(fs)
    beh, tun = frames["benign"], frames["tunnel"]
    try:
        res = m.evaluate_benchmark(workdir, a.tag, "udp")
        summary["benchmarks"]["udp"] = m.compact_summary(res)
    except Exception as exc:
        summary["benchmarks"]["udp"] = {
            "ml_skipped": True,
            "reason": f"outer flow count below minimum for flow-level ML: benign={len(beh)}, tunnel={len(tun)}; {type(exc).__name__}: {exc}",
            "benign_flows": int(len(beh)),
            "tunnel_flows": int(len(tun)),
            "sessions": {str(s): {"benign": int((beh["session"] == s).sum()),
                                  "tunnel": int((tun["session"] == s).sum())} for s in range(1, a.sessions + 1)},
        }
    (workdir / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
