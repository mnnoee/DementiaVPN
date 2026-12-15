#!/root/lab/venv/bin/python
"""Capture/evaluate a competitor transport on the exact DementiaVPN lab stand.

Runs on the PVE host (root@10.0.16.103) with /root/lab/venv/bin/python.
Reuses the same tcpdump observation point (veth405i1), workloads, capture
metadata format, CICFlowMeter/FlowPic extraction and ML evaluation code as
tools/ml_audit/run_ml_benchmark.py.  Competitor daemons are started/stopped
around each capture; DementiaVPN is restored separately by the final
restore script.
"""
import argparse
import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, "/root/lab/dist")
import run_ml_benchmark as m

COMP = Path("/root/lab/comparison")
CONFIGS = COMP / "configs"


def copy_to_vm(name):
    src = CONFIGS / name
    shutil.copy2(src, m.HOST_DIST / name)
    m.qm_exec("407", f"curl -fsS http://10.20.2.254:8000/{name} -o /root/{name}")


def copy_to_ct(src_name, dst_name=None):
    dst_name = dst_name or src_name
    m.pct_push("411", CONFIGS / src_name, f"/root/{dst_name}")


def stop_xray():
    m.pct_exec("411", "pkill -x xray 2>/dev/null || true; ip link del xray0 2>/dev/null || true", check=False)
    m.qm_exec("407", "pkill -x xray 2>/dev/null || true")


def nginx_use(cfg_name):
    m.qm_exec("407", f"cp /root/{cfg_name} /etc/nginx/sites-available/decoy && nginx -t && nginx -s reload")


def prepare_backend(backend):
    stop_xray()
    # Ensure dementia is not competing for ports/interfaces.
    m.pct_exec("411", "pkill -x dementia 2>/dev/null || true; ip link del wg0 2>/dev/null || true", check=False)
    m.qm_exec("407", "pkill -x dementia 2>/dev/null || true; ip link del wg1 2>/dev/null || true")
    for name in (
        "xray-server-reality.json", "xray-server-xhttp.json",
        "xray-client-reality.json", "xray-client-xhttp.json",
        "nginx-xray-reality-fallback.conf", "nginx-xray-xhttp.conf",
    ):
        if (CONFIGS / name).exists():
            if name.startswith("xray-client-"):
                copy_to_ct(name)
            else:
                copy_to_vm(name)
    if backend == "xray_reality":
        nginx_use("nginx-xray-reality-fallback.conf")
    elif backend == "xray_xhttp_nginx":
        nginx_use("nginx-xray-xhttp.conf")
    else:
        raise ValueError(f"unsupported backend for TCP capture: {backend}")


def server_client_cfg(backend):
    if backend == "xray_reality":
        return "xray-server-reality.json", "xray-client-reality.json", "xray0"
    if backend == "xray_xhttp_nginx":
        return "xray-server-xhttp.json", "xray-client-xhttp.json", "xray0"
    raise ValueError(backend)


def start_xray_server(cfg):
    m.qm_exec("407", (
        "pkill -x xray 2>/dev/null || true; sleep 0.3; rm -f /root/xray-server.log; "
        f"setsid /root/xray run -c /root/{cfg} >/root/xray-server.log 2>&1 </dev/null & "
        "sleep 0.8; pgrep -x xray >/dev/null"
    ))


def start_xray_client(cfg, tun):
    m.pct_exec("411", (
        "pkill -x xray 2>/dev/null || true; ip link del xray0 2>/dev/null || true; sleep 0.3; "
        f"setsid /root/xray run -c /root/{cfg} >/root/xray-client.log 2>&1 </dev/null & "
        "for i in $(seq 1 60); do [ -e /sys/class/net/xray0 ] && break; sleep 0.1; done; "
        "sleep 0.3; ip route replace 10.30.2.20 dev xray0; ip route show 10.30.2.20"
    ))


def capture_one(workdir, tag, backend, bench, cls, session):
    capdir = workdir / "captures"
    pcaps = workdir / "pcaps"
    capdir.mkdir(parents=True, exist_ok=True)
    pcaps.mkdir(parents=True, exist_ok=True)
    mode = "direct" if cls == "benign" else "tunnel"
    print(f"[capture] {tag} {bench} {cls} session {session}", flush=True)
    if bench != "tcp":
        raise ValueError("competitor script currently implements TCP capture")
    stop_xray()
    if cls == "benign":
        m.pct_exec("411", "ip route replace 10.30.2.20 via 192.168.100.1")
    else:
        srv_cfg, cli_cfg, tun = server_client_cfg(backend)
        start_xray_server(srv_cfg)
        start_xray_client(cli_cfg, tun)
    local_pcap = pcaps / f"{tag}_{bench}_{cls}_s{session}.pcap"
    proc, log = m.start_tcpdump(local_pcap)
    try:
        if cls == "tunnel":
            m.warm_tunnel(bench)
        else:
            code = m.pct_exec(
                "411",
                "curl --cacert /root/ca.crt --http2 -sS --max-time 8 "
                "--resolve target.home.arpa:443:10.30.2.20 -o /dev/null "
                "-w '%{http_code}' https://target.home.arpa/health",
                check=False,
            ).strip()
            if code != "200":
                raise RuntimeError(f"direct warmup failed: {code}")
        time.sleep(0.8)
        seed = 1000 + session * 100
        wl_json_remote = f"/root/mlwl_{tag}_{bench}_{cls}_s{session}.json"
        t0 = time.time()
        out = m.workload_remote(bench, seed, wl_json_remote, 45.0)
        elapsed = round(time.time() - t0, 2)
        time.sleep(1.0)
    finally:
        m.stop_tcpdump(proc, log)
        stop_xray()
    try:
        wl_json = m.pct_exec("411", f"cat {wl_json_remote}")
    except Exception:
        wl_json = out
    (capdir / f"{tag}_{bench}_{cls}_s{session}_workload.json").write_text(wl_json)
    size = local_pcap.stat().st_size
    log_path = Path(str(local_pcap) + ".tcpdump.log")
    log_tail = log_path.read_text()[-2000:] if log_path.exists() else ""
    (capdir / f"{tag}_{bench}_{cls}_s{session}_tcpdump.log").write_text(log_tail)
    if "packets dropped by kernel" in log_tail and "0 packets dropped by kernel" not in log_tail:
        print(f"[capture] WARNING kernel drops in {local_pcap.name}: {log_tail[-300:]}", flush=True)
    print(f"[capture] done {bench} {cls} s{session}: pcap={size} bytes elapsed={elapsed}s", flush=True)
    return {
        "class": cls, "session": session, "pcap": local_pcap.name,
        "pcap_bytes": size, "elapsed_s": elapsed, "tcpdump_log": log_tail[-500:],
    }


def run_capture_phase(workdir, tag, backend, sessions):
    prepare_backend(backend)
    m.disable_offloads()
    capmeta = {"tcp": []}
    for session in range(1, sessions + 1):
        for cls in ("benign", "tunnel"):
            capmeta["tcp"].append(capture_one(workdir, tag, backend, "tcp", cls, session))
    (workdir / f"captures_{tag}.json").write_text(json.dumps(capmeta, indent=2))
    return capmeta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", required=True, choices=["xray_reality", "xray_xhttp_nginx"])
    ap.add_argument("--tag", required=True)
    ap.add_argument("--outdir", default="")
    ap.add_argument("--bench", default="tcp")
    ap.add_argument("--sessions", type=int, default=2)
    ap.add_argument("--capture", action="store_true")
    ap.add_argument("--extract-only", action="store_true")
    ap.add_argument("--eval-only", action="store_true")
    a = ap.parse_args()
    workdir = Path(a.outdir) if a.outdir else COMP / a.tag
    workdir.mkdir(parents=True, exist_ok=True)
    if not a.eval_only:
        if a.capture or not (workdir / f"captures_{a.tag}.json").exists():
            capmeta = run_capture_phase(workdir, a.tag, a.backend, a.sessions)
        else:
            capmeta = json.loads((workdir / f"captures_{a.tag}.json").read_text())
        if not a.extract_only or a.capture:
            m.extract_capture_artifacts(workdir, a.tag, "tcp", capmeta)
    if not a.extract_only:
        res = m.evaluate_benchmark(workdir, a.tag, "tcp")
        summary = {"tag": a.tag, "backend": a.backend, "benchmarks": {"tcp": m.compact_summary(res)}}
        (workdir / "summary.json").write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary["benchmarks"]["tcp"]["models"], indent=2))


if __name__ == "__main__":
    main()
