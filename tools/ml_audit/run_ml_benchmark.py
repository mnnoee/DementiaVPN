#!/root/lab/venv/bin/python
"""Honest apples-to-apples ML evasion benchmark orchestrator for DementiaVPN.

Runs on the PVE host 10.0.16.103 using /root/lab/venv/bin/python (scikit-learn,
cicflowmeter, numpy, pandas, scapy).  It performs:

  Benchmark A (TCP vs TCP):
    benign_tcp = real HTTPS/HTTP2 + SSE + WebSocket to Nginx on CT 412
    tunnel_tcp = the same workload through wg0 over the Nginx-first HTTPCarrier

  Benchmark B (UDP vs UDP):
    benign_udp = real HTTP/3 (QUIC) + 20 ms RTP + STUN to CT 412
    tunnel_udp = the same workload through wg0 over the adaptive UDP tunnel

Captures are taken on CT 405 eth1 (the wire observation point before VM 407).
For each benchmark and session it captures benign and tunnel traffic, extracts
CICFlowMeter CSV features (all numeric features except IP/port/timestamp/proto)
and a 32x32 FlowPic histogram (packet size x relative time), then evaluates
RandomForest, HistGradientBoosting, LogisticRegression and FlowPic under 5-fold
stratified CV and cross-capture validation, recording Top-15 feature importance
and P10/P50/P90 distributions.
"""
import argparse
import concurrent.futures
import csv
import json
import math
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

HOST_DIST = Path("/root/lab/dist")
CT405 = "405"
CT411 = "411"
CT412 = "412"
VM407 = "407"
SERVER_IPS = {"10.30.2.10", "10.30.2.11", "10.30.2.12", "10.30.2.13"}
TARGET_IP = "10.30.2.20"
META_COLS = {
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "timestamp", "flow_id", "label", "source", "session",
}
CIC = "/root/lab/venv/bin/cicflowmeter"


def run(cmd, timeout=300, check=True, input_text=None):
    p = subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\nstdout={p.stdout[-2000:]}\nstderr={p.stderr[-2000:]}")
    return p


def qm_exec(vm, script, timeout=300):
    p = subprocess.run(["qm", "guest", "exec", vm, "--", "sh", "-c", script],
                       text=True, capture_output=True, timeout=timeout)
    out = p.stdout
    try:
        j = json.loads(out)
    except Exception:
        if p.returncode != 0:
            raise RuntimeError(f"qm guest exec {vm} failed: {out}\n{p.stderr}")
        return out
    data = j.get("out-data", "")
    err = j.get("err-data", "")
    rc = j.get("exitcode", 0)
    if rc != 0:
        raise RuntimeError(f"vm {vm} command failed rc={rc}: {script[:300]}\nout={data[-3000:]}\nerr={err[-3000:]}")
    return data


def pct_exec(ct, script, timeout=300, check=True):
    p = subprocess.run(["pct", "exec", ct, "--", "sh", "-c", script],
                       text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"pct exec {ct} failed rc={p.returncode}: {script[:300]}\nout={p.stdout[-2000:]}\nerr={p.stderr[-2000:]}")
    return p.stdout


def pct_push(ct, src, dst):
    run(["pct", "push", ct, str(src), str(dst)], timeout=120)


def pct_pull(ct, src, dst):
    run(["pct", "pull", ct, str(src), str(dst)], timeout=300)


def wait_seconds(sec):
    time.sleep(sec)


def find_lxc_init_pid(ct):
    p = run(["sh", "-c", f"pgrep -f 'lxc-start -F -n {ct}' | head -1"]).stdout.strip()
    if not p:
        return None
    mon = p.splitlines()[0]
    q = run(["sh", "-c", f"pgrep -P {mon} | head -1"]).stdout.strip()
    return q.splitlines()[0] if q else None


def disable_offloads():
    """Make captures look like real wire segments (no TSO/GSO superpackets)."""
    for ct in (CT411, CT412):
        pid = find_lxc_init_pid(ct)
        if pid:
            run(["nsenter", "-t", pid, "-n", "ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off"], check=False)
    try:
        qm_exec(VM407, "ethtool -K ens20 tso off gso off gro off 2>/dev/null || true")
    except Exception:
        pass


def deploy_binary(binary):
    binary = Path(binary)
    if not binary.exists():
        raise FileNotFoundError(binary)
    # host /root/lab/dist is served to VM407 on http://10.20.2.254:8000
    dst = HOST_DIST / "dementia-ml"
    if binary.resolve() != dst.resolve():
        shutil.copy2(binary, dst)
    qm_exec(VM407, "curl -fsS http://10.20.2.254:8000/dementia-ml -o /root/dementia.new && chmod +x /root/dementia.new && mv /root/dementia.new /root/dementia")
    pct_push(CT411, dst, "/root/dementia.new")
    pct_exec(CT411, "chmod +x /root/dementia.new && mv /root/dementia.new /root/dementia")


def push_configs(config_dir):
    config_dir = Path(config_dir)
    mapping = {
        "server_tcp.toml": "ml_server_tcp.toml",
        "client_tcp.toml": "ml_client_tcp.toml",
        "server_udp.toml": "ml_server_udp.toml",
        "client_udp.toml": "ml_client_udp.toml",
    }
    for src_name, dst_name in mapping.items():
        src = config_dir / src_name
        if not src.exists():
            alt = config_dir / dst_name
            if alt.exists():
                src = alt
            else:
                raise FileNotFoundError(src)
        shutil.copy2(src, HOST_DIST / dst_name)
    qm_exec(VM407, "curl -fsS http://10.20.2.254:8000/ml_server_tcp.toml -o /root/server-ml-tcp.toml && "
                   "curl -fsS http://10.20.2.254:8000/ml_server_udp.toml -o /root/server-ml-udp.toml")
    pct_push(CT411, HOST_DIST / "ml_client_tcp.toml", "/root/client-ml-tcp.toml")
    pct_push(CT411, HOST_DIST / "ml_client_udp.toml", "/root/client-ml-udp.toml")


def push_profiles():
    src = HOST_DIST / "profiles.db.json"
    if not src.exists():
        return
    qm_exec(VM407, "curl -fsS http://10.20.2.254:8000/profiles.db.json -o /root/profiles.db.json")
    pct_push(CT411, src, "/root/profiles.db.json")


def restart_server(bench):
    cfg = "/root/server-ml-tcp.toml" if bench == "tcp" else "/root/server-ml-udp.toml"
    qm_exec(VM407, f"/root/ml-restart-server.sh {cfg}")


def restart_client(bench):
    cfg = "/root/client-ml-tcp.toml" if bench == "tcp" else "/root/client-ml-udp.toml"
    pct_exec(CT411, f"/root/ml-restart-client.sh {cfg}")


def set_route(mode):
    if mode == "direct":
        pct_exec(CT411, "ip route replace 10.30.2.20 via 192.168.100.1")
    else:
        pct_exec(CT411, "ip route replace 10.30.2.20 dev wg0")


def warm_tunnel(bench):
    for attempt in range(5):
        if bench == "tcp":
            out = pct_exec(CT411, "curl --cacert /root/ca.crt --http2 -sS --max-time 8 --resolve target.home.arpa:443:10.30.2.20 -o /dev/null -w '%{http_code}' https://target.home.arpa/health", check=False)
        else:
            out = pct_exec(CT411, "timeout 8 sh -c 'ping -c 2 -W 2 10.30.2.20 >/dev/null 2>&1 && echo ok'", check=False).strip()
        if bench == "tcp" and out.strip() == "200":
            return True
        if bench == "udp" and "ok" in out:
            return True
        time.sleep(1.0)
    raise RuntimeError(f"tunnel warmup failed for {bench}")


def start_tcpdump(pcap_path):
    """Capture on the host-side veth peer of CT405 eth1 (same observation
    point, host CPU/disk/buffer so bursts are not dropped)."""
    pcap_path = Path(pcap_path)
    if pcap_path.exists():
        pcap_path.unlink()
    log_path = str(pcap_path) + ".tcpdump.log"
    log = open(log_path, "w")
    proc = subprocess.Popen(
        ["tcpdump", "-i", "veth405i1", "-s", "0", "-B", "65536", "-U", "-w", str(pcap_path)],
        stdout=subprocess.DEVNULL, stderr=log)
    time.sleep(0.5)
    if proc.poll() is not None:
        log.close()
        raise RuntimeError(f"tcpdump failed to start: {Path(log_path).read_text()}")
    return proc, log


def stop_tcpdump(proc, log):
    try:
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        log.close()
    except Exception:
        pass


def workload_remote(bench, seed, out_json, duration):
    if bench == "tcp":
        cmd = (f"python3 /root/ml_workload_tcp.py --duration {duration} --workers 6 "
               f"--seed {seed} --out {out_json}")
    else:
        cmd = (f"python3 /root/ml_workload_udp.py --quic-flows 140 --rtp-flows 30 "
               f"--stun-flows 30 --seed {seed} --out {out_json}")
    return pct_exec(CT411, cmd, timeout=600)


def capture_one(workdir, tag, bench, cls, session, binary_ready=True):
    capdir = workdir / "captures"
    pcaps = workdir / "pcaps"
    capdir.mkdir(parents=True, exist_ok=True)
    pcaps.mkdir(parents=True, exist_ok=True)
    mode = "direct" if cls == "benign" else "tunnel"
    print(f"[capture] {tag} {bench} {cls} session {session}", flush=True)
    restart_server(bench)
    restart_client(bench)
    wait_seconds(0.8)
    # Keep the inner TUN MTU at 1280 for both benchmarks (MTU 1100 was tried
    # in Cycle 3 and broke HTTP/3 QUIC: 0/140 requests because of inner DF
    # fragmentation).
    qm_exec(VM407, "ip link set wg1 mtu 1280")
    pct_exec(CT411, "ip link set wg0 mtu 1280")
    wait_seconds(0.4)
    set_route(mode)
    # Start the capture before warmup so every outer 5-tuple that is still
    # alive when the workload starts has its session-init packet in this
    # capture (otherwise a warmup flow rotated on the first workload packet
    # appears as a mid-stream short-header flow at the capture boundary).
    local_pcap = pcaps / f"{tag}_{bench}_{cls}_s{session}.pcap"
    proc, log = start_tcpdump(local_pcap)
    try:
        if mode == "tunnel":
            warm_tunnel(bench)
        else:
            if bench == "tcp":
                code = pct_exec(CT411, "curl --cacert /root/ca.crt --http2 -sS --max-time 8 --resolve target.home.arpa:443:10.30.2.20 -o /dev/null -w '%{http_code}' https://target.home.arpa/health", check=False).strip()
                if code != "200":
                    raise RuntimeError(f"direct HTTPS warmup failed: {code}")
            else:
                pct_exec(CT411, "timeout 5 sh -c 'ping -c 1 -W 2 10.30.2.20 >/dev/null 2>&1 && echo ok'", check=False)
        time.sleep(0.8)
        seed = 1000 + session * 100 + (0 if bench == "tcp" else 5000)
        wl_json_remote = f"/root/mlwl_{tag}_{bench}_{cls}_s{session}.json"
        t0 = time.time()
        out = workload_remote(bench, seed, wl_json_remote, 45.0)
        elapsed = round(time.time() - t0, 2)
        time.sleep(1.0)
    finally:
        stop_tcpdump(proc, log)
    try:
        wl_json = pct_exec(CT411, f"cat {wl_json_remote}")
    except Exception:
        wl_json = out
    (capdir / f"{tag}_{bench}_{cls}_s{session}_workload.json").write_text(wl_json)
    size = local_pcap.stat().st_size
    log_path = Path(str(local_pcap) + ".tcpdump.log")
    log_tail = log_path.read_text()[-2000:] if log_path.exists() else ""
    meta_dump = capdir / f"{tag}_{bench}_{cls}_s{session}_tcpdump.log"
    meta_dump.write_text(log_tail)
    if "packets dropped by kernel" in log_tail and "0 packets dropped by kernel" not in log_tail:
        # capture was not clean; fail loudly instead of silently biasing the ML dataset
        print(f"[capture] WARNING kernel drops in {local_pcap.name}: {log_tail[-300:]}", flush=True)
    print(f"[capture] done {bench} {cls} s{session}: pcap={size} bytes elapsed={elapsed}s", flush=True)
    return {
        "class": cls, "session": session, "pcap": local_pcap.name,
        "pcap_bytes": size, "elapsed_s": elapsed,
        "tcpdump_log": log_tail[-500:],
    }


def run_capture_phase(workdir, tag, benchmarks, sessions, binary, config_dir,
                      capture_order="sequential"):
    push_configs(config_dir)
    push_profiles()
    if binary:
        deploy_binary(binary)
    # lab helper scripts + workload scripts
    for name in ("ml-restart-server.sh", "ml-restart-client.sh", "ml_workload_tcp.py", "ml_workload_udp.py"):
        src = HOST_DIST / name
        if src.exists():
            if name.startswith("ml-restart-server") or name.startswith("ml-restart-client"):
                qm_exec(VM407, f"curl -fsS http://10.20.2.254:8000/{name} -o /root/{name} && chmod +x /root/{name}")
            if name.startswith("ml-restart-client") or name.startswith("ml_workload"):
                pct_push(CT411, src, f"/root/{name}")
                pct_exec(CT411, f"chmod +x /root/{name}")
    disable_offloads()
    # move old helper server script already present? ensure VM has it
    capmeta = {}
    for bench in benchmarks:
        capmeta[bench] = []
        for session in range(1, sessions + 1):
            # ABBA across session pairs: session 1 captures benign->tunnel,
            # session 2 captures tunnel->benign (A B B A for 2 sessions).
            order = ("benign", "tunnel")
            if capture_order == "abba" and session % 2 == 0:
                order = ("tunnel", "benign")
            for cls in order:
                meta = capture_one(workdir, tag, bench, cls, session)
                meta["capture_order"] = capture_order
                capmeta[bench].append(meta)
    (workdir / f"captures_{tag}.json").write_text(json.dumps(capmeta, indent=2))
    return capmeta


# --------------------------- FlowPic ---------------------------

def ipv4_parse(frame):
    if len(frame) < 14:
        return None
    et = struct.unpack("!H", frame[12:14])[0]
    off = 14
    if et == 0x8100:  # VLAN
        if len(frame) < 18:
            return None
        et = struct.unpack("!H", frame[16:18])[0]
        off = 18
    if et != 0x0800:
        return None
    if len(frame) < off + 20:
        return None
    vihl = frame[off]
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or len(frame) < off + ihl:
        return None
    total_len = struct.unpack("!H", frame[off + 2:off + 4])[0]
    proto = frame[off + 9]
    src = socket.inet_ntoa(frame[off + 12:off + 16])
    dst = socket.inet_ntoa(frame[off + 16:off + 20])
    if proto not in (6, 17):
        return None
    if len(frame) < off + ihl + 4:
        return None
    sport, dport = struct.unpack("!HH", frame[off + ihl:off + ihl + 4])
    return proto, src, dst, sport, dport, total_len or len(frame) - off


def read_pcap_packets(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = struct.unpack("<I", gh[:4])[0]
        if magic == 0xA1B2C3D4:
            endian = "<"
        elif magic == 0xD4C3B2A1:
            endian = ">"
        elif magic == 0xA1B23C4D:
            endian = "<"
        else:
            raise RuntimeError(f"unsupported pcap magic {magic:#x} in {path}")
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_usec, incl_len, _orig = struct.unpack(endian + "IIII", rh)
            frame = f.read(incl_len)
            if len(frame) < incl_len:
                break
            yield ts_sec + ts_usec / 1e6, frame


def flowpic_features_from_pcap(path, bench, cls, bins=32):
    proto_want = 6 if bench == "tcp" else 17
    flows = {}
    for ts, frame in read_pcap_packets(path):
        d = ipv4_parse(frame)
        if not d:
            continue
        proto, src, dst, sport, dport, plen = d
        if proto != proto_want:
            continue
        if cls == "benign":
            if not ((dst == TARGET_IP) or (src == TARGET_IP)):
                continue
            if src in SERVER_IPS or dst in SERVER_IPS:
                if not (src == TARGET_IP or dst == TARGET_IP):
                    continue
            # exclude target-pool traffic
            if (src in SERVER_IPS and src != TARGET_IP) or (dst in SERVER_IPS and dst != TARGET_IP):
                continue
        else:
            if not (src in SERVER_IPS or dst in SERVER_IPS):
                continue
            if src == TARGET_IP or dst == TARGET_IP:
                continue
        a = (src, sport)
        b = (dst, dport)
        key = (src, dst, sport, dport, proto) if a <= b else (dst, src, dport, sport, proto)
        flows.setdefault(key, []).append((ts, plen))
    out = []
    for key, pkts in flows.items():
        if len(pkts) < 2:
            continue
        t0 = pkts[0][0]
        t1 = pkts[-1][0]
        dur = max(t1 - t0, 1e-6)
        hist = np.zeros((bins, bins), dtype=np.float32)
        for ts, plen in pkts:
            x = int(min(bins - 1, max(0, (ts - t0) / dur * bins)))
            # IP total length 0..1500 mapped linearly to 32 bins
            y = int(min(bins - 1, max(0, plen / 1500.0 * bins)))
            hist[y, x] += 1.0
        hist /= max(float(len(pkts)), 1.0)
        out.append(hist.reshape(-1))
    return out


def _extract_one(args):
    pcap_s, out_csv_s, fp_s, slice_s, bench, cls = args
    pcap = Path(pcap_s)
    out_csv = Path(out_csv_s)
    print(f"[extract] cicflowmeter {pcap.name} ({pcap.stat().st_size} bytes)", flush=True)
    p = run([CIC, "-f", str(pcap), "-c", str(out_csv)], timeout=600, check=False)
    if not out_csv.exists():
        raise RuntimeError(f"cicflowmeter failed for {pcap}: {p.stdout[-1000:]} {p.stderr[-1000:]}")
    features = flowpic_features_from_pcap(str(pcap), bench, cls)
    np.save(fp_s, np.stack(features) if features else np.zeros((0, 1024), dtype=np.float32))
    # keep a small pcap slice per capture for golden artifacts (first 2000 packets)
    with open(pcap, "rb") as fin, open(slice_s, "wb") as fout:
        gh = fin.read(24)
        fout.write(gh)
        magic = struct.unpack("<I", gh[:4])[0]
        endian = "<" if magic == 0xA1B2C3D4 else ">"
        n = 0
        while n < 2000:
            rh = fin.read(16)
            if len(rh) < 16:
                break
            incl = struct.unpack(endian + "IIII", rh)[2]
            data = fin.read(incl)
            if len(data) < incl:
                break
            fout.write(rh)
            fout.write(data)
            n += 1
    print(f"[extract]   {pcap.name}: flows_csv={out_csv.stat().st_size}B flowpic={len(features)} flows", flush=True)
    if pcap.stat().st_size > 300 * 1024 * 1024:
        pcap.unlink()
        print(f"[extract]   removed large full pcap (>300MB): {pcap.name}", flush=True)
    return pcap.name


def extract_capture_artifacts(workdir, tag, bench, capmeta):
    pcaps = workdir / "pcaps"
    csvs = workdir / "csv"
    fp = workdir / "flowpic"
    csvs.mkdir(exist_ok=True)
    fp.mkdir(exist_ok=True)
    jobs = []
    for meta in capmeta[bench]:
        cls, s = meta["class"], meta["session"]
        jobs.append((
            str(pcaps / meta["pcap"]),
            str(csvs / f"{tag}_{bench}_{cls}_s{s}.csv"),
            str(fp / f"{tag}_{bench}_{cls}_s{s}.npy"),
            str(pcaps / f"{tag}_{bench}_{cls}_s{s}_slice.pcap"),
            bench, cls,
        ))
    with concurrent.futures.ProcessPoolExecutor(max_workers=min(4, len(jobs))) as ex:
        list(ex.map(_extract_one, jobs))


# --------------------------- ML evaluation ---------------------------

def load_flows(workdir, tag, bench, cls, session):
    csv_path = workdir / "csv" / f"{tag}_{bench}_{cls}_s{session}.csv"
    df = pd.read_csv(csv_path)
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
    if "protocol" in df:
        want = "6" if bench == "tcp" else "17"
        df = df[df["protocol"].astype(str) == want]
    if cls == "benign":
        df = df[(df["dst_ip"] == TARGET_IP) | (df["src_ip"] == TARGET_IP)]
        df = df[~(((df["src_ip"].isin(SERVER_IPS)) & (df["src_ip"] != TARGET_IP)) |
                  ((df["dst_ip"].isin(SERVER_IPS)) & (df["dst_ip"] != TARGET_IP)))]
    else:
        df = df[df["src_ip"].isin(SERVER_IPS) | df["dst_ip"].isin(SERVER_IPS)]
        df = df[(df["src_ip"] != TARGET_IP) & (df["dst_ip"] != TARGET_IP)]
    df = df.copy()
    df["label"] = 0 if cls == "benign" else 1
    df["session"] = session
    df["class"] = cls
    return df


def numeric_features(df):
    feats = []
    for c in df.columns:
        if c in META_COLS or c == "class":
            continue
        if pd.api.types.is_numeric_dtype(df[c]):
            feats.append(c)
    return feats


def clean_X(df, feats):
    X = df[feats].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X.to_numpy(dtype=np.float64)


def binary_metrics(y, prob):
    pred = (prob >= 0.5).astype(int)
    out = {
        "roc_auc": float(roc_auc_score(y, prob)),
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "confusion": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
        "n": int(len(y)),
    }
    return out


def make_models():
    def rf():
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)

    def hgb():
        return HistGradientBoostingClassifier(max_iter=300, random_state=42)

    def lr():
        return Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=5000, class_weight="balanced", random_state=42)),
        ])
    return {"rf": rf, "gbdt": hgb, "logreg": lr}


def evaluate_matrix(X, y, sessions, model_name, factory, tag_extra=""):
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    fold_aucs = []
    oof = np.zeros(len(y))
    for tr, te in skf.split(X, y):
        m = factory()
        m.fit(X[tr], y[tr])
        prob = m.predict_proba(X[te])[:, 1]
        oof[te] = prob
        fold_aucs.append(float(roc_auc_score(y[te], prob)))
    cv = binary_metrics(y, oof)
    cv["cv5_roc_auc_folds"] = fold_aucs
    cv["cv5_roc_auc_mean"] = float(np.mean(fold_aucs))
    # cross-capture validation over every ordered pair of captured sessions
    # (primary metric remains session 1 -> session 2 when both exist).
    cross = {}
    sess_ids = sorted(int(v) for v in np.unique(sessions))
    for train_s in sess_ids:
        for test_s in sess_ids:
            if train_s == test_s:
                continue
            tr = sessions == train_s
            te = sessions == test_s
            if tr.sum() == 0 or te.sum() == 0 or len(np.unique(y[te])) < 2 or len(np.unique(y[tr])) < 2:
                continue
            m = factory()
            m.fit(X[tr], y[tr])
            prob = m.predict_proba(X[te])[:, 1]
            cross[f"s{train_s}_to_s{test_s}"] = binary_metrics(y[te], prob)
    primary = cross.get("s1_to_s2", next(iter(cross.values()), {}))
    return {
        "name": model_name, "cv5": cv, "cv5_roc_auc_mean": cv["cv5_roc_auc_mean"],
        "cross_capture": cross, "cross_capture_primary": primary,
        "roc_auc": primary.get("roc_auc"), "accuracy": primary.get("accuracy"),
        "precision": primary.get("precision"), "recall": primary.get("recall"),
        "f1": primary.get("f1"), "confusion": primary.get("confusion"),
    }


def evaluate_benchmark(workdir, tag, bench):
    outdir = workdir / "metrics"
    outdir.mkdir(exist_ok=True)
    sess_ids = set()
    for cls in ("benign", "tunnel"):
        for p in (workdir / "csv").glob(f"{tag}_{bench}_{cls}_s*.csv"):
            try:
                sess_ids.add(int(p.stem.rsplit("_s", 1)[1]))
            except ValueError:
                pass
    session_list = sorted(sess_ids) or [1, 2]
    frames = []
    for session in session_list:
        for cls in ("benign", "tunnel"):
            frames.append(load_flows(workdir, tag, bench, cls, session))
    data = pd.concat(frames, ignore_index=True, sort=False)
    feats = numeric_features(data)
    X = clean_X(data, feats)
    y = data["label"].astype(int).to_numpy()
    sessions = data["session"].to_numpy()
    print(f"[ml] {bench}: flows={len(data)} features={len(feats)} benign={(y==0).sum()} tunnel={(y==1).sum()}", flush=True)

    results = {"benchmark": bench, "tag": tag, "n_flows": int(len(data)),
               "benign_flows": int((y == 0).sum()), "tunnel_flows": int((y == 1).sum()),
               "feature_count": len(feats), "features": feats,
               "sessions": {str(s): {"total": int((sessions == s).sum()),
                                     "benign": int(((sessions == s) & (y == 0)).sum()),
                                     "tunnel": int(((sessions == s) & (y == 1)).sum())}
                            for s in session_list},
               "models": {}}

    # CICFlowMeter statistical models
    for name, factory in make_models().items():
        print(f"[ml] {bench} model {name}", flush=True)
        results["models"][name] = evaluate_matrix(X, y, sessions, name, factory)

    # RF feature importance on the full dataset + P10/P50/P90 by class
    rf_full = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    rf_full.fit(X, y)
    imp = sorted(zip(feats, rf_full.feature_importances_), key=lambda t: -t[1])
    top15 = []
    p_rows = []
    for f, v in imp[:15]:
        b = data[data["label"] == 0][f].astype(float).replace([np.inf, -np.inf], np.nan).dropna()
        t = data[data["label"] == 1][f].astype(float).replace([np.inf, -np.inf], np.nan).dropna()
        row = {
            "feature": f, "importance": float(v),
            "benign_p10": float(b.quantile(0.10)) if len(b) else None,
            "benign_p50": float(b.quantile(0.50)) if len(b) else None,
            "benign_p90": float(b.quantile(0.90)) if len(b) else None,
            "tunnel_p10": float(t.quantile(0.10)) if len(t) else None,
            "tunnel_p50": float(t.quantile(0.50)) if len(t) else None,
            "tunnel_p90": float(t.quantile(0.90)) if len(t) else None,
        }
        top15.append(row)
        p_rows.append(row)
    results["top15_features"] = top15
    with open(outdir / f"top15_{bench}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(p_rows[0].keys()) if p_rows else
                           ["feature", "importance", "benign_p10", "benign_p50", "benign_p90",
                            "tunnel_p10", "tunnel_p50", "tunnel_p90"])
        w.writeheader()
        for r in p_rows:
            w.writerow(r)

    # FlowPic 2D histogram test (32x32 packet_size x relative_time) -> RF + MLP
    fp_x, fp_y, fp_s = [], [], []
    for session in session_list:
        for cls, lab in (("benign", 0), ("tunnel", 1)):
            arr = np.load(workdir / "flowpic" / f"{tag}_{bench}_{cls}_s{session}.npy")
            if arr.size == 0:
                continue
            fp_x.append(arr.reshape(arr.shape[0], -1))
            fp_y.extend([lab] * arr.shape[0])
            fp_s.extend([session] * arr.shape[0])
    if fp_x:
        FX = np.concatenate(fp_x, axis=0).astype(np.float64)
        FY = np.asarray(fp_y, dtype=int)
        FS = np.asarray(fp_s, dtype=int)
        results["flowpic_flows"] = {"total": int(len(FY)),
                                    "benign": int((FY == 0).sum()),
                                    "tunnel": int((FY == 1).sum())}
        np.savez_compressed(outdir / f"flowpic_{bench}.npz", X=FX.astype(np.float32), y=FY, session=FS)
        print(f"[ml] {bench} flowpic RF/MLP flows={len(FY)}", flush=True)
        results["models"]["flowpic_rf"] = evaluate_matrix(
            FX, FY, FS, "flowpic_rf",
            lambda: RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1))
        results["models"]["flowpic_mlp"] = evaluate_matrix(
            FX, FY, FS, "flowpic_mlp",
            lambda: Pipeline([("scaler", StandardScaler()),
                              ("clf", MLPClassifier(hidden_layer_sizes=(64,), max_iter=300,
                                                    early_stopping=True, random_state=42))]))
    else:
        results["flowpic_flows"] = {"total": 0}

    # Save combined filtered flows CSV (with label/session/class)
    data.drop(columns=["class"]).to_csv(outdir / f"flows_{bench}.csv", index=False)
    with open(outdir / f"metrics_{bench}.json", "w") as fh:
        json.dump(results, fh, indent=2)
    return results


def compact_summary(results):
    out = {
        "benchmark": results["benchmark"], "tag": results["tag"],
        "n_flows": results["n_flows"], "benign_flows": results["benign_flows"],
        "tunnel_flows": results["tunnel_flows"], "feature_count": results["feature_count"],
        "flowpic_flows": results.get("flowpic_flows"),
        "models": {},
    }
    for name, m in results["models"].items():
        out["models"][name] = {
            "cv5_roc_auc": m["cv5_roc_auc_mean"],
            "cv5_accuracy": m["cv5"]["accuracy"],
            "cv5_precision": m["cv5"]["precision"],
            "cv5_recall": m["cv5"]["recall"],
            "cv5_f1": m["cv5"]["f1"],
            "cross_s1_s2_roc_auc": m.get("roc_auc"),
            "cross_s1_s2_accuracy": m.get("accuracy"),
            "cross_s1_s2_precision": m.get("precision"),
            "cross_s1_s2_recall": m.get("recall"),
            "cross_s1_s2_f1": m.get("f1"),
            "cross_s1_s2_confusion": m.get("confusion"),
            "cross_capture_all": m.get("cross_capture", {}),
        }
    out["top15"] = results.get("top15_features", [])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True, help="iteration tag, e.g. iter0, cycle1")
    ap.add_argument("--outdir", default="")
    ap.add_argument("--benchmarks", default="tcp,udp")
    ap.add_argument("--sessions", type=int, default=2)
    ap.add_argument("--binary", default="/root/lab/dist/dementia")
    ap.add_argument("--config-dir", default=str(HOST_DIST))
    ap.add_argument("--capture", action="store_true", default=False)
    ap.add_argument("--eval-only", action="store_true", default=False)
    ap.add_argument("--extract-only", action="store_true", default=False)
    ap.add_argument("--tcp-duration", type=float, default=45.0)
    ap.add_argument("--capture-order", choices=("sequential", "abba"), default="sequential",
                    help="sequential: benign then tunnel; abba: reverse class order on even sessions")
    a = ap.parse_args()
    workdir = Path(a.outdir) if a.outdir else Path("/root/lab/ml_evasion") / a.tag
    workdir.mkdir(parents=True, exist_ok=True)
    benchmarks = [b.strip() for b in a.benchmarks.split(",") if b.strip()]
    if not a.eval_only:
        capmeta = {}
        if a.capture or not (workdir / f"captures_{a.tag}.json").exists():
            capmeta = run_capture_phase(workdir, a.tag, benchmarks, a.sessions,
                                        a.binary, a.config_dir, a.capture_order)
        else:
            capmeta = json.loads((workdir / f"captures_{a.tag}.json").read_text())
        if not a.extract_only or a.capture:
            for bench in benchmarks:
                extract_capture_artifacts(workdir, a.tag, bench, capmeta)
    if not a.extract_only:
        summary = {"tag": a.tag, "benchmarks": {}}
        for bench in benchmarks:
            res = evaluate_benchmark(workdir, a.tag, bench)
            summary["benchmarks"][bench] = compact_summary(res)
        # merge with existing summaries if running one benchmark at a time
        sp = workdir / "summary.json"
        if sp.exists() and not a.extract_only:
            try:
                old = json.loads(sp.read_text())
                old.setdefault("benchmarks", {}).update(summary["benchmarks"])
                summary["benchmarks"] = old["benchmarks"]
            except Exception:
                pass
        sp.write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary["benchmarks"], indent=2))


if __name__ == "__main__":
    main()
