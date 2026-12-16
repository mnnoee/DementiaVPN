#!/usr/bin/env python3
"""Evaluate Paranoid-constant-profile UDP tunnel vs real 20-ms VoIP/RTP calls.

Inputs are pcaps captured at the lab observation point:
  * benign_*.pcap  : direct 20 ms RTP calls (G.711 u-law, 172-byte UDP payload)
  * paranoid_*.pcap: the same calls through the Paranoid UDP tunnel (172 B/20 ms)

Extracts CICFlowMeter tabular features and 32x32 FlowPic images, filters flows
by duration, trains the standard ML stack and reports CV/cross metrics,
low-FPR operating points and feature distributions.
"""
import argparse
import csv
import json
import math
import socket
import struct
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

TARGET_IP = "10.30.2.20"
SERVER_IPS = {"10.30.2.10", "10.30.2.11", "10.30.2.12", "10.30.2.13"}
META_COLS = {
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "timestamp", "flow_id", "label", "source", "session", "class",
}
CIC = "/root/lab/venv/bin/cicflowmeter"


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


def ipv4_parse(frame):
    if len(frame) < 14:
        return None
    et = struct.unpack("!H", frame[12:14])[0]
    off = 14
    if et == 0x8100:
        if len(frame) < 18:
            return None
        et = struct.unpack("!H", frame[16:18])[0]
        off = 18
    if et != 0x0800 or len(frame) < off + 20:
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


def flow_matches(cls, proto, src, dst, sport, dport):
    if proto != 17:
        return False
    if cls == "benign":
        return ((dst == TARGET_IP and dport == 5050) or
                (src == TARGET_IP and sport == 5050))
    return ((src in SERVER_IPS or dst in SERVER_IPS) and
            (sport == 443 or dport == 443))


def flowpic_features(path, cls, min_dur, max_dur, bins=32):
    flows = {}
    for ts, frame in read_pcap_packets(path):
        d = ipv4_parse(frame)
        if not d:
            continue
        proto, src, dst, sport, dport, plen = d
        if not flow_matches(cls, proto, src, dst, sport, dport):
            continue
        a = (src, sport)
        b = (dst, dport)
        key = (src, dst, sport, dport, proto) if a <= b else (dst, src, dport, sport, proto)
        flows.setdefault(key, []).append((ts, plen))
    out, kept_meta = [], []
    for key, pkts in flows.items():
        if len(pkts) < 2:
            continue
        t0, t1 = pkts[0][0], pkts[-1][0]
        dur = max(t1 - t0, 1e-6)
        if not (min_dur <= dur <= max_dur):
            continue
        hist = np.zeros((bins, bins), dtype=np.float32)
        for ts, plen in pkts:
            x = int(min(bins - 1, max(0, (ts - t0) / dur * bins)))
            y = int(min(bins - 1, max(0, plen / 1500.0 * bins)))
            hist[y, x] += 1.0
        hist /= max(float(len(pkts)), 1.0)
        out.append(hist.reshape(-1))
        kept_meta.append({"key": list(key), "n_pkts": len(pkts), "dur": dur})
    return out, kept_meta


def ppv(tpr, fpr, prevalence=0.01):
    den = tpr * prevalence + fpr * (1.0 - prevalence)
    return (tpr * prevalence / den) if den > 0 else 0.0


def low_fpr(y, prob, budget):
    y = np.asarray(y, int)
    prob = np.asarray(prob, float)
    nb = int((y == 0).sum())
    nt = int((y == 1).sum())
    if nb == 0 or nt == 0:
        return None
    order = np.argsort(-prob, kind="mergesort")
    ys = y[order]
    fp = tp = 0
    best_tpr = 0.0
    best_fp = 0
    i = 0
    while i < len(prob):
        score = prob[order[i]]
        j = i
        while j < len(prob) and prob[order[j]] == score:
            if ys[j] == 0:
                fp += 1
            else:
                tp += 1
            j += 1
        fpr = fp / nb
        if fpr <= budget + 1e-12:
            tpr = tp / nt
            if tpr > best_tpr or (abs(tpr - best_tpr) < 1e-12 and fp < best_fp):
                best_tpr, best_fp = tpr, fp
        else:
            break
        i = j
    return {"fpr_budget": budget, "fp": best_fp, "empirical_fpr": best_fp / nb,
            "tpr": best_tpr, "ppv_at_1pct": ppv(best_tpr, best_fp / nb)}


def make_model(name):
    if name == "rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "gbdt":
        return HistGradientBoostingClassifier(max_iter=300, random_state=42)
    if name == "logreg":
        return Pipeline([("scaler", StandardScaler()),
                         ("clf", LogisticRegression(max_iter=5000, class_weight="balanced", random_state=42))])
    if name == "flowpic_rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "flowpic_mlp":
        return Pipeline([("scaler", StandardScaler()),
                         ("clf", MLPClassifier(hidden_layer_sizes=(64,), max_iter=400,
                                               early_stopping=True, random_state=42))])
    raise ValueError(name)


def clean_X(df, feats):
    X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X.to_numpy(dtype=np.float64)


def evaluate(X, y, sessions, model_name):
    out = {}
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof = np.zeros(len(y))
    for tr, te in skf.split(X, y):
        m = make_model(model_name)
        m.fit(X[tr], y[tr])
        oof[te] = m.predict_proba(X[te])[:, 1]
    pred = (oof >= 0.5).astype(int)
    out["cv5"] = {
        "roc_auc": float(roc_auc_score(y, oof)),
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "confusion": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
        "low_fpr": [low_fpr(y, oof, b) for b in (0.0, 0.001, 0.005, 0.01, 0.05)],
    }
    # cross session 1 -> 2
    tr, te = sessions == 1, sessions == 2
    if tr.any() and te.any():
        m = make_model(model_name)
        m.fit(X[tr], y[tr])
        prob = m.predict_proba(X[te])[:, 1]
        pred = (prob >= 0.5).astype(int)
        out["cross_s1_s2"] = {
            "roc_auc": float(roc_auc_score(y[te], prob)),
            "accuracy": float(accuracy_score(y[te], pred)),
            "precision": float(precision_score(y[te], pred, zero_division=0)),
            "recall": float(recall_score(y[te], pred, zero_division=0)),
            "f1": float(f1_score(y[te], pred, zero_division=0)),
            "confusion": confusion_matrix(y[te], pred, labels=[0, 1]).tolist(),
            "low_fpr": [low_fpr(y[te], prob, b) for b in (0.0, 0.005, 0.01, 0.05)],
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap-dir", default="/root/lab/voip_exp")
    ap.add_argument("--benign", default="benign_s1.pcap,benign_s2.pcap")
    ap.add_argument("--tunnel", default="paranoid_s1.pcap,paranoid_s2.pcap")
    ap.add_argument("--outdir", default="/root/lab/voip_exp/eval")
    ap.add_argument("--min-duration", type=float, default=4.5)
    ap.add_argument("--max-duration", type=float, default=5.5)
    a = ap.parse_args()
    pdir = Path(a.pcap_dir)
    outdir = Path(a.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    labels = []
    for p in a.benign.split(","):
        labels.append((pdir / p.strip(), "benign", 1 + len([x for x in labels if x[1] == "benign"])))
    for p in a.tunnel.split(","):
        labels.append((pdir / p.strip(), "tunnel", 1 + len([x for x in labels if x[1] == "tunnel"])))

    tabs, fps = [], []
    for pcap, cls, sess in labels:
        csv_path = outdir / f"{pcap.stem}.csv"
        if not csv_path.exists():
            subprocess.run([CIC, "-f", str(pcap), "-c", str(csv_path)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        df = pd.read_csv(csv_path)
        df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
        keep = []
        for _, row in df.iterrows():
            proto = int(row.get("protocol", 0))
            if not flow_matches(cls, proto, str(row.get("src_ip")), str(row.get("dst_ip")),
                                int(row.get("src_port", 0)), int(row.get("dst_port", 0))):
                continue
            dur = float(row.get("flow_duration", 0))
            if a.min_duration <= dur <= a.max_duration:
                keep.append(row)
        if keep:
            fdf = pd.DataFrame(keep).copy()
            fdf["label"] = 0 if cls == "benign" else 1
            fdf["session"] = sess
            fdf["class"] = cls
            fdf["capture"] = pcap.name
            tabs.append(fdf)
        fp, meta = flowpic_features(str(pcap), cls, a.min_duration, a.max_duration)
        print(f"[{pcap.name}] tab_flows={len(keep)} flowpic_flows={len(fp)}")
        for h in fp:
            fps.append((h, 0 if cls == "benign" else 1, sess, cls, pcap.name))

    df = pd.concat(tabs, ignore_index=True)
    feats = [c for c in df.columns if c not in META_COLS and pd.api.types.is_numeric_dtype(df[c])]
    # Drop columns with only one unique value across this experiment (e.g. TCP flags all zero).
    varying = [c for c in feats if df[c].nunique(dropna=False) > 1]
    print(f"tabular flows={len(df)} benign={int((df.label==0).sum())} tunnel={int((df.label==1).sum())} feats={len(feats)} varying={len(varying)}")
    X = clean_X(df, varying)
    y = df["label"].astype(int).to_numpy()
    sessions = df["session"].to_numpy()
    results = {"features": varying, "flow_counts": {"tabular": int(len(df)),
                                                     "benign": int((y == 0).sum()),
                                                     "tunnel": int((y == 1).sum())},
               "tabular_models": {}, "flowpic_models": {},
               "flowpic_flows": {"total": len(fps),
                                 "benign": sum(1 for x in fps if x[1] == 0),
                                 "tunnel": sum(1 for x in fps if x[1] == 1)}}
    for model in ("rf", "gbdt", "logreg"):
        print("train tabular", model, flush=True)
        results["tabular_models"][model] = evaluate(X, y, sessions, model)
    for model in ("flowpic_rf", "flowpic_mlp"):
        if len(fps) >= 10:
            Xf = np.stack([x[0] for x in fps])
            yf = np.array([x[1] for x in fps], dtype=int)
            sf = np.array([x[2] for x in fps], dtype=int)
            print("train flowpic", model, Xf.shape, flush=True)
            results["flowpic_models"][model] = evaluate(Xf, yf, sf, model)

    # Feature medians and top univariate AUC deviations (explainability).
    medians = {}
    for f in feats:
        b = df[df.label == 0][f].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy()
        t = df[df.label == 1][f].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy()
        if b.std() == 0 and t.std() == 0:
            auc = 0.5
        else:
            try:
                auc = float(roc_auc_score(y, df[f].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy()))
            except Exception:
                auc = 0.5
        medians[f] = {"benign_median": float(np.median(b)), "tunnel_median": float(np.median(t)),
                      "benign_mean": float(np.mean(b)), "tunnel_mean": float(np.mean(t)),
                      "univariate_auc": auc, "dev": abs(auc - 0.5)}
    results["feature_stats"] = medians
    top = sorted(medians.items(), key=lambda kv: kv[1]["dev"], reverse=True)[:20]
    results["top_univariate"] = [{"feature": k, **v} for k, v in top]
    with open(outdir / "summary.json", "w") as f:
        json.dump(results, f, indent=2)
    df.to_csv(outdir / "flows_all.csv", index=False)
    print("RESULTS")
    for kind in ("tabular_models", "flowpic_models"):
        for m, r in results[kind].items():
            cv = r["cv5"]
            cr = r.get("cross_s1_s2", {})
            print(f"  {kind[:7]:7s} {m:11s} CV AUC={cv['roc_auc']:.4f} Acc={cv['accuracy']:.4f} "
                  f"F1={cv['f1']:.4f} | cross AUC={cr.get('roc_auc', float('nan')):.4f} "
                  f"Acc={cr.get('accuracy', float('nan')):.4f} F1={cr.get('f1', float('nan')):.4f}")
    print("TOP_UNIVARIATE")
    for item in results["top_univariate"]:
        print(f"  {item['feature']:24s} AUC={item['univariate_auc']:.4f} "
              f"benign_med={item['benign_median']:.6g} tunnel_med={item['tunnel_median']:.6g}")


if __name__ == "__main__":
    main()
