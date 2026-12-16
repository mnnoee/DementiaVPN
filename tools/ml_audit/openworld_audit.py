#!/usr/bin/env python3
"""Open-world risk audit for the DementiaVPN ML benchmarks.

Uses the existing Cycle 3 / final13 flow CSVs and leave-one-session-out
predictions to report:
  * operating points at low false-positive rates (FPR <= 0.1% / 0.2% / 1%),
  * expected PPV under low VPN base rates (1% / 5% / 10% / 50%),
  * benign diversity / closed-world homogeneity diagnostics.

All inputs live under temp/golden and are optional; missing files are skipped.
Results are written to temp/golden/ml_diagnostics/openworld_*.json.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[2]
CYCLE3 = ROOT / "temp/golden/ml_evasion/cycle3/metrics"
DIAG = ROOT / "temp/golden/ml_diagnostics"

MODELS = ["rf", "gbdt", "logreg", "flowpic_rf", "flowpic_mlp"]
TAGS = ["cycle3", "final13"]
PREVALENCES = [0.01, 0.05, 0.10, 0.50]
FPR_BUDGETS = [0.0, 0.001, 0.002, 0.005, 0.01]


def ppv(tpr, fpr, prevalence):
    den = tpr * prevalence + fpr * (1.0 - prevalence)
    return (tpr * prevalence / den) if den > 0 else 0.0


def tpr_at_fpr(y, prob, budget):
    """Max TPR achievable with FPR <= budget (empirical ROC sweep)."""
    y = np.asarray(y, dtype=int)
    prob = np.asarray(prob, dtype=float)
    nb = int((y == 0).sum())
    nt = int((y == 1).sum())
    if nb == 0 or nt == 0:
        return None
    order = np.argsort(-prob, kind="mergesort")
    y_sorted = y[order]
    # threshold just below a distinct probability value includes all ties;
    # sweep distinct scores in descending order.
    best_tpr = 0.0
    best_fp = 0
    fp = tp = 0
    i = 0
    while i < len(prob):
        score = prob[order[i]]
        j = i
        while j < len(prob) and prob[order[j]] == score:
            if y_sorted[j] == 0:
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
    return {
        "fpr_budget": budget,
        "empirical_fpr": best_fp / nb,
        "fp": best_fp,
        "tp": int(round(best_tpr * nt)),
        "tpr": best_tpr,
        "ppv_by_prevalence": {
            f"{int(p * 100)}pct": ppv(best_tpr, best_fp / nb, p) for p in PREVALENCES
        },
    }


def load_predictions(tag):
    out = {}
    for model in MODELS:
        for prefix in ("loso_predictions", "cross_s1_s2_predictions"):
            path = DIAG / f"{prefix}_{tag}_{model}.csv"
            if path.exists():
                df = pd.read_csv(path)
                if "label" in df and "prob" in df:
                    out[model] = (prefix, df["label"].astype(int).to_numpy(),
                                  df["prob"].astype(float).to_numpy())
                    break
    return out


def diversity_stats(path, label):
    df = pd.read_csv(path)
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
    b = df[df["label"] == label]
    if b.empty:
        return {}
    stats = {
        "flows": int(len(b)),
        "distinct_dst_ip": int(b["dst_ip"].nunique()) if "dst_ip" in b else None,
        "distinct_dst_port": int(b["dst_port"].nunique()) if "dst_port" in b else None,
        "distinct_protocol": int(b["protocol"].nunique()) if "protocol" in b else None,
        "top_dst_ports": {str(k): int(v) for k, v in
                          b["dst_port"].value_counts().head(8).items()} if "dst_port" in b else {},
        "top_dst_ips": {str(k): int(v) for k, v in
                        b["dst_ip"].value_counts().head(8).items()} if "dst_ip" in b else {},
    }
    for col in ("tot_fwd_pkts", "tot_bwd_pkts", "flow_duration",
                "flow_pkts_s", "pkt_len_max", "pkt_len_mean"):
        if col in b:
            q = b[col].quantile([0.05, 0.25, 0.5, 0.75, 0.95])
            stats[col] = {f"p{int(k * 100):02d}": float(v) for k, v in q.items()}
    if "tot_fwd_pkts" in b:
        modes = b["tot_fwd_pkts"].value_counts().head(8)
        stats["tot_fwd_pkts_top_values"] = {str(int(k)): int(v) for k, v in modes.items()}
        stats["tot_fwd_pkts_top8_fraction"] = float(modes.sum() / len(b))
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default=str(DIAG))
    a = ap.parse_args()
    outdir = Path(a.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    report = {"low_fpr": {}, "diversity": {}, "base_rate_example": {}}
    for tag in TAGS:
        preds = load_predictions(tag)
        report["low_fpr"][tag] = {}
        for model, (prefix, y, prob) in preds.items():
            points = [tpr_at_fpr(y, prob, b) for b in FPR_BUDGETS]
            report["low_fpr"][tag][model] = {
                "source": prefix,
                "n": int(len(y)),
                "benign": int((y == 0).sum()),
                "tunnel": int((y == 1).sum()),
                "roc_auc": float(roc_auc_score(y, prob)),
                "min_nonzero_fpr": float(1.0 / max(int((y == 0).sum()), 1)),
                "operating_points": points,
            }

    for kind in ("tcp", "udp"):
        path = CYCLE3 / f"flows_{kind}.csv"
        if path.exists():
            report["diversity"][kind] = {
                "benign": diversity_stats(path, 0),
                "tunnel": diversity_stats(path, 1),
            }

    # Illustrative PPV at 1% prevalence for a few FPR/TPR pairs.
    report["base_rate_example"]["prevalence_1pct"] = {
        "tpr99_fpr1pct": ppv(0.99, 0.01, 0.01),
        "tpr99_fpr0.1pct": ppv(0.99, 0.001, 0.01),
        "tpr99_fpr0.2pct": ppv(0.99, 0.002, 0.01),
        "tpr95_fpr1pct": ppv(0.95, 0.01, 0.01),
        "tpr95_fpr0.1pct": ppv(0.95, 0.001, 0.01),
    }
    # A fixed threshold on a real binary classifier is not available here;
    # the table above shows why closed-world FPR estimates < 0.2% are
    # statistically unresolvable with ~500 benign lab flows.

    out = outdir / "openworld_audit.json"
    out.write_text(json.dumps(report, indent=2))
    print(f"wrote {out}")
    for tag, models in report["low_fpr"].items():
        print(f"\n== {tag} low-FPR operating points (FPR budget -> TPR)")
        for model, m in models.items():
            bits = []
            for p in m["operating_points"]:
                bits.append(f"{p['fpr_budget']*100:.1f}%:{p['tpr']*100:.1f}%({p['fp']}fp)")
            print(f"  {model:11s} AUC={m['roc_auc']:.4f} minFPR={m['min_nonzero_fpr']*100:.2f}% " + " ".join(bits))
    for kind, d in report["diversity"].items():
        for cls in ("benign", "tunnel"):
            s = d.get(cls, {})
            print(f"\n== {kind} {cls}: n={s.get('flows')} ips={s.get('distinct_dst_ip')} "
                  f"ports={s.get('distinct_dst_port')} top_ports={s.get('top_dst_ports')}")


if __name__ == "__main__":
    main()
