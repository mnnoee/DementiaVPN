#!/usr/bin/env python3
"""UDP feature-group ablation for the Cycle 3 ML benchmark (931 flows).

Reads the existing CICFlowMeter capture from
temp/golden/ml_evasion/cycle3/metrics/flows_udp.csv and writes:
  temp/golden/ml_diagnostics/udp_ablation_cycle3.csv
  temp/golden/ml_diagnostics/udp_univariate_cycle3.csv
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "temp/golden/ml_evasion/cycle3/metrics/flows_udp.csv"
GROUPS = json.loads((ROOT / "temp/golden/ml_diagnostics/feature_groups.json").read_text())
OUT = ROOT / "temp/golden/ml_diagnostics"
META = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp",
        "flow_id", "label", "source", "session"}

df = pd.read_csv(DATA)
df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
feats = [c for c in df.columns if c not in META and c != "class"
         and pd.api.types.is_numeric_dtype(df[c])]
y = df["label"].astype(int).to_numpy()
sessions = df["session"].to_numpy()

# Univariate AUC / deviation per feature.
rows = []
for f in feats:
    x = df[f].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy()
    auc = roc_auc_score(y, x)
    rows.append({"feature": f, "auc": auc, "dev": abs(auc - 0.5),
                 "mean_benign": x[y == 0].mean(), "mean_tunnel": x[y == 1].mean(),
                 "median_benign": np.median(x[y == 0]),
                 "median_tunnel": np.median(x[y == 1])})
pd.DataFrame(rows).sort_values("dev", ascending=False).to_csv(
    OUT / "udp_univariate_cycle3.csv", index=False)

def make_model(name):
    if name == "rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced",
                                      random_state=42, n_jobs=-1)
    if name == "gbdt":
        return HistGradientBoostingClassifier(max_iter=300, random_state=42)
    return Pipeline([("scaler", StandardScaler()),
                     ("clf", LogisticRegression(max_iter=5000, class_weight="balanced",
                                                random_state=42))])

def clean_X(fs):
    return (df[fs].replace([np.inf, -np.inf], np.nan).fillna(0.0)
            .to_numpy(dtype=np.float64))

conditions = [("full", feats)]
for g in GROUPS:
    drop = set(GROUPS[g])
    conditions.append((f"drop_{g}", [f for f in feats if f not in drop]))
for g in GROUPS:
    if set(GROUPS[g]) <= set(feats):
        conditions.append((f"only_{g}", list(GROUPS[g])))
conditions.append(("only_duration_rates",
                   [f for f in feats if f in set(GROUPS["duration"]) | set(GROUPS["rates"])]))

results = []
for label, fs in conditions:
    X = clean_X(fs)
    for name in ("rf", "gbdt", "logreg"):
        fac = lambda n=name: make_model(n)
        tr, te = sessions == 1, sessions == 2
        model = fac()
        model.fit(X[tr], y[tr])
        prob = model.predict_proba(X[te])[:, 1]
        cross_auc = roc_auc_score(y[te], prob)
        cross_acc = accuracy_score(y[te], (prob >= 0.5).astype(int))
        aucs, accs = [], []
        for held in sorted(set(sessions)):
            tr2, te2 = sessions != held, sessions == held
            m2 = fac()
            m2.fit(X[tr2], y[tr2])
            p2 = m2.predict_proba(X[te2])[:, 1]
            aucs.append(roc_auc_score(y[te2], p2))
            accs.append(accuracy_score(y[te2], (p2 >= 0.5).astype(int)))
        results.append({
            "condition": label, "n_features": len(fs), "model": name,
            "cross_auc": cross_auc, "cross_acc": cross_acc,
            "loso_auc": float(np.mean(aucs)), "loso_acc": float(np.mean(accs)),
        })
        print(f"{label:28s} {len(fs):2d} {name:6s} "
              f"cross_auc={cross_auc:.4f} cross_acc={cross_acc:.4f} "
              f"loso_auc={np.mean(aucs):.4f} loso_acc={np.mean(accs):.4f}", flush=True)

pd.DataFrame(results).to_csv(OUT / "udp_ablation_cycle3.csv", index=False)
