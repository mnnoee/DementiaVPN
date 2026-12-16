#!/usr/bin/env python3
"""Open-world benign vs Dementia tunnel evaluation (tabular + FlowPic)."""
import json, math, re, socket, struct, sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path("/root/lab")
EXP = ROOT / "ml_evasion"
DIAG = ROOT / "voip_exp" / "eval3"
OUT = ROOT / "openworld_exp" / "eval"
OUT.mkdir(parents=True, exist_ok=True)
META = {"src_ip","dst_ip","src_port","dst_port","protocol","timestamp","flow_id","label","source","session","class","capture"}
REF = EXP / "stage4_abba" / "metrics" / "flows_tcp.csv"
ref = pd.read_csv(REF)
ref = ref.loc[:, ~ref.columns.str.startswith("Unnamed")]
FEATS = [c for c in ref.columns if c not in META and pd.api.types.is_numeric_dtype(ref[c])]
print("features", len(FEATS))

def load_runner_csv(path, source, cls, proto):
    df = pd.read_csv(path)
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
    df = df[df["label"] == (0 if cls == "benign" else 1)].copy()
    df = df[df["protocol"].astype(int) == proto]
    df["source"] = source
    df["class"] = cls
    if "session" not in df:
        raise RuntimeError(f"no session in {path}")
    return df

def norm_df(df, source, cls, session, proto):
    out = df.copy()
    out["source"] = source
    out["class"] = cls
    out["session"] = session
    out["protocol"] = proto
    for f in FEATS:
        if f not in out:
            out[f] = 0.0
    return out

def add_diverse(source_s, session):
    p = ROOT / "openworld_exp" / "csv" / f"diverse_s{session}.csv"
    df = pd.read_csv(p)
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
    df["source"] = f"diverse_s{source_s}"
    df["class"] = "benign"
    df["session"] = session
    return df

# ---------------- tabular data ----------------
# TCP benign
t4_b = load_runner_csv(EXP/"stage4_abba/metrics/flows_tcp.csv", "web_s4", "benign", 6)
t3_b = load_runner_csv(EXP/"stage3_lanes/metrics/flows_tcp.csv", "web_l3", "benign", 6)
# TCP tunnel
t4_t = load_runner_csv(EXP/"stage4_abba/metrics/flows_tcp.csv", "tcp_stage4", "tunnel", 6)
t3_t = load_runner_csv(EXP/"stage3_lanes/metrics/flows_tcp.csv", "tcp_lanes", "tunnel", 6)
# UDP benign
u1_b = load_runner_csv(EXP/"stage1_frag1200/metrics/flows_udp.csv", "udp_base", "benign", 17)
u1_t = load_runner_csv(EXP/"stage1_frag1200/metrics/flows_udp.csv", "udp_frag", "tunnel", 17)
# voip eval filtered flows (benign2 / paranoid2)
voip = pd.read_csv(DIAG/"flows_all.csv")
voip = voip.loc[:, ~voip.columns.str.startswith("Unnamed")]
voip_b = voip[voip["label"] == 0].copy(); voip_t = voip[voip["label"] == 1].copy()
# diverse captures (mixed protocols, TCP+UDP benign)
div1 = add_diverse(1, 1)
div2 = add_diverse(2, 2)
div_all = pd.concat([div1, div2], ignore_index=True)
d1_tcp = div1[div1["protocol"].astype(int) == 6]
d2_tcp = div2[div2["protocol"].astype(int) == 6]
d1_udp = div1[div1["protocol"].astype(int) == 17]
d2_udp = div2[div2["protocol"].astype(int) == 17]
# voip flows_all already has label/session/class/capture
voip_b["source"] = "voip"; voip_b["class"] = "benign"; voip_b["protocol"] = 17
voip_t["source"] = "udp_paranoid"; voip_t["class"] = "tunnel"; voip_t["protocol"] = 17
for f in FEATS:
    if f not in voip_b: voip_b[f] = 0.0
    if f not in voip_t: voip_t[f] = 0.0
voip_b["session"] = voip_b["session"].astype(int)
voip_t["session"] = voip_t["session"].astype(int)

print("counts TCP benign", len(t4_b),len(t3_b),len(d1_tcp),len(d2_tcp),"tunnel",len(t4_t),len(t3_t))
print("counts UDP benign", len(u1_b),len(voip_b),len(d1_udp),len(d2_udp),"tunnel",len(u1_t),len(voip_t))

def clean(df):
    X = df[FEATS].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(float)
    return X

def mk(name):
    if name == "rf": return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "gbdt": return HistGradientBoostingClassifier(max_iter=300, random_state=42)
    if name == "logreg": return Pipeline([("s", StandardScaler()), ("c", LogisticRegression(max_iter=5000, class_weight="balanced", random_state=42))])
    if name == "flowpic_rf": return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "flowpic_mlp": return Pipeline([("s", StandardScaler()), ("c", MLPClassifier(hidden_layer_sizes=(64,), max_iter=400, early_stopping=True, random_state=42))])
    raise ValueError(name)

def ppv(tpr, fpr, prev=0.01):
    d = tpr*prev + fpr*(1-prev)
    return tpr*prev/d if d > 0 else 0.0

def low_fpr(y, prob, budgets):
    y = np.asarray(y, int); prob = np.asarray(prob, float)
    nb = int((y == 0).sum()); nt = int((y == 1).sum())
    order = np.argsort(-prob, kind="mergesort"); ys = y[order]
    res = {}; fp = tp = 0; i = 0; best = {b: (0, 0, 0) for b in budgets}
    while i < len(prob):
        score = prob[order[i]]; j = i
        while j < len(prob) and prob[order[j]] == score:
            if ys[j] == 0: fp += 1
            else: tp += 1
            j += 1
        fpr = fp / nb
        for b in budgets:
            if fpr <= b + 1e-12 and (tp/nt > best[b][0] or (tp/nt == best[b][0] and fp < best[b][2])):
                best[b] = (tp/nt, fp, fp)
        i = j
    for b in budgets:
        tpr, fp, _ = best[b]
        res[str(b)] = {"budget": b, "fp": fp, "fpr": fp/nb, "tpr": tpr, "ppv@1%": ppv(tpr, fp/nb)}
    return {"n_benign": nb, "n_tunnel": nt, "min_nonzero_fpr": 1.0/nb if nb else None, "points": res}

def eval_case(train_b, train_t, test_b, test_t, model, feat_kind="tab"):
    if feat_kind == "tab":
        Xtr = np.vstack([clean(train_b), clean(train_t)])
        Xte = np.vstack([clean(test_b), clean(test_t)])
    else:
        Xtr = np.vstack([train_b, train_t]); Xte = np.vstack([test_b, test_t])
    ytr = np.array([0]*len(train_b)+[1]*len(train_t))
    yte = np.array([0]*len(test_b)+[1]*len(test_t))
    m = mk(model); m.fit(Xtr, ytr); prob = m.predict_proba(Xte)[:,1]
    pred = (prob >= 0.5).astype(int)
    return {
        "roc_auc": float(roc_auc_score(yte, prob)),
        "accuracy": float(accuracy_score(yte, pred)),
        "precision": float(precision_score(yte, pred, zero_division=0)),
        "recall": float(recall_score(yte, pred, zero_division=0)),
        "f1": float(f1_score(yte, pred, zero_division=0)),
        "confusion": confusion_matrix(yte, pred, labels=[0,1]).tolist(),
        "low_fpr": low_fpr(yte, prob, [0.0, 0.001, 0.002, 0.005, 0.01, 0.05]),
        "n_train_benign": int(len(train_b)), "n_train_tunnel": int(len(train_t)),
        "n_test_benign": int(len(test_b)), "n_test_tunnel": int(len(test_t)),
    }

results = {"tcp": {}, "udp": {}}
# ---- TCP splits ----
# train closed: s4 benign s1 + l3 benign s1+s2; train open adds diverse s1; test: s4 benign s2 + diverse s2
tcp_train_b_closed = pd.concat([t4_b[t4_b.session==1], t3_b], ignore_index=True)
tcp_train_b_open = pd.concat([tcp_train_b_closed, d1_tcp], ignore_index=True)
tcp_test_b_open = pd.concat([t4_b[t4_b.session==2], d2_tcp], ignore_index=True)
tcp_test_b_closed = pd.concat([t4_b[t4_b.session==2], d1_tcp, d2_tcp], ignore_index=True)
print("TCP train closed/open/test_open/test_closed benign", len(tcp_train_b_closed), len(tcp_train_b_open), len(tcp_test_b_open), len(tcp_test_b_closed))
for tname, tdf in [("tcp_stage4", t4_t), ("tcp_lanes", t3_t)]:
    results["tcp"][tname] = {}
    for regime, btr in [("closed", tcp_train_b_closed), ("open", tcp_train_b_open)]:
        results["tcp"][tname][regime] = {}
        bte = tcp_test_b_closed if regime == "closed" else tcp_test_b_open
        ttr = tdf[tdf.session==1]; tte = tdf[tdf.session==2]
        print("TCP", tname, regime, "trainT", len(ttr), "testT", len(tte), "testB", len(bte), flush=True)
        for m in ("rf","gbdt","logreg"):
            results["tcp"][tname][regime][m] = eval_case(btr, ttr, bte, tte, m, "tab")
            r = results["tcp"][tname][regime][m]
            print(f"  {m}: AUC={r['roc_auc']:.4f} FPR0.1 TPR={r['low_fpr']['points']['0.001']['tpr']:.3f} fp={r['low_fpr']['points']['0.001']['fp']}/{r['n_test_benign']}", flush=True)

# ---- UDP splits ----
# test benign: u1_b s2 + voip s2 + diverse_udp s2; train closed: u1_b s1 + voip s1; open adds diverse_udp s1
udp_train_b_closed = pd.concat([u1_b[u1_b.session==1], voip_b[voip_b.session==1]], ignore_index=True)
udp_train_b_open = pd.concat([udp_train_b_closed, d1_udp], ignore_index=True)
udp_test_b_open = pd.concat([u1_b[u1_b.session==2], voip_b[voip_b.session==2], d2_udp], ignore_index=True)
udp_test_b_closed = pd.concat([u1_b[u1_b.session==2], voip_b[voip_b.session==2], d1_udp, d2_udp], ignore_index=True)
print("UDP train closed/open/test_open/test_closed benign", len(udp_train_b_closed), len(udp_train_b_open), len(udp_test_b_open), len(udp_test_b_closed))
for tname, tdf in [("udp_frag", u1_t), ("udp_paranoid", voip_t)]:
    results["udp"][tname] = {}
    for regime, btr in [("closed", udp_train_b_closed), ("open", udp_train_b_open)]:
        results["udp"][tname][regime] = {}
        bte = udp_test_b_closed if regime == "closed" else udp_test_b_open
        ttr = tdf[tdf.session==1]; tte = tdf[tdf.session==2]
        print("UDP", tname, regime, "trainT", len(ttr), "testT", len(tte), "testB", len(bte), flush=True)
        for m in ("rf","gbdt","logreg"):
            results["udp"][tname][regime][m] = eval_case(btr, ttr, bte, tte, m, "tab")
            r = results["udp"][tname][regime][m]
            print(f"  {m}: AUC={r['roc_auc']:.4f} FPR0.1 TPR={r['low_fpr']['points']['0.001']['tpr']:.3f} fp={r['low_fpr']['points']['0.001']['fp']}/{r['n_test_benign']}", flush=True)

with open(OUT/"summary_tabular.json","w") as f:
    json.dump(results, f, indent=2)
print("wrote", OUT/"summary_tabular.json")
