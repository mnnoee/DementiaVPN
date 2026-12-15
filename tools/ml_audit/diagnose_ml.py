#!/root/lab/venv/bin/python
"""Diagnostic experiments for DementiaVPN TCP ML benchmark.

Stages:
1. Feature-group ablation (duration / packet_size / iat / tcp_flags / rates / directional)
   - drop-one and group-only, full baseline, cross s1->s2 + leave-one-session-out (LOSO)
2. Session/metadata leakage audit (session, IP, ports, timestamps, workload generator, duplicates)
3. Leave-one-session-out (3 sessions of Cycle3 final12; 2-way holdout for final13)
4. Error analysis (probabilities, confusion matrices, FP/FN flows and feature summaries)
"""
import json, os, sys, time, math, warnings
from pathlib import Path
from collections import Counter
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (roc_auc_score, accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix)
from sklearn.neural_network import MLPClassifier
from sklearn.inspection import permutation_importance
from sklearn.feature_selection import mutual_info_classif
from scipy.stats import ks_2samp

warnings.filterwarnings("ignore")

CYCLE3 = Path("/root/lab/ml_evasion/cycle3")
FINAL13 = Path("/root/lab/ml_evasion/active_final3")
OUT = Path("/root/lab/ml_diagnostics")
OUT.mkdir(parents=True, exist_ok=True)

META_COLS = {
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "timestamp", "flow_id", "label", "source", "session",
}

GROUPS = {
    "duration": [
        "flow_duration",
        "active_max", "active_min", "active_mean", "active_std",
        "idle_max", "idle_min", "idle_mean", "idle_std",
    ],
    "packet_size": [
        "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean", "fwd_pkt_len_std",
        "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean", "bwd_pkt_len_std",
        "pkt_len_max", "pkt_len_min", "pkt_len_mean", "pkt_len_std", "pkt_len_var",
        "pkt_size_avg", "fwd_header_len", "bwd_header_len", "fwd_seg_size_min",
        "fwd_seg_size_avg", "bwd_seg_size_avg",
    ],
    "iat": [
        "flow_iat_mean", "flow_iat_max", "flow_iat_min", "flow_iat_std",
        "fwd_iat_tot", "fwd_iat_max", "fwd_iat_min", "fwd_iat_mean", "fwd_iat_std",
        "bwd_iat_tot", "bwd_iat_max", "bwd_iat_min", "bwd_iat_mean", "bwd_iat_std",
    ],
    "tcp_flags": [
        "fwd_psh_flags", "bwd_psh_flags", "fwd_urg_flags", "bwd_urg_flags",
        "fin_flag_cnt", "syn_flag_cnt", "rst_flag_cnt", "psh_flag_cnt",
        "ack_flag_cnt", "urg_flag_cnt", "ece_flag_cnt", "cwr_flag_count",
    ],
    "rates": [
        "flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s",
    ],
    "directional": [
        "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
        "fwd_act_data_pkts", "down_up_ratio", "init_fwd_win_byts", "init_bwd_win_byts",
        "fwd_byts_b_avg", "fwd_pkts_b_avg", "bwd_byts_b_avg", "bwd_pkts_b_avg",
        "fwd_blk_rate_avg", "bwd_blk_rate_avg",
        "subflow_fwd_pkts", "subflow_bwd_pkts", "subflow_fwd_byts", "subflow_bwd_byts",
    ],
}

def jdefault(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (pd.Timestamp,)):
        return str(o)
    return str(o)

def write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=jdefault)

def load_dataset(base: Path, tag: str):
    df = pd.read_csv(base / "metrics" / "flows_tcp.csv")
    df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
    metrics = json.load(open(base / "metrics" / "metrics_tcp.json"))
    feats = list(metrics["features"])
    for c in feats:
        if c not in df.columns:
            raise RuntimeError(f"missing feature {c}")
    return df, feats, base / "metrics" / "flowpic_tcp.npz"

def clean_X(df, feats):
    X = df[feats].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return X.to_numpy(dtype=np.float64)

def make_model(name):
    if name == "rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "gbdt":
        return HistGradientBoostingClassifier(max_iter=300, random_state=42)
    if name == "logreg":
        return Pipeline([("scaler", StandardScaler()),
                         ("clf", LogisticRegression(max_iter=5000, class_weight="balanced", random_state=42))])
    raise ValueError(name)

def make_flowpic_model(name):
    if name == "flowpic_rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    if name == "flowpic_mlp":
        return Pipeline([("scaler", StandardScaler()),
                         ("clf", MLPClassifier(hidden_layer_sizes=(64,), max_iter=300,
                                               early_stopping=True, random_state=42))])
    raise ValueError(name)

def metrics_dict(y, prob, threshold=0.5):
    pred = (prob >= threshold).astype(int)
    return {
        "n": int(len(y)),
        "benign": int((y == 0).sum()),
        "tunnel": int((y == 1).sum()),
        "roc_auc": float(roc_auc_score(y, prob)) if len(set(y)) > 1 else None,
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "confusion": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
    }

def fit_predict(Xtr, ytr, Xte, factory):
    m = factory()
    m.fit(Xtr, ytr)
    return m, m.predict_proba(Xte)[:, 1]

def evaluate_tabular_cross_and_loso(df, feats, model_names=("rf", "gbdt", "logreg"), verbose_prefix=""):
    X = clean_X(df, feats)
    y = df["label"].astype(int).to_numpy()
    sessions = df["session"].to_numpy()
    out = {}
    for name in model_names:
        fac = lambda n=name: make_model(n)
        # cross s1->s2
        tr = sessions == 1
        te = sessions == 2
        if tr.any() and te.any():
            _, prob = fit_predict(X[tr], y[tr], X[te], fac)
            out[f"cross_s1_s2_{name}"] = metrics_dict(y[te], prob)
        # LOSO
        folds = {}
        for held in sorted(set(sessions)):
            tr = sessions != held
            te = sessions == held
            if not tr.any() or not te.any():
                continue
            _, prob = fit_predict(X[tr], y[tr], X[te], fac)
            folds[str(int(held))] = metrics_dict(y[te], prob)
        if folds:
            aucs = [folds[k]["roc_auc"] for k in sorted(folds)]
            accs = [folds[k]["accuracy"] for k in sorted(folds)]
            f1s = [folds[k]["f1"] for k in sorted(folds)]
            out[f"loso_{name}"] = {
                "folds": folds,
                "auc_mean": float(np.mean(aucs)), "auc_std": float(np.std(aucs)),
                "acc_mean": float(np.mean(accs)), "acc_std": float(np.std(accs)),
                "f1_mean": float(np.mean(f1s)), "f1_std": float(np.std(f1s)),
            }
    return out

def ablation_dataset(base: Path, tag: str, do_loso: bool):
    df, feats, fp = load_dataset(base, tag)
    # Verify groups partition features exactly
    assigned = []
    for g, fl in GROUPS.items():
        assigned.extend(fl)
    unknown = sorted(set(feats) - set(assigned))
    extra = sorted(set(assigned) - set(feats))
    if unknown or extra:
        raise RuntimeError(f"group mismatch unknown={unknown} extra={extra}")
    rows = []
    conditions = [("full", feats)]
    for g in GROUPS:
        rem = [f for f in feats if f not in set(GROUPS[g])]
        conditions.append((f"drop_{g}", rem))
    for g in GROUPS:
        conditions.append((f"only_{g}", list(GROUPS[g])))
    # For final13 (2 sessions) skip LOSO folds? still cross s1->s2 only
    model_names = ("rf", "gbdt", "logreg")
    for cond, f in conditions:
        if cond == "full":
            continue  # handle once below
        if not f:
            continue
        t0 = time.time()
        res = evaluate_tabular_cross_and_loso(df, f, model_names)
        for name in model_names:
            row = {"tag": tag, "condition": cond, "n_features": len(f), "model": name}
            cm = res.get(f"cross_s1_s2_{name}")
            if cm:
                row.update({"cross_auc": cm["roc_auc"], "cross_acc": cm["accuracy"], "cross_f1": cm["f1"]})
            if do_loso and f"loso_{name}" in res:
                lm = res[f"loso_{name}"]
                row.update({"loso_auc_mean": lm["auc_mean"], "loso_auc_std": lm["auc_std"],
                            "loso_acc_mean": lm["acc_mean"], "loso_f1_mean": lm["f1_mean"],
                            "loso_fold_aucs": [lm["folds"][k]["roc_auc"] for k in sorted(lm["folds"])]})
            rows.append(row)
        print(f"[ablation {tag}] {cond} done in {time.time()-t0:.1f}s", flush=True)
    # full baseline
    t0 = time.time()
    res = evaluate_tabular_cross_and_loso(df, feats, model_names)
    for name in model_names:
        row = {"tag": tag, "condition": "full", "n_features": len(feats), "model": name}
        cm = res.get(f"cross_s1_s2_{name}")
        if cm:
            row.update({"cross_auc": cm["roc_auc"], "cross_acc": cm["accuracy"], "cross_f1": cm["f1"]})
        if do_loso and f"loso_{name}" in res:
            lm = res[f"loso_{name}"]
            row.update({"loso_auc_mean": lm["auc_mean"], "loso_auc_std": lm["auc_std"],
                        "loso_acc_mean": lm["acc_mean"], "loso_f1_mean": lm["f1_mean"],
                        "loso_fold_aucs": [lm["folds"][k]["roc_auc"] for k in sorted(lm["folds"])]})
        rows.append(row)
    print(f"[ablation {tag}] full done in {time.time()-t0:.1f}s", flush=True)
    out_df = pd.DataFrame(rows)
    out_df.to_csv(OUT / f"ablation_{tag}.csv", index=False)
    return out_df, df, feats, fp

def univariate_and_importance(df, feats):
    X = clean_X(df, feats)
    y = df["label"].astype(int).to_numpy()
    sess = df["session"].to_numpy()
    rows = []
    for j, f in enumerate(feats):
        col = X[:, j]
        if np.nanstd(col) == 0:
            auc = 0.5
        else:
            auc = roc_auc_score(y, col)
            # orient feature so positive AUC >= .5? Keep raw and abs distance
        b = col[y == 0]; t = col[y == 1]
        rows.append({
            "feature": f, "auc_raw": float(auc), "auc_dev": float(abs(auc - 0.5)),
            "benign_median": float(np.median(b)), "tunnel_median": float(np.median(t)),
            "benign_mean": float(np.mean(b)), "tunnel_mean": float(np.mean(t)),
            "benign_std": float(np.std(b)), "tunnel_std": float(np.std(t)),
        })
    uni = pd.DataFrame(rows).sort_values("auc_dev", ascending=False)
    uni.to_csv(OUT / "univariate_cycle3.csv", index=False)
    # Permutation importance on LOSO held=3 (train s1+s2, test s3)
    tr = sess != 3; te = sess == 3
    perm_rows = []
    for name in ("rf", "gbdt", "logreg"):
        fac = lambda n=name: make_model(n)
        m, prob = fit_predict(X[tr], y[tr], X[te], fac)
        pi = permutation_importance(m, X[te], y[te], scoring="roc_auc", n_repeats=5,
                                   random_state=42, n_jobs=-1)
        for j, f in enumerate(feats):
            perm_rows.append({"model": name, "feature": f,
                              "importance_mean": float(pi.importances_mean[j]),
                              "importance_std": float(pi.importances_std[j])})
        print(f"[perm] {name} done", flush=True)
    pd.DataFrame(perm_rows).to_csv(OUT / "permutation_importance_cycle3.csv", index=False)
    return uni

def leakage_audit(df, tag):
    base_dir = CYCLE3 if tag == "cycle3" else FINAL13
    sessions = sorted(df["session"].unique())
    res = {}
    # 1. session x class counts
    ct = pd.crosstab(df["session"], df["label"]).rename(columns={0: "benign", 1: "tunnel"})
    ct.to_csv(OUT / f"leakage_session_counts_{tag}.csv")
    res["session_class_counts"] = ct.to_dict()
    res["session_class_ratio"] = {str(s): {"benign": int(ct.loc[s, "benign"]), "tunnel": int(ct.loc[s, "tunnel"]),
                                           "benign_frac": float(ct.loc[s, "benign"] / ct.loc[s].sum())}
                                  for s in ct.index}
    # 2. metadata univariate stats / AUC
    y = df["label"].astype(int).to_numpy()
    meta_rows = []
    def add_meta(name, score):
        score = np.asarray(score, dtype=float)
        mask = np.isfinite(score)
        if mask.sum() < 2 or np.nanstd(score[mask]) == 0:
            auc = 0.5
            ks = None
        else:
            auc = roc_auc_score(y[mask], score[mask])
            b = score[mask & (y == 0)]; t = score[mask & (y == 1)]
            ks = float(ks_2samp(b, t).statistic) if len(b) and len(t) else None
        meta_rows.append({"metadata": name, "auc_raw": float(auc), "auc_dev": float(abs(auc - 0.5)),
                          "ks_benign_vs_tunnel": ks,
                          "benign_median": float(np.nanmedian(score[y == 0])) if (y == 0).any() else None,
                          "tunnel_median": float(np.nanmedian(score[y == 1])) if (y == 1).any() else None,
                          "constant": bool(np.nanstd(score) == 0)})
    add_meta("src_port", df["src_port"].astype(float))
    add_meta("dst_port", df["dst_port"].astype(float))
    add_meta("protocol", df["protocol"].astype(float))
    add_meta("session", df["session"].astype(float))
    # class-specific capture-relative timestamps
    ts = pd.to_datetime(df["timestamp"], errors="coerce")
    epoch = ts.astype("int64") / 1e9
    rel_class = np.zeros(len(df), dtype=float)
    rel_session = np.zeros(len(df), dtype=float)
    for s in sessions:
        sm = df["session"].to_numpy() == s
        base_s = np.nanmin(epoch[sm])
        rel_session[sm] = epoch[sm] - base_s
        for lab in (0, 1):
            cm = sm & (df["label"].to_numpy() == lab)
            if cm.any():
                rel_class[cm] = epoch[cm] - np.nanmin(epoch[cm])
    add_meta("timestamp_abs_epoch", epoch)
    add_meta("timestamp_rel_session_start", rel_session)
    add_meta("timestamp_rel_class_capture_start", rel_class)
    # dst_ip categorical: exact separation flag
    ip_tab = pd.crosstab(df["dst_ip"], df["label"]).rename(columns={0: "benign", 1: "tunnel"})
    ip_tab.to_csv(OUT / f"leakage_dst_ip_{tag}.csv")
    res["dst_ip_counts"] = {str(k): {str(c): int(v) for c, v in row.items()} for k, row in ip_tab.to_dict("index").items()}
    res["src_ip_values"] = sorted(df["src_ip"].astype(str).unique().tolist())
    res["dst_ip_constant_separation"] = bool(len(ip_tab.index) > 0 and all(
        (row.get(0, 0) == 0) or (row.get(1, 0) == 0) for row in ip_tab.to_dict("index").values()))
    meta_df = pd.DataFrame(meta_rows)
    meta_df.to_csv(OUT / f"leakage_metadata_auc_{tag}.csv", index=False)
    res["metadata_auc"] = meta_rows
    # 3. Metadata-only classifiers (5-fold CV and cross s1->s2)
    meta_feat_cols = []
    md = pd.DataFrame({
        "src_port": df["src_port"].astype(float),
        "dst_port": df["dst_port"].astype(float),
        "protocol": df["protocol"].astype(float),
        "time_rel_class": rel_class,
        "time_rel_session": rel_session,
        "session": df["session"].astype(float),
    })
    # add one-hot dst_ip only separately to show trivial leak
    def meta_eval(cols, name, include_dst=False):
        Xm = md[cols].copy()
        cats = []
        if include_dst:
            Xm["dst_ip"] = df["dst_ip"].astype(str)
            cats = ["dst_ip"]
        sessions_arr = df["session"].to_numpy()
        # use RF 200 for metadata; cross s1->s2 and stratified CV5
        def mk():
            return RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1, class_weight="balanced")
        # for simplicity one-hot dst_ip manually for cross
        Xv = Xm[cols].values
        if include_dst:
            cats_df = pd.get_dummies(df["dst_ip"].astype(str), prefix="ip")
            Xv = np.hstack([Xm[cols].values, cats_df.values.astype(float)])
        tr = sessions_arr == 1; te = sessions_arr == 2
        _, prob = fit_predict(Xv[tr], y[tr], Xv[te], mk)
        cm = metrics_dict(y[te], prob)
        skf = StratifiedKFold(5, shuffle=True, random_state=42)
        oof = np.zeros(len(y))
        for tri, tei in skf.split(Xv, y):
            _, p = fit_predict(Xv[tri], y[tri], Xv[tei], mk)
            oof[tei] = p
        cv = metrics_dict(y, oof)
        res[f"meta_classifier_{name}"] = {"cross_s1_s2": cm, "cv5": cv, "cols": cols + (["dst_ip_dummy"] if include_dst else [])}
        return cm, cv
    meta_eval(["src_port"], "src_port_only")
    meta_eval(["time_rel_class"], "time_rel_class_only")
    meta_eval(["time_rel_session"], "time_rel_session_only")
    meta_eval(["session"], "session_only")
    meta_eval(["src_port", "dst_port", "protocol", "time_rel_class", "session"], "all_meta_no_ip")
    meta_eval(["src_port", "dst_port", "protocol", "time_rel_class", "session"], "all_meta_with_dst_ip", include_dst=True)
    # 4. Workload generator/capture metadata from captures json + workload json
    capfile = None
    for cand in [base_dir / f"captures_cycle3.json", base_dir / f"captures_{tag}.json"]:
        if cand.exists():
            capfile = cand; break
    wl_rows = []
    capdir = base_dir / "captures"
    for p in sorted(capdir.glob("*workload.json")):
        name = p.name
        if f"_{tag}_" not in name and not name.startswith(tag):
            continue
        try:
            d = json.load(open(p))
        except Exception:
            continue
        row = {"file": name, "elapsed_s": d.get("elapsed_s"), "ok": d.get("ok"),
               "fail": d.get("fail"), "bytes": d.get("bytes")}
        acts = d.get("actions", {})
        row["n_action_types"] = len(acts)
        row["actions"] = json.dumps(acts, sort_keys=True)
        wl_rows.append(row)
    if wl_rows:
        pd.DataFrame(wl_rows).to_csv(OUT / f"workload_summary_{tag}.csv", index=False)
        res["workload_summary"] = wl_rows
    # capture order from captures json if present
    if capfile:
        try:
            cmj = json.load(open(capfile))
            res["captures_order"] = [x.get("pcap") for x in cmj.get("tcp", [])]
        except Exception:
            res["captures_order"] = None
    # 5. Exact duplicate feature vectors and conflicting labels
    Xv = clean_X(df, [c for c in df.columns if c not in META_COLS and c != "class" and pd.api.types.is_numeric_dtype(df[c])])
    uniq, counts = np.unique(np.round(Xv, 6), axis=0, return_counts=True)
    dup_vectors = int((counts > 1).sum())
    dup_rows = int((counts[counts > 1]).sum()) if len(counts) else 0
    # conflicting labels
    key = pd.Series([tuple(row) for row in np.round(Xv, 6)]).astype(str)
    tmp = pd.DataFrame({"key": key, "label": y})
    conflicts = int((tmp.groupby("key")["label"].nunique() > 1).sum())
    res["duplicates"] = {"unique_vectors": int(len(uniq)), "n_rows": int(len(df)),
                         "duplicated_vectors": dup_vectors, "rows_in_duplicated_vectors": dup_rows,
                         "conflicting_label_vectors": conflicts}
    # 6. Session classifier from flow features (5-fold CV) to measure session shift
    feats = [c for c in df.columns if c not in META_COLS and c != "class" and pd.api.types.is_numeric_dtype(df[c])]
    X = clean_X(df, feats)
    sess_y = df["session"].astype(int).to_numpy()
    if len(set(sess_y)) > 1:
        skf = StratifiedKFold(5, shuffle=True, random_state=42)
        pred = np.zeros(len(sess_y), dtype=int)
        for tri, tei in skf.split(X, sess_y):
            m = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
            m.fit(X[tri], sess_y[tri]); pred[tei] = m.predict(X[tei])
        res["session_classifier_from_features"] = {
            "n_sessions": int(len(set(sess_y))),
            "accuracy": float(accuracy_score(sess_y, pred)),
            "chance": float(1.0 / len(set(sess_y))),
            "confusion": confusion_matrix(sess_y, pred).tolist(),
        }
    write_json(OUT / f"leakage_summary_{tag}.json", res)
    return res

def loso_full_models(df, feats, fp_npz, tag):
    sessions = df["session"].astype(int).to_numpy()
    y = df["label"].astype(int).to_numpy()
    X = clean_X(df, feats)
    res = {"tag": tag, "tabular": {}, "flowpic": {}}
    preds = {}
    for name in ("rf", "gbdt", "logreg"):
        fac = lambda n=name: make_model(n)
        folds = {}
        probs = np.zeros(len(y))
        for held in sorted(set(sessions)):
            tr = sessions != held; te = sessions == held
            _, prob = fit_predict(X[tr], y[tr], X[te], fac)
            probs[te] = prob
            folds[str(int(held))] = metrics_dict(y[te], prob)
        preds[name] = probs
        aucs = [folds[k]["roc_auc"] for k in sorted(folds)]
        res["tabular"][name] = {"folds": folds, "auc_mean": float(np.mean(aucs)),
                                "auc_std": float(np.std(aucs)),
                                "acc_mean": float(np.mean([folds[k]["accuracy"] for k in sorted(folds)])),
                                "f1_mean": float(np.mean([folds[k]["f1"] for k in sorted(folds)]))}
        # save predictions with metadata
        pdf = df[["session", "label", "src_ip", "dst_ip", "src_port", "dst_port", "timestamp"]].copy()
        pdf["prob"] = probs
        pdf["pred"] = (probs >= 0.5).astype(int)
        pdf.to_csv(OUT / f"loso_predictions_{tag}_{name}.csv", index=False)
    # FlowPic
    z = np.load(fp_npz)
    FX = z["X"].astype(np.float64); fy = z["y"].astype(int); fs = z["session"].astype(int)
    for name in ("flowpic_rf", "flowpic_mlp"):
        fac = lambda n=name: make_flowpic_model(n)
        folds = {}
        probs = np.zeros(len(fy))
        for held in sorted(set(fs)):
            tr = fs != held; te = fs == held
            _, prob = fit_predict(FX[tr], fy[tr], FX[te], fac)
            probs[te] = prob
            folds[str(int(held))] = metrics_dict(fy[te], prob)
        preds[name] = probs
        aucs = [folds[k]["roc_auc"] for k in sorted(folds)]
        res["flowpic"][name] = {"folds": folds, "auc_mean": float(np.mean(aucs)),
                                "auc_std": float(np.std(aucs)),
                                "acc_mean": float(np.mean([folds[k]["accuracy"] for k in sorted(folds)])),
                                "f1_mean": float(np.mean([folds[k]["f1"] for k in sorted(folds)]))}
        pdf = pd.DataFrame({"session": fs, "label": fy, "prob": probs,
                            "pred": (probs >= 0.5).astype(int)})
        pdf.to_csv(OUT / f"loso_predictions_{tag}_{name}.csv", index=False)
    write_json(OUT / f"loso_{tag}.json", res)
    # also cross s1->s2 metrics for all models
    cross = {"tag": tag, "tabular": {}, "flowpic": {}}
    tr = sessions == 1; te = sessions == 2
    for name in ("rf", "gbdt", "logreg"):
        m = make_model(name); m.fit(X[tr], y[tr]); prob = m.predict_proba(X[te])[:, 1]
        cross["tabular"][name] = metrics_dict(y[te], prob)
        cdf = df[te][["session", "label", "src_ip", "dst_ip", "src_port", "dst_port", "timestamp"]].copy()
        cdf["prob"] = prob; cdf["pred"] = (prob >= 0.5).astype(int)
        cdf.to_csv(OUT / f"cross_s1_s2_predictions_{tag}_{name}.csv", index=False)
    trf = fs == 1; tef = fs == 2
    for name in ("flowpic_rf", "flowpic_mlp"):
        m = make_flowpic_model(name); m.fit(FX[trf], fy[trf]); prob = m.predict_proba(FX[tef])[:, 1]
        cross["flowpic"][name] = metrics_dict(fy[tef], prob)
    write_json(OUT / f"cross_s1_s2_{tag}.json", cross)
    return res, preds

def prob_stats(y, prob):
    out = {"n": int(len(y))}
    for lab, label in ((0, "benign"), (1, "tunnel")):
        p = prob[y == lab]
        if len(p) == 0:
            out[label] = None; continue
        hist, edges = np.histogram(p, bins=10, range=(0, 1))
        out[label] = {
            "n": int(len(p)),
            "mean": float(np.mean(p)), "std": float(np.std(p)),
            "quantiles": {str(q): float(np.quantile(p, q)) for q in (0, .01, .05, .1, .25, .5, .75, .9, .95, .99, 1)},
            "in_0.1_0.9": float(np.mean((p >= .1) & (p <= .9))),
            "in_0.4_0.6": float(np.mean((p >= .4) & (p <= .6))),
            "hist10": hist.tolist(),
            "bin_edges": edges.tolist(),
        }
    return out

def error_analysis(df, feats, tag, model="logreg"):
    pdf = pd.read_csv(OUT / f"loso_predictions_{tag}_{model}.csv")
    if len(pdf) != len(df):
        raise RuntimeError("prediction length mismatch")
    y = df["label"].astype(int).to_numpy()
    prob = pdf["prob"].to_numpy()
    pred = (prob >= 0.5).astype(int)
    fp_mask = (y == 0) & (pred == 1)
    fn_mask = (y == 1) & (pred == 0)
    summary = {
        "tag": tag, "model": model,
        "prob_stats": prob_stats(y, prob),
        "confusion": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
        "fp_count": int(fp_mask.sum()), "fn_count": int(fn_mask.sum()),
        "fp_by_session": df.loc[fp_mask, "session"].value_counts().sort_index().to_dict(),
        "fn_by_session": df.loc[fn_mask, "session"].value_counts().sort_index().to_dict(),
    }
    # Save FP/FN rows with full features/metadata
    out_cols = [c for c in df.columns if c not in ("Unnamed: 0",)]
    fp_df = df.loc[fp_mask, out_cols].copy()
    fp_df["prob"] = prob[fp_mask]
    fn_df = df.loc[fn_mask, out_cols].copy()
    fn_df["prob"] = prob[fn_mask]
    fp_df.sort_values("prob", ascending=False).to_csv(OUT / f"errors_{tag}_{model}_fp.csv", index=False)
    fn_df.sort_values("prob", ascending=True).to_csv(OUT / f"errors_{tag}_{model}_fn.csv", index=False)
    # Feature medians of errors vs class medians; also top univariate features? use medians of all features
    if len(fp_df) or len(fn_df):
        med_all_benign = df[y == 0][feats].replace([np.inf, -np.inf], np.nan).fillna(0).median()
        med_all_tunnel = df[y == 1][feats].replace([np.inf, -np.inf], np.nan).fillna(0).median()
        cmp_rows = []
        for f in ["flow_duration", "flow_pkts_s", "flow_byts_s", "fwd_act_data_pkts", "fwd_psh_flags",
                  "flow_iat_max", "bwd_iat_max", "fin_flag_cnt", "down_up_ratio", "pkt_len_mean", "pkt_len_min", "pkt_len_max"]:
            if f not in df.columns: continue
            cmp_rows.append({
                "feature": f,
                "all_benign_median": float(med_all_benign[f]),
                "fp_median": float(fp_df[f].median()) if len(fp_df) else None,
                "all_tunnel_median": float(med_all_tunnel[f]),
                "fn_median": float(fn_df[f].median()) if len(fn_df) else None,
            })
        summary["feature_medians"] = cmp_rows
    # examples top confidence errors: 10 FP/FN sorted
    def example_rows(edf):
        rows = []
        for _, r in edf.head(10).iterrows():
            rows.append({
                "session": int(r["session"]), "label": int(r["label"]),
                "src_ip": str(r["src_ip"]), "dst_ip": str(r["dst_ip"]),
                "src_port": int(r["src_port"]), "dst_port": int(r["dst_port"]),
                "timestamp": str(r["timestamp"]), "prob": float(r["prob"]),
                "flow_duration": float(r["flow_duration"]),
                "flow_pkts_s": float(r["flow_pkts_s"]),
                "flow_byts_s": float(r["flow_byts_s"]),
                "fwd_act_data_pkts": float(r["fwd_act_data_pkts"]),
                "fwd_psh_flags": float(r["fwd_psh_flags"]),
                "flow_iat_max": float(r["flow_iat_max"]),
                "pkt_len_mean": float(r["pkt_len_mean"]),
            })
        return rows
    summary["fp_examples"] = example_rows(fp_df.sort_values("prob", ascending=False))
    summary["fn_examples"] = example_rows(fn_df.sort_values("prob", ascending=True))
    write_json(OUT / f"error_summary_{tag}_{model}.json", summary)
    return summary

def flowpic_prob_stats(tag):
    out = {}
    for name in ("flowpic_rf", "flowpic_mlp"):
        p = OUT / f"loso_predictions_{tag}_{name}.csv"
        if not p.exists(): continue
        df = pd.read_csv(p)
        out[name] = {"prob_stats": prob_stats(df["label"].to_numpy(), df["prob"].to_numpy()),
                     "confusion": confusion_matrix(df["label"], df["pred"], labels=[0, 1]).tolist(),
                     "fp": int(((df["label"] == 0) & (df["pred"] == 1)).sum()),
                     "fn": int(((df["label"] == 1) & (df["pred"] == 0)).sum())}
    write_json(OUT / f"flowpic_prob_stats_{tag}.json", out)
    return out

def main():
    t_all = time.time()
    write_json(OUT / "feature_groups.json", GROUPS)
    df3, feats3, fp3 = load_dataset(CYCLE3, "cycle3")
    dff, featsf, fpf = load_dataset(FINAL13, "active_final3")
    print("loaded cycle3", df3.shape, "final13", dff.shape, flush=True)
    # Stage 1
    ablation_dataset(CYCLE3, "cycle3", do_loso=True)
    ablation_dataset(FINAL13, "final13", do_loso=False)
    univariate_and_importance(df3, feats3)
    # Stage 2
    leakage_audit(df3, "cycle3")
    leakage_audit(dff, "active_final3")
    # Stage 3
    loso_full_models(df3, feats3, fp3, "cycle3")
    loso_full_models(dff, featsf, fpf, "final13")
    # Stage 4
    for model in ("rf", "gbdt", "logreg"):
        error_analysis(df3, feats3, "cycle3", model)
    error_analysis(dff, featsf, "final13", "logreg")
    flowpic_prob_stats("cycle3")
    flowpic_prob_stats("final13")
    print(f"ALL DONE in {time.time()-t_all:.1f}s", flush=True)

if __name__ == "__main__":
    main()
