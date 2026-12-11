"""Train + evaluate Layer 1. Usage: python -m phishield.train
Writes reports/results.json, models/phishield.pkl (and ONNX via phishield.export_onnx).
"""
import json
import os
import pickle
import random
import time

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, precision_score, recall_score, roc_auc_score

from .data import build, stats
from .features import FEATURE_NAMES, vectorize
from .mutate import MUTATIONS, mutate, mutate_all

GENERIC = [i for i, n in enumerate(FEATURE_NAMES) if not n.startswith("tr_")]
ALL = list(range(len(FEATURE_NAMES)))


def host_only(u):
    p = u.split("://", 1)
    rest = p[-1].split("/", 1)[0]
    return (p[0] + "://" if len(p) > 1 else "http://") + rest + "/"


def fit(X, y, cols, seed=0):
    m = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, max_leaf_nodes=31,
                                       l2_regularization=1.0, random_state=seed)
    m.fit(X[:, cols], y)
    return m


def proba(m, X, cols):
    return m.predict_proba(X[:, cols])[:, 1]


def metrics(p, y, thr):
    pred = p >= thr
    neg = max((y == 0).sum(), 1)
    return {"precision": round(float(precision_score(y, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y, pred)), 4),
            "fpr": round(float(((pred == 1) & (y == 0)).sum() / neg), 5),
            "roc_auc": round(float(roc_auc_score(y, p)), 4),
            "pr_auc": round(float(average_precision_score(y, p)), 4)}


def pick_threshold(p, y, max_fpr=0.005):
    best = 0.5
    for t in np.linspace(0.05, 0.99, 95):
        if ((p >= t) & (y == 0)).sum() / max((y == 0).sum(), 1) <= max_fpr:
            return float(t)
    return best


def miss(m, urls, cols, thr, mode="mixed", seed=1):
    X = vectorize(mutate_all(urls, mode, seed=seed))
    return round(float(1 - (proba(m, X, cols) >= thr).mean()), 4)


def adaptive_miss(m, urls, cols, thr, tries=20, seed=5):
    """Query-based black-box attacker: up to `tries` random mutation chains per URL, keep any that evades."""
    rng = random.Random(seed)
    evaded = np.zeros(len(urls), bool)
    for _ in range(tries):
        X = vectorize([mutate(u, rng) for u in urls])
        evaded |= proba(m, X, cols) < thr
    return round(float(evaded.mean()), 4)


def main():
    os.makedirs("reports", exist_ok=True)
    os.makedirs("models", exist_ok=True)
    train, test, tr_real, tr_synth = build()
    res = {"data": stats(train, test, tr_real, tr_synth), "time": time.strftime("%Y-%m-%d")}
    print(json.dumps(res["data"]))

    # validation (latest 15% by time, domain-disjoint from the fitting part) for threshold selection
    cutv = np.quantile(train.ts, 0.85)
    fit_df = train[train.ts < cutv]
    val_df = train[train.ts >= cutv]
    val_df = val_df[~val_df.domain.isin(set(fit_df.domain))]

    V = {k: vectorize(d.url) for k, d in [("fit", fit_df), ("val", val_df), ("train", train), ("test", test),
                                          ("trr", tr_real), ("trs", tr_synth)]}
    y = {"fit": fit_df.label.values, "val": val_df.label.values, "train": train.label.values,
         "test": test.label.values, "trr": tr_real.label.values, "trs": tr_synth.label.values}

    # ---- ablation ----
    res["ablation"] = {}
    for name, cols in [("generic", GENERIC), ("generic+turkey", ALL)]:
        m = fit(V["fit"], y["fit"], cols)
        thr = pick_threshold(proba(m, V["val"], cols), y["val"])
        mt = fit(V["train"], y["train"], cols)
        res["ablation"][name] = {"threshold": round(thr, 3),
                                 "main_test": metrics(proba(mt, V["test"], cols), y["test"], thr),
                                 "tr_real": metrics(proba(mt, V["trr"], cols), y["trr"], thr),
                                 "tr_synthetic": metrics(proba(mt, V["trs"], cols), y["trs"], thr)}
        print(name, json.dumps(res["ablation"][name]))

    # ---- host-only (no path/query) leakage check ----
    cols = ALL
    Xh_tr, Xh_te = vectorize([host_only(u) for u in train.url]), vectorize([host_only(u) for u in test.url])
    mh = fit(Xh_tr, y["train"], cols)
    thr_h = res["ablation"]["generic+turkey"]["threshold"]
    res["host_only_main_test"] = metrics(proba(mh, Xh_te, cols), y["test"], thr_h)

    # ---- adversarial mutation: before / after ----
    def attack_report(model, thr, urls):
        """Evasion among phishing URLs the model detects when clean (so the number isolates the attack)."""
        det = [u for u, p in zip(urls, proba(model, vectorize(urls), cols)) if p >= thr]
        r = {"clean_recall_on_sample": round(len(det) / len(urls), 4), "n_detected_clean": len(det)}
        for mode in list(MUTATIONS) + ["mixed"]:
            r[mode] = miss(model, det, cols, thr, mode, seed=2)
        r["adaptive_20_queries"] = adaptive_miss(model, det, cols, thr, seed=9)
        return r

    cols = ALL
    base = fit(V["train"], y["train"], cols)
    thr = res["ablation"]["generic+turkey"]["threshold"]
    phish_te = test[test.label == 1].url.tolist()
    sub = random.Random(0).sample(phish_te, min(2000, len(phish_te)))
    res["attack_before"] = attack_report(base, thr, sub)

    def augment(df, seeds):
        ph = df[df.label == 1].url.tolist()
        urls = []
        for s in seeds:
            urls += mutate_all(ph, "mixed", seed=100 + s)  # attacker-style variants of KNOWN phishing only
        return vectorize(urls), np.ones(len(urls))

    Xa, ya = augment(fit_df, [0, 1, 2])
    rob_fit = fit(np.vstack([V["fit"], Xa]), np.concatenate([y["fit"], ya]), cols)
    thr_r = pick_threshold(proba(rob_fit, V["val"], cols), y["val"])   # same FPR budget as baseline
    Xa, ya = augment(train, [0, 1, 2])
    robust = fit(np.vstack([V["train"], Xa]), np.concatenate([y["train"], ya]), cols)
    res["robust_threshold"] = round(thr_r, 3)
    res["attack_after"] = attack_report(robust, thr_r, sub)             # attack seeds differ from training seeds
    res["robust_main_test"] = metrics(proba(robust, V["test"], cols), y["test"], thr_r)
    res["robust_tr_real"] = metrics(proba(robust, V["trr"], cols), y["trr"], thr_r)
    res["robust_tr_synthetic"] = metrics(proba(robust, V["trs"], cols), y["trs"], thr_r)
    thr = thr_r
    # ---- latency (python) ----
    sample = test.url.tolist()[:500]
    t = time.perf_counter()
    for u in sample:
        robust.predict_proba(vectorize([u]))
    res["latency_ms_python_per_url"] = round((time.perf_counter() - t) / len(sample) * 1000, 3)

    json.dump(res, open("reports/results.json", "w"), indent=2)
    pickle.dump({"model": robust, "features": FEATURE_NAMES, "threshold": thr,
                 "band": [round(thr * 0.4, 3), thr]}, open("models/phishield.pkl", "wb"))
    print(json.dumps({k: v for k, v in res.items() if k not in ("data", "ablation")}, indent=1))


if __name__ == "__main__":
    main()
