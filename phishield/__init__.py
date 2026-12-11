"""Train + evaluate: baseline vs +TR features, mutation attack, adversarial retraining.
Usage: python -m phishield.train
"""
import json
import time

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import precision_score, recall_score

from .data import build, split, tr_test_set
from .features import FEATURE_NAMES, vectorize
from .mutate import MUTATIONS, mutate_all

THR = 0.5
GENERIC = [i for i, n in enumerate(FEATURE_NAMES) if not n.startswith("tr_")]
ALL = list(range(len(FEATURE_NAMES)))


def fit(X, y, cols):
    m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, random_state=0)
    m.fit(X[:, cols], y)
    return m


def metrics(m, X, y, cols, thr=THR):
    p = m.predict_proba(X[:, cols])[:, 1] >= thr
    fp = ((p == 1) & (y == 0)).sum()
    return {"precision": round(precision_score(y, p, zero_division=0), 4),
            "recall": round(recall_score(y, p), 4),
            "fpr": round(fp / max((y == 0).sum(), 1), 4)}


def main():
    df = build()
    tr, te = split(df)
    print(f"train={len(tr)} test={len(te)} | test phish={te.label.sum()} | domain overlap="
          f"{len(set(tr.domain) & set(te.domain))}")
    Xtr, ytr = vectorize(tr.url), tr.label.values
    Xte, yte = vectorize(te.url), te.label.values
    trs = tr_test_set()
    Xtr_tr, ytr_tr = vectorize(trs.url), trs.label.values
    res = {}

    # ablation: generic vs +Turkey features
    for name, cols in [("generic_only", GENERIC), ("generic+turkey", ALL)]:
        m = fit(Xtr, ytr, cols)
        res[name] = {"main_test": metrics(m, Xte, yte, cols), "tr_testset": metrics(m, Xtr_tr, ytr_tr, cols)}

    # mutation attack on full model
    cols = ALL
    base = fit(Xtr, ytr, cols)
    phish_te = te[te.label == 1].url.tolist()
    def evasion(model, urls, mode):
        X = vectorize(mutate_all(urls, mode, seed=1))
        return round(1 - (model.predict_proba(X[:, cols])[:, 1] >= THR).mean(), 4)
    res["attack_before"] = {"clean_miss": evasion(base, phish_te[:0] or phish_te, "mixed") * 0 + round(
        1 - (base.predict_proba(vectorize(phish_te)[:, cols])[:, 1] >= THR).mean(), 4)}
    for mode in list(MUTATIONS) + ["mixed"]:
        res["attack_before"][mode] = evasion(base, phish_te, mode)

    # adversarial retraining: add mutated copies of TRAIN phish only (never test)
    phish_tr = tr[tr.label == 1].url.tolist()
    aug = []
    for s in range(3):
        aug += mutate_all(phish_tr, "mixed", seed=100 + s)
    Xaug = np.vstack([Xtr, vectorize(aug)])
    yaug = np.concatenate([ytr, np.ones(len(aug))])
    robust = fit(Xaug, yaug, cols)
    res["attack_after"] = {"clean_miss": round(1 - (robust.predict_proba(vectorize(phish_te)[:, cols])[:, 1] >= THR).mean(), 4)}
    for mode in list(MUTATIONS) + ["mixed"]:
        res["attack_after"][mode] = evasion(robust, phish_te, mode)
    res["robust_clean_test"] = metrics(robust, Xte, yte, cols)
    res["robust_tr_testset"] = metrics(robust, Xtr_tr, ytr_tr, cols)

    # latency (python, single URL, feature extraction + predict)
    sample = te.url.tolist()[:300]
    t = time.perf_counter()
    for u in sample:
        robust.predict_proba(vectorize([u]))
    res["latency_ms_python_per_url"] = round((time.perf_counter() - t) / len(sample) * 1000, 3)

    json.dump(res, open("reports/results.json", "w"), indent=2)
    import pickle
    pickle.dump({"model": robust, "features": FEATURE_NAMES}, open("data/model.pkl", "wb"))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
