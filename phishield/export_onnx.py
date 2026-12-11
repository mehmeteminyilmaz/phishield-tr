"""Export the trained Layer-1 model to ONNX + shared meta.json for the browser extension.
Usage: python -m phishield.export_onnx
Needs: pip install skl2onnx onnx onnxruntime
"""
import json
import os
import pickle
import shutil

import numpy as np

from .brands import BRANDS, SUSPICIOUS_TLDS, TRAP_WORDS
from .explain import OPS, TEMPLATES, TEMPLATES_META
from .features import FEATURE_NAMES, vectorize

OUT = "extension/model"


def shap_priority(model, n_per_set=800):
    """Compute global mean |SHAP| and conditional positive SHAP when each template triggers."""
    import pandas as pd
    from .data import build
    _, test, tr_real, tr_synth = build()
    sample = pd.concat([
        test.sample(min(n_per_set, len(test)), random_state=0),
        tr_real.sample(min(n_per_set, len(tr_real)), random_state=0),
        tr_synth.sample(min(n_per_set, len(tr_synth)), random_state=0),
    ], ignore_index=True)
    X = vectorize(sample.url)
    try:
        import shap
        sv = shap.TreeExplainer(model).shap_values(X)
        sv = sv[1] if isinstance(sv, list) else sv
        global_imp = np.abs(sv).mean(axis=0)
    except Exception as e:  # noqa
        print("SHAP unavailable, using permutation importance:", e)
        from sklearn.inspection import permutation_importance
        imp = permutation_importance(model, X, sample.label.values, n_repeats=3, random_state=0).importances_mean
        sv = None
        global_imp = np.maximum(imp, 0)

    idx = {n_: i for i, n_ in enumerate(FEATURE_NAMES)}
    global_map = {n_: round(float(v), 5) for n_, v in zip(FEATURE_NAMES, global_imp)}
    cond_map = {}
    for feat, op, val, _ in TEMPLATES:
        j = idx[feat]
        col = X[:, j]
        mask = np.array([OPS[op](float(v), val) for v in col], dtype=bool)
        if sv is not None and mask.sum() >= 3:
            # Mean positive log-odds push toward phishing when this specific condition holds
            cond_map[feat] = round(float(np.maximum(sv[mask, j], 0).mean()), 5)
        else:
            cond_map[feat] = global_map[feat]

    json.dump({"global_mean_abs_shap": global_map, "conditional_positive_shap_when_triggered": cond_map},
              open("reports/feature_importance.json", "w"), indent=2)
    return cond_map


def main():
    from skl2onnx import to_onnx
    from skl2onnx.common.data_types import FloatTensorType
    import onnxruntime as ort

    bundle = pickle.load(open("models/phishield.pkl", "rb"))
    model = bundle["model"]
    os.makedirs(OUT, exist_ok=True)
    onx = to_onnx(model, initial_types=[("input", FloatTensorType([None, len(FEATURE_NAMES)]))],
                  options={id(model): {"zipmap": False}}, target_opset={"": 17, "ai.onnx.ml": 3})
    path = f"{OUT}/phishield.onnx"
    open(path, "wb").write(onx.SerializeToString())

    sess = ort.InferenceSession(path)
    X = vectorize(["http://turkiye-gov-giris.xyz/dogrula", "https://www.trendyol.com/urun/1",
                   "https://garant1-bbva.top/login", "https://github.com/"]).astype(np.float32)
    ref = model.predict_proba(X)[:, 1]
    out = sess.run(None, {"input": X})
    onnx_p = out[1][:, 1] if out[1].ndim == 2 else out[1]
    print("max |sklearn - onnx| =", float(np.abs(ref - onnx_p).max()))

    priority = shap_priority(model)
    templates = sorted(TEMPLATES_META, key=lambda t: -priority.get(t["feature"], 0))
    meta = {"priority": priority, "features": FEATURE_NAMES, "threshold": bundle["threshold"], "band": bundle["band"],
            "brands": BRANDS, "trap_words": TRAP_WORDS, "suspicious_tlds": sorted(SUSPICIOUS_TLDS),
            "templates": templates}
    json.dump(meta, open(f"{OUT}/meta.json", "w"), ensure_ascii=False, indent=1)
    shutil.copy("phishield/shield_patterns.json", f"{OUT}/shield_patterns.json")
    print("wrote", path, f"{os.path.getsize(path)/1024:.0f} KB")


if __name__ == "__main__":
    main()
