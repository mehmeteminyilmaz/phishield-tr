"""Writes extension/test/parity.json: URLs with Python features + sklearn probabilities, for the JS parity test."""
import json
import os
import pickle
import random

from phishield.data import build
from phishield.features import FEATURE_NAMES, extract, vectorize


def main():
    train, test, tr_real, synth = build()
    rng = random.Random(1)
    urls = (rng.sample(test.url.tolist(), 400) + rng.sample(tr_real.url.tolist(), 200) +
            rng.sample(synth.url.tolist(), 100) + [
        "http://turkiye-gov-giris.xyz/dogrula", "https://www.trendyol.com/urun/1", "http://garant1-bbva.dogrula.top/giris",
        "https://xn--trkiye-3ya.com/giriş", "http://1.2.3.4:8080/ptt/kargo", "https://e-devlet.gov.tr/login",
        "https://şifre-doğrula.com/İŞLEM", "ftp://example.com/x", "example.com", "http://user:pw@evil.com@a.com/x"])
    bundle = pickle.load(open("models/phishield.pkl", "rb"))
    X = vectorize(urls)
    p = bundle["model"].predict_proba(X)[:, 1]
    rows = [{"url": u, "features": extract(u), "p": float(pp)} for u, pp in zip(urls, p)]
    os.makedirs("extension/test", exist_ok=True)
    json.dump({"feature_names": FEATURE_NAMES, "rows": rows}, open("extension/test/parity.json", "w"), ensure_ascii=False)
    print(len(rows), "rows")


if __name__ == "__main__":
    main()
