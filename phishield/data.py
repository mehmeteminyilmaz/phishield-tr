"""Dataset assembly.
Real: Tranco (benign), OpenPhish (phish) if data/raw_urls.csv exists.
Synthetic: parametric phishing generator (generic + Turkey brand-impersonation) and
benign URLs with realistic paths (to avoid 'has a path => phishing' leakage).
SYNTHETIC DATA IS NOT A SUBSTITUTE FOR REAL FEEDS; see README limitations.
"""
import os
import random
import string

import pandas as pd

from .brands import BRANDS, TRAP_WORDS, fold, registrable

WORDS = ["secure", "login", "verify", "update", "account", "support", "portal", "service",
         "online", "mobile", "help", "web", "pay", "id", "check", "confirm", "customer"]
TR_WORDS = ["giris", "dogrula", "guncelle", "hesabim", "musteri", "sifre", "askiya", "borc",
            "odeme", "kargo", "teslimat", "iade", "kampanya", "cekilis", "randevu", "onay"]
TLDS_BAD = ["xyz", "top", "click", "icu", "site", "online", "cfd", "sbs", "shop", "live", "vip", "buzz", "com", "net", "info", "tk"]
FREE_HOST = ["000webhostapp.com", "workers.dev", "blogspot.com", "weebly.com", "web.app", "github.io", "netlify.app"]
BENIGN_PATHS = ["", "/", "/login", "/giris", "/hesabim", "/urun/{n}", "/kategori/{w}", "/blog/{w}-{w2}",
                "/search?q={w}", "/haber/{n}", "/odeme", "/iletisim", "/index.html", "/account/settings"]


def _rs(n=6):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _brand():
    return random.choice(list(BRANDS))


def phish_url(turkey: bool) -> str:
    b = _brand() if turkey else random.choice(["paypal", "microsoft", "google", "binance"])
    w = random.choice(TR_WORDS if turkey else WORDS)
    tld = random.choice(TLDS_BAD)
    style = random.choice(["sub", "host", "path", "free", "ip", "leet", "tr_tld"])
    path = random.choice(["", "/", f"/{w}", f"/{w}/{_rs(8)}.php", f"/{b}/{w}.html", f"/wp-content/{_rs(5)}/{w}.php?id={_rs(10)}"])
    if style == "sub":
        return f"https://{b}.{w}.{_rs(7)}.{tld}{path}"
    if style == "host":
        return f"http://{b}-{w}{random.choice(['', '-' + _rs(3), str(random.randint(1, 99))])}.{tld}{path}"
    if style == "path":  # compromised-looking domain, brand only in path
        return f"http://{_rs(8)}.{random.choice(['com', 'net', 'org'])}/{b}/{w}{path}"
    if style == "free":
        return f"https://{b}-{w}-{_rs(4)}.{random.choice(FREE_HOST)}{path}"
    if style == "ip":
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{b}/{w}{path}"
    if style == "leet":
        lb = b.replace("o", "0").replace("i", "1").replace("a", "4")
        return f"https://{lb}-{w}.{tld}{path}"
    return f"https://{b}.com.tr.{_rs(6)}.{tld}{path}" if turkey else f"https://{b}-{w}.{tld}{path}"


def benign_url(domain: str) -> str:
    p = random.choice(BENIGN_PATHS).format(n=random.randint(1, 99999), w=random.choice(WORDS), w2=random.choice(WORDS))
    h = random.choice(["", "www."])
    return f"https://{h}{domain}{p}"


def official_urls(n):
    ds = sorted({d for v in BRANDS.values() for d in v})
    return [benign_url(random.choice(ds)) for _ in range(n)]


def build(n_synth_phish=6000, n_benign=12000, seed=7):
    random.seed(seed)
    rows = []
    raw = "data/raw_urls.csv"
    real_ph = 0
    if os.path.exists(raw):
        d = pd.read_csv(raw)
        d = d[~d.url.astype(str).str.contains("<|>|\"| ", regex=True)]
        ph = d[d.label == 1]
        for u, s in zip(ph.url, ph.source):
            rows.append((u if "://" in u else "http://" + u, 1, s, 0.5))
            real_ph += 1
        be = d[d.label == 0].sample(min(n_benign, (d.label == 0).sum()), random_state=seed)
        for dom in be.url:
            rows.append((benign_url(dom), 0, "tranco+synthetic_path", random.random()))
    else:
        base = [f"{random.choice(WORDS)}{_rs(5)}.{random.choice(['com', 'net', 'org', 'com.tr'])}" for _ in range(n_benign)]
        rows += [(benign_url(x), 0, "synthetic_benign", random.random()) for x in base]
    # real Turkish official-brand URLs as benign
    rows += [(u, 0, "official_tr", random.random()) for u in official_urls(600)]
    for i in range(n_synth_phish):
        turkey = random.random() < 0.5
        rows.append((phish_url(turkey), 1, "synthetic_tr" if turkey else "synthetic_generic", random.random()))
    df = pd.DataFrame(rows, columns=["url", "label", "source", "ts"])
    df["host"] = df.url.map(lambda u: u.split("://")[-1].split("/")[0].split(":")[0])
    df["domain"] = df.host.map(registrable)
    return df


def tr_test_set(n=1500, seed=99):
    """Separate synthetic Turkey test set (brand-impersonation phish + official/benign TR)."""
    random.seed(seed)
    ph = [phish_url(True) for _ in range(n)]
    be = official_urls(n // 2) + [benign_url(f"{random.choice(WORDS)}{_rs(4)}.com.tr") for _ in range(n // 2)]
    return pd.DataFrame({"url": ph + be, "label": [1] * len(ph) + [0] * len(be)})


def split(df, test_frac=0.25, seed=7):
    """Domain-disjoint AND time-aware: phish split by timestamp (latest = test); benign by domain hash.
    Any domain appearing in test is removed from train."""
    df = df.sort_values("ts").reset_index(drop=True)
    cut = df.ts.quantile(1 - test_frac)
    test = df[df.ts >= cut]
    train = df[(df.ts < cut) & ~df.domain.isin(set(test.domain))]
    return train, test
