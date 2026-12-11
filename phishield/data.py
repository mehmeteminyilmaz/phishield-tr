"""Dataset assembly from REAL feeds (data/raw/*) plus a brand-disjoint Turkish impersonation benchmark.

Datasets returned by `build()`:
  1. `train` / `test` (Main real benchmark):
       Real PhishTank (timestamped) + OpenPhish + half of real Phishing.Database TR domains
       vs Tranco top domains (with realistic paths) + official Turkish brand URLs,
       plus 1,800 synthetic impersonations restricted to `TRAIN_TR_BRANDS` (13 brands) to compensate
       for USOM's bot-challenge gate on automated downloads.
       Split: phishing by submission time (latest 25% = `test`, no synthetic rows in `test`);
       benign by registrable domain; **zero domain overlap** between `train` and `test`.
  2. `tr_real` (Real Turkey benchmark):
       Held-out 50% of real Phishing.Database TR-related domains vs held-out real `.tr` Tranco domains
       (100% real URLs, zero domain overlap with `train`).
  3. `tr_synth` (Brand-disjoint Turkey impersonation stress set):
       Impersonations of `HELD_OUT_TR_BRANDS` (13 Turkish banks, carriers, marketplaces **never** used
       in `tr_brand_aug`) vs official domains of those held-out brands + real/clean `.com.tr` URLs.
"""
import os
import random
import re
import string
import zipfile

import numpy as np
import pandas as pd

from .brands import BRANDS, deleet, registrable
from .features import _has_brand, _parse

RAW = "data/raw"
WORDS = ["secure", "login", "verify", "update", "account", "support", "portal", "service",
         "online", "mobile", "help", "web", "pay", "id", "check", "confirm", "customer"]
BENIGN_WORDS = ["news", "products", "docs", "guide", "about", "team", "careers", "events",
                "media", "research", "pricing", "status", "terms", "privacy", "catalog"]
TR_WORDS = ["giris", "dogrula", "guncelle", "hesabim", "musteri", "sifre", "askiya", "borc",
            "odeme", "kargo", "teslimat", "iade", "kampanya", "cekilis", "randevu", "onay"]
TLDS_BAD = ["xyz", "top", "click", "icu", "site", "online", "cfd", "sbs", "shop", "live", "vip", "buzz", "com", "net", "info", "tk"]
FREE_HOST = ["000webhostapp.com", "workers.dev", "blogspot.com", "weebly.com", "web.app", "github.io", "netlify.app"]

BENIGN_PATHS_GLOBAL = [
    "", "/", "/", "/", "/about", "/contact", "/login", "/index.html", "/account/settings",
    "/news/{n}", "/products/{n}", "/p/{n}", "/blog/{w}-{w2}", "/docs/{w}",
    "/category/{w}", "/search?q={w}", "/en/{w}/{w2}", "/help/{w}",
    "/{u}/{w}-{w2}", "/{u}/{w}-{w2}/blob/main/README.md", "/{u}/{w}-{w2}/issues/{n}",
    "/watch?v={vid}", "/shorts/{vid}", "/dp/{vid}?ref={w}",
    "/articles/2026/{m}/{w}-{w2}-{w3}-{n}", "/@{u}/{w}-{w2}-{vid}",
    "/{w}/{w2}?utm_source={w3}&utm_medium=web",
    "/search?q={w}+{w2}+{u}&oq={w}+{w2}&gs_lcrp={vid}{vid}&sourceid=chrome&ie=UTF-8",
    "/search?q={w}&rlz=1C1GCEU&oq={w}&gs_lcrp={vid}&sclient=gws-wiz&ved={vid}&ei={vid}&uact=5",
    "/chat/{uuid}", "/c/{uuid}", "/app/{vid}", "/drive/{vid}{vid}?usp=sharing",
    "/mail/u/0/", "/console/home?region=eu-central-1&state={vid}&hashArgs={w}",
]
BENIGN_PATHS_TR = [
    "", "/", "/", "/iletisim", "/hakkimizda", "/giris", "/hesabim",
    "/urun/{n}", "/haber/{n}", "/kategori/{w}", "/blog/{w}-{w2}",
    "/{w}-{w2}-p-{n}", "/ilan/{w}-{w2}-{n}/detay", "/ara?q={w}",
    "/sr?q={w}+{w2}&qt={w}&st={w}&os=1&sst=BEST_SELLER&pi=2",
    "/oibs/std/login.aspx", "/tr/duyuru/{n}", "/akademik/{u}",
    "/search?q={w}+{u}&oq={w}&gs_lcrp={vid}{vid}&sourceid=chrome&ie=UTF-8",
]

GLOBAL_BRANDS = {
    "paypal", "microsoft", "google", "binance", "youtube", "github", "amazon",
    "apple", "linkedin", "instagram", "facebook", "chatgpt", "claude",
    "huggingface", "kaggle", "wikipedia",
}
TR_BRAND_LIST = sorted(b for b in BRANDS if b not in GLOBAL_BRANDS)
# Strict 50/50 brand split: training augmentation never touches HELD_OUT_TR_BRANDS
TRAIN_TR_BRANDS = [
    "edevlet", "turkiye", "ptt", "garanti", "isbank", "ziraat",
    "trendyol", "n11", "yurticikargo", "turkcell", "getir", "thy", "enpara",
]
HELD_OUT_TR_BRANDS = [b for b in TR_BRAND_LIST if b not in set(TRAIN_TR_BRANDS)]


def is_tr_related(u: str) -> bool:
    """Match `.tr` host or a Turkish brand token in host+path (ignores random query hashes)."""
    parsed, host = _parse(u)
    if host.endswith(".tr"):
        return True
    hp = deleet(host + parsed.path)
    return any(_has_brand(hp, b) for b in TR_BRAND_LIST) or "edevlet" in hp or "e-devlet" in hp


def group_key(host, shared):
    """Domain-disjoint split key. Shared hosting (workers.dev, blogspot.com...) -> use full host."""
    r = registrable(host)
    return host if r in shared else r


def _rs(n=6):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _rvid(rng, n=11):
    alphabet = string.ascii_letters + string.digits + "_-"
    return "".join(rng.choices(alphabet, k=n))


BENIGN_SUBS = ["", "", "", "www.", "www.", "www.", "mail.", "app.", "portal.", "obs.", "docs.", "console.", "giris."]


def benign_url(domain, rng=random):
    is_tr = domain.endswith(".tr") or any(domain in BRANDS[b] for b in TR_BRAND_LIST)
    paths = BENIGN_PATHS_TR if is_tr else BENIGN_PATHS_GLOBAL
    uuid = f"{_rs(8)}-{_rs(4)}-4{_rs(3)}-a{_rs(3)}-{_rs(12)}"
    p = rng.choice(paths).format(
        n=rng.randint(1, 999999),
        m=rng.randint(1, 12),
        w=rng.choice(BENIGN_WORDS),
        w2=rng.choice(BENIGN_WORDS),
        w3=rng.choice(BENIGN_WORDS),
        u="".join(rng.choices(string.ascii_lowercase, k=rng.randint(5, 14))),
        vid=_rvid(rng, 11),
        uuid=uuid,
    )
    sub = rng.choice(BENIGN_SUBS) if rng.random() < 0.25 else rng.choice(["", "www."])
    return f"https://{sub}{domain}{p}"


def official_urls(n, brands=None):
    bset = brands if brands is not None else list(BRANDS)
    ds = sorted({d for b in bset for d in BRANDS[b]})
    return [benign_url(random.choice(ds)) for _ in range(n)]


def phish_url(turkey: bool, brand_pool=None) -> str:
    """Parametric brand-impersonation URL generator."""
    pool = brand_pool or (TR_BRAND_LIST if turkey else sorted(GLOBAL_BRANDS))
    b = random.choice(pool)
    w = random.choice(TR_WORDS if turkey else WORDS)
    tld = random.choice(TLDS_BAD)
    style = random.choice(["sub", "host", "path", "free", "ip", "leet", "tr_tld"])
    path = random.choice(["", "/", f"/{w}", f"/{w}/{_rs(8)}.php", f"/{b}/{w}.html", f"/wp-content/{_rs(5)}/{w}.php?id={_rs(10)}"])
    if style == "sub":
        return f"https://{b}.{w}.{_rs(7)}.{tld}{path}"
    if style == "host":
        return f"http://{b}-{w}{random.choice(['', '-' + _rs(3), str(random.randint(1, 99))])}.{tld}{path}"
    if style == "path":
        return f"http://{_rs(8)}.{random.choice(['com', 'net', 'org'])}/{b}/{w}{path}"
    if style == "free":
        return f"https://{b}-{w}-{_rs(4)}.{random.choice(FREE_HOST)}{path}"
    if style == "ip":
        return f"http://{'.'.join(str(random.randint(1, 254)) for _ in range(4))}/{b}/{w}{path}"
    if style == "leet":
        return f"https://{b.replace('o', '0').replace('i', '1').replace('a', '4')}-{w}.{tld}{path}"
    return f"https://{b}.com.tr.{_rs(6)}.{tld}{path}"


def _host(u):
    return u.split("://")[-1].split("/")[0].split("?")[0].split("@")[-1].split(":")[0].lower()


def _clean(urls):
    ok = []
    for u in urls:
        u = str(u).strip()
        if not u or len(u) > 400 or any(c in u for c in " <>\"'"):
            continue
        if not re.match(r"^https?://", u):
            continue
        ok.append(u)
    return ok


def load_phishtank():
    p = f"{RAW}/phishtank.csv"
    if not os.path.exists(p):
        return pd.DataFrame(columns=["url", "ts", "target", "source"])
    d = pd.read_csv(p, usecols=["url", "submission_time", "target"])
    d["ts"] = pd.to_datetime(d.submission_time, utc=True, errors="coerce")
    d = d.dropna(subset=["ts"])
    d["source"] = "phishtank"
    return d[["url", "ts", "target", "source"]]


def load_lines(name, source):
    p = f"{RAW}/{name}"
    if not os.path.exists(p):
        return pd.DataFrame(columns=["url", "source"])
    with open(p, encoding="utf-8", errors="ignore") as f:
        return pd.DataFrame({"url": _clean(f.read().split()), "source": source})


def load_tranco():
    p = f"{RAW}/tranco.zip"
    if not os.path.exists(p):
        return []
    z = zipfile.ZipFile(p)
    return [l.split(",")[1] for l in z.read("top-1m.csv").decode().splitlines()]


def real_tr_phish(limit=6000, seed=3):
    d = load_lines("phishing_database.txt", "phishing_database")
    if os.path.exists(f"{RAW}/usom.txt"):
        u = load_lines("usom.txt", "usom")
        d = pd.concat([d, u], ignore_index=True)
    d = d[d.url.map(is_tr_related)]
    return d.drop_duplicates("url").sample(min(limit, len(d)), random_state=seed)


def build(n_benign=60000, n_tr_aug=1800, seed=7, test_frac=0.25):
    """Returns (train, test, tr_real_test, tr_heldout_brand_test)."""
    random.seed(seed)
    rng = random.Random(seed)
    tr_all = load_tranco()
    if not tr_all:
        raise SystemExit("data/raw missing: run `python -m phishield.fetch_data` first")

    pt = load_phishtank()
    op = load_lines("openphish.txt", "openphish")
    pt = pt[pt.url.map(lambda u: bool(re.match(r"^https?://", str(u))) and len(str(u)) < 400)]
    t_max = pt.ts.max()
    op["ts"] = t_max  # freshest
    phish = pd.concat([pt[["url", "ts", "source"]], op[["url", "ts", "source"]]]).drop_duplicates("url")
    phish["label"] = 1
    phish["ts"] = phish.ts.astype("int64") // 10**9

    # benign: top-N Tranco + real .tr domains; reserve half of .tr for the real-TR test
    top = tr_all[:n_benign]
    tr_dom = [d for d in tr_all if d.endswith(".tr")][:8000]
    tr_dom_set = set(tr_dom)
    tr_hold = set(rng.sample(sorted(tr_dom_set), len(tr_dom_set) // 2))
    benign_dom = [d for d in dict.fromkeys(top + tr_dom) if d not in tr_hold]
    lo, hi = int(phish.ts.min()), int(phish.ts.max())
    benign = pd.DataFrame({"url": [benign_url(d, rng) for d in benign_dom],
                           "ts": [rng.randint(lo, hi) for _ in benign_dom],
                           "source": "tranco", "label": 0})
    off_train = pd.DataFrame({"url": official_urls(1800, TRAIN_TR_BRANDS + list(GLOBAL_BRANDS)),
                              "ts": [rng.randint(lo, int(lo + 0.7 * (hi - lo))) for _ in range(1800)],
                              "source": "official_tr", "label": 0})
    df = pd.concat([phish, benign, off_train], ignore_index=True)
    counts = df[df.label == 1].url.map(lambda u: registrable(_host(u))).value_counts()
    shared = set(counts[counts > 30].index)
    df["domain"] = df.url.map(lambda u: group_key(_host(u), shared))

    cut = np.quantile(df[df.label == 1].ts, 1 - test_frac)
    bdoms = sorted(df[df.label == 0].domain.unique())
    test_b = set(rng.sample(bdoms, int(len(bdoms) * test_frac)))
    test = df[((df.label == 1) & (df.ts >= cut)) | ((df.label == 0) & df.domain.isin(test_b))]
    td = set(test.domain)
    train = df[~df.index.isin(test.index) & ~df.domain.isin(td)]
    train = train[~((train.label == 1) & (train.ts >= cut))]

    # Real TR phishing from Phishing.Database (and USOM if present): split domains 50/50 between train & tr_real test
    trp = real_tr_phish()
    trp = trp[~trp.url.isin(set(df.url))].copy()
    trp["domain"] = trp.url.map(lambda u: group_key(_host(u), shared))
    trp = trp[~trp.domain.isin(td)]
    trp_doms = sorted(trp.domain.unique())
    trp_test_doms = set(rng.sample(trp_doms, len(trp_doms) // 2))
    trp_train = trp[~trp.domain.isin(trp_test_doms) & ~trp.domain.isin(td)].copy()
    trp_test = trp[trp.domain.isin(trp_test_doms) & ~trp.domain.isin(set(train.domain))].copy()

    trp_train["label"] = 1
    trp_train["ts"] = [rng.randint(lo, int(cut) - 1) for _ in range(len(trp_train))]

    # Brand-disjoint Turkish impersonation training augmentation (ONLY TRAIN_TR_BRANDS, never HELD_OUT_TR_BRANDS)
    aug_urls = [phish_url(True, brand_pool=TRAIN_TR_BRANDS) for _ in range(n_tr_aug)]
    aug_df = pd.DataFrame({
        "url": aug_urls,
        "ts": [rng.randint(lo, int(cut) - 1) for _ in range(len(aug_urls))],
        "source": "tr_brand_aug",
        "label": 1,
    })
    aug_df["domain"] = aug_df.url.map(lambda u: group_key(_host(u), shared))
    aug_df = aug_df[~aug_df.domain.isin(td) & ~aug_df.domain.isin(trp_test_doms)]

    train = pd.concat([train, trp_train[["url", "ts", "source", "label", "domain"]], aug_df], ignore_index=True)

    # Real TR test set: 100% real URLs (held-out Phishing.Database TR domains + held-out real .tr Tranco domains)
    trp_test["label"] = 1
    trb = pd.DataFrame({"url": [benign_url(d, rng) for d in sorted(tr_hold)], "label": 0, "source": "tranco_tr"})
    trb["domain"] = trb.url.map(lambda u: registrable(_host(u)))
    trb = trb[~trb.domain.isin(set(train.domain))]
    tr_real = pd.concat([trp_test[["url", "label", "source", "domain"]], trb], ignore_index=True)

    # Held-out-brand Turkish impersonation stress set (13 unseen Turkish brands vs official + clean .com.tr)
    random.seed(99)
    n = 1500
    hold_tr_benign_doms = [d for d in sorted(tr_hold) if d.endswith(".com.tr")][: n // 2]
    extra_needed = (n // 2) - len(hold_tr_benign_doms)
    synth_benign = (official_urls(n // 2, HELD_OUT_TR_BRANDS) +
                    [benign_url(d) for d in hold_tr_benign_doms] +
                    [benign_url(f"{random.choice(BENIGN_WORDS)}{_rs(4)}.com.tr") for _ in range(max(0, extra_needed))])
    synth_phish = [phish_url(True, brand_pool=HELD_OUT_TR_BRANDS) for _ in range(n)]
    synth = pd.DataFrame({
        "url": synth_phish + synth_benign[:n],
        "label": [1] * n + [0] * n,
    })
    return train.reset_index(drop=True), test.reset_index(drop=True), tr_real.reset_index(drop=True), synth


def stats(train, test, tr_real, synth):
    return {
        "train": {"n": len(train), "phish": int(train.label.sum()), "sources": train.source.value_counts().to_dict()},
        "test": {"n": len(test), "phish": int(test.label.sum())},
        "tr_real": {"n": len(tr_real), "phish": int(tr_real.label.sum())},
        "tr_heldout_brands_test": {"n": len(synth), "phish": int(synth.label.sum()), "held_out_brands": HELD_OUT_TR_BRANDS},
        "domain_overlap_train_test": len(set(train.domain) & set(test.domain)),
        "domain_overlap_train_tr_real": len(set(train.domain) & set(tr_real.domain)),
    }
