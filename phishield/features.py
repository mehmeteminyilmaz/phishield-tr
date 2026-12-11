"""Layer-1 URL features: generic lexical + Turkey-specific."""
import math
import re
from urllib.parse import urlparse

from .brands import (BRANDS, OFFICIAL, RESTRICTED_TR_SUFFIXES, SUSPICIOUS_TLDS, TRAP_WORDS,
                     deleet, fold, registrable)

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    # sorted + rounded: set order is hash-randomised, which perturbs the last ulps and breaks float32 parity
    h = -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in sorted(set(s)))
    return round(h, 4)


def _parse(url: str):
    if "://" not in url:
        url = "http://" + url
    u = urlparse(url)
    return u, (u.hostname or "")


def _has_brand(text: str, b: str) -> bool:
    if len(b) <= 3:
        return bool(re.search(rf"(^|[^a-z0-9]){re.escape(b)}($|[^a-z0-9])", text))
    return b in text


def brand_hits(url: str):
    """Return (brand, is_official_domain) pairs mentioned in the URL."""
    u, host = _parse(url)
    reg = registrable(host)
    text = deleet(host + u.path)
    hits = []
    for b in BRANDS:
        if _has_brand(text, b) or reg in BRANDS[b]:
            hits.append((b, reg in BRANDS[b] or (reg in OFFICIAL and reg in BRANDS[b])))
    return hits


def extract(url: str) -> dict:
    u, host = _parse(url)
    reg = registrable(host)
    labels = host.split(".")
    tld = labels[-1] if labels else ""
    sub = ".".join(labels[:-len(reg.split("."))]) if len(labels) > len(reg.split(".")) else ""
    # Exclude query tracking parameters (?gs_lcrp=..., ?utm_..., ?fbclid=...) from path/URL length & entropy
    # so search engines, analytics links, and e-commerce filters do not trigger length/entropy false alarms.
    path = u.path
    base_url = f"{u.scheme}://{host}{path}"
    n_params = min(u.query.count("&") + (1 if u.query else 0), 10)
    f = {
        "len_url": len(base_url), "len_host": len(host), "len_path": len(path),
        "n_dots": host.count("."), "n_subdomains": len(sub.split(".")) if sub else 0,
        "n_hyphens_host": host.count("-"), "n_digits_host": sum(c.isdigit() for c in host),
        "digit_ratio_url": sum(c.isdigit() for c in base_url) / max(len(base_url), 1),
        "has_ip": int(bool(IP_RE.match(host))), "has_at": int("@" in url),
        "is_https": int(u.scheme == "https"), "has_port": int(u.port not in (None, 80, 443)) if _safe_port(u) else 0,
        "n_params": n_params,
        "entropy_host": _entropy(reg.split(".")[0]), "entropy_path": _entropy(path),
        "susp_tld": int(tld in SUSPICIOUS_TLDS), "is_tr_tld": int(tld == "tr"),
        "is_restricted_tr": int(host.endswith(RESTRICTED_TR_SUFFIXES)),
        "has_punycode": int("xn--" in host),
        "non_ascii": int(any(ord(c) > 127 for c in base_url)),
        "double_slash_path": int("//" in u.path),
        "has_shortener": int(reg in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd"}),
    }
    # ---- Turkey-specific ----
    folded = deleet(host + u.path)
    hits = brand_hits(url)
    f["tr_brand_count"] = len(hits)
    f["tr_brand_in_sub_or_path"] = int(any(not off for _, off in hits))
    f["tr_brand_official"] = int(any(off for _, off in hits))
    f["tr_brand_mismatch"] = int(bool(hits) and not any(off for _, off in hits))
    f["tr_brand_in_path_only"] = int(any(_has_brand(deleet(u.path), deleet(b)) and not _has_brand(deleet(host), deleet(b))
                                         for b, _ in hits))
    f["tr_trap_words"] = sum(w in folded for w in TRAP_WORDS)
    f["tr_trap_in_host"] = sum(w in deleet(host) for w in TRAP_WORDS)
    # homoglyph / leet: URL text differs after de-leet and a brand appears only after it
    plain = fold(host + u.path)
    f["tr_leet_brand"] = int(any(_has_brand(folded, b) and not _has_brand(plain, b) for b in BRANDS))
    f["tr_tr_chars"] = int(any(c in url for c in "ıİşŞğĞüÜöÖçÇ"))
    f["tr_fake_gov"] = int(("gov" in host or "devlet" in folded) and not host.endswith("gov.tr"))
    f["tr_tr_in_foreign_tld"] = int(bool(re.search(r"(^|[.-])tr([.-]|$)", host)) and tld != "tr")
    return f


def _safe_port(u):
    try:
        u.port
        return True
    except ValueError:
        return False


FEATURE_NAMES = list(extract("http://example.com/").keys())


def vectorize(urls):
    import numpy as np
    rows = []
    for u in urls:
        f = extract(u)
        rows.append([f[k] for k in FEATURE_NAMES])
    return np.array(rows, dtype=np.float32)
