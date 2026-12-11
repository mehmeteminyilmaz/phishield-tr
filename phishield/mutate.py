"""Mutation engine: black-box evasion attacks in URL space against Layer-1."""
import random
import re
from urllib.parse import urlparse

from .brands import registrable

BENIGN_WORDS = ["google", "wikipedia", "amazon", "microsoft", "github", "haber", "blog", "news",
                "forum", "shop", "mail", "docs", "cdn", "static", "images", "support"]
HOMO = {"o": "0", "i": "1", "l": "1", "a": "4", "e": "3", "s": "5"}


def _split(url):
    u = urlparse(url if "://" in url else "http://" + url)
    return u.scheme, u.netloc, u.path or "", ("?" + u.query) if u.query else ""


def add_benign_words(url, rng):
    s, h, p, q = _split(url)
    w = rng.sample(BENIGN_WORDS, 2)
    return f"{s}://{h}{p}/{w[0]}/{w[1]}{q}" if rng.random() < .5 else f"{s}://{w[0]}-{h}{p}{q}"


def inflate_subdomains(url, rng):
    s, h, p, q = _split(url)
    subs = ".".join(rng.sample(BENIGN_WORDS, rng.randint(2, 4)))
    return f"{s}://{subs}.{h}{p}{q}"


def swap_chars(url, rng):
    s, h, p, q = _split(url)
    h = "".join(HOMO[c] if c in HOMO and rng.random() < .4 else c for c in h)
    return f"{s}://{h}{p}{q}"


def tld_https(url, rng):
    s, h, p, q = _split(url)
    parts = h.split(".")
    parts[-1] = rng.choice(["com", "net", "org"])
    return f"https://{'.'.join(parts)}{p}{q}"


def drop_keywords(url, rng):
    """Remove path/brand-trap hints: keep host, strip path (attacker serves content at root)."""
    s, h, p, q = _split(url)
    return f"{s}://{h}/"


def trusted_wrapper(url, rng):
    """Embed an official-looking benign domain as a path/query decoy."""
    s, h, p, q = _split(url)
    return f"{s}://{h}{p}?ref=www.{rng.choice(['google.com', 'turkiye.gov.tr', 'wikipedia.org'])}"


MUTATIONS = {"benign_words": add_benign_words, "subdomain_inflate": inflate_subdomains,
             "char_swap": swap_chars, "tld_https": tld_https, "strip_path": drop_keywords,
             "decoy_ref": trusted_wrapper}


def mutate(url, rng, k=None):
    ops = rng.sample(list(MUTATIONS), k or rng.randint(1, 3))
    for o in ops:
        url = MUTATIONS[o](url, rng)
    return url


def mutate_all(urls, mode="mixed", seed=0):
    rng = random.Random(seed)
    if mode == "mixed":
        return [mutate(u, rng) for u in urls]
    return [MUTATIONS[mode](u, rng) for u in urls]
