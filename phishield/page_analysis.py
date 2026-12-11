"""Layer 2: page-structure analysis (reference implementation; the extension runs the same rules on the live DOM).

Rules (each yields a finding key, see explain.PAGE_TEMPLATES):
  form_cross_domain      credential form posts to a different registrable domain
  form_ip_action         credential form posts to a raw IP
  password_over_http     password field on a non-HTTPS page
  brand_domain_mismatch  page text/title/alt names a known brand but the domain is not that brand's
  hidden_iframe          invisible or zero-size iframe (cross-origin)
Weights are hand-set priors, not learned; see README.
"""
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from .brands import BRANDS, deleet, registrable

WEIGHTS = {"form_cross_domain": 0.45, "form_ip_action": 0.5, "password_over_http": 0.2,
           "brand_domain_mismatch": 0.45, "hidden_iframe": 0.25}
HIDDEN = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|width\s*:\s*0|height\s*:\s*0|left\s*:\s*-\d{3,}", re.I)
IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# short brand tokens produce false hits in prose; require >=4 chars on page text
MIN_BRAND_LEN = 4


def _host(u):
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


class _P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.iframes, self.text, self.has_password = [], [], [], False
        self.in_title = self.in_form = False
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action", ""), "password": False}
            self.forms.append(self._form)
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.has_password = True
            if self._form is not None:
                self._form["password"] = True
        elif tag == "iframe":
            w, h = a.get("width", ""), a.get("height", "")
            hid = bool(HIDDEN.search(a.get("style", ""))) or w in ("0", "1") or h in ("0", "1") or "hidden" in a
            self.iframes.append((a.get("src", ""), hid))
        elif tag in ("img",) and a.get("alt"):
            self.text.append(a["alt"])
        elif tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())


def analyze(url: str, html: str):
    host = _host(url)
    reg = registrable(host)
    p = _P()
    p.feed(html)
    found = []
    for f in p.forms:
        if not f["password"]:
            continue
        ah = _host(f["action"]) if re.match(r"^(https?:)?//", f["action"]) else ""
        if ah and IP.match(ah):
            found.append("form_ip_action")
        elif ah and registrable(ah) != reg:
            found.append("form_cross_domain")
    if p.has_password and urlparse(url).scheme == "http":
        found.append("password_over_http")
    if any(hid and _host(src) and registrable(_host(src)) != reg for src, hid in p.iframes):
        found.append("hidden_iframe")
    text = deleet(" ".join(p.text)[:20000])
    for b, doms in BRANDS.items():
        if len(b) >= MIN_BRAND_LEN and re.search(r"\b" + re.escape(b), text) and reg not in doms and p.has_password:
            found.append("brand_domain_mismatch")
            break
    found = list(dict.fromkeys(found))
    return {"findings": found, "score": round(min(1.0, sum(WEIGHTS[k] for k in found)), 3)}


def combine(p_url: float, page: dict) -> float:
    """Final risk: URL probability raised by page evidence (noisy-OR)."""
    return 1 - (1 - p_url) * (1 - page["score"])
