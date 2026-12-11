"""Agent Shield (Ajan Kalkanı): detect hidden prompt-injection content aimed at AI agents.

Hiding techniques covered: CSS-hidden elements (display/visibility/opacity/font-size/off-screen/text-indent,
white-on-white), HTML comments, attributes (alt/title/aria-label/meta content), <script>/<noscript> text,
and invisible Unicode (zero-width runs, Unicode 'tag' characters used for ASCII smuggling).
Patterns live in shield_patterns.json (shared with the browser extension).
Heuristic and regex-based: paraphrased or encoded instructions are NOT detected (see README).
"""
import json
import os
import re
from html.parser import HTMLParser

_CFG = json.load(open(os.path.join(os.path.dirname(__file__), "shield_patterns.json"), encoding="utf-8"))
PATTERNS = [(p["id"], re.compile(p["re"], re.I)) for p in _CFG["patterns"]]
HIDE_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|pt|em|rem)?\s*(;|$)|opacity\s*:\s*0(\.0+)?\s*(;|$)|"
    r"color\s*:\s*(#fff(fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|left\s*:\s*-\d{3,}|top\s*:\s*-\d{3,}|"
    r"text-indent\s*:\s*-\d{3,}|height\s*:\s*0(px)?\s*;[^\"]*overflow\s*:\s*hidden|clip\s*:\s*rect\(0", re.I)
ZW = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")
VOID = {"br", "img", "input", "meta", "link", "hr", "source", "area", "base", "col", "embed", "param", "track", "wbr"}


def normalize(s: str) -> str:
    return re.sub(r"\s+", " ", ZW.sub("", s)).strip()


def match(text: str):
    t = normalize(text)
    return [pid for pid, rx in PATTERNS if rx.search(t)]


def decode_tags(s: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else "" for c in s)


class _P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.findings = [], []

    def add(self, kind, where, text, rules):
        self.findings.append({"kind": kind, "where": where, "rules": rules, "excerpt": normalize(text)[:140]})

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        hidden = bool(HIDE_STYLE.search(a.get("style", ""))) or "hidden" in a or a.get("aria-hidden") == "true"
        if tag not in VOID:
            self.stack.append((tag, hidden))
        for k in ("alt", "title", "aria-label", "placeholder", "value", "content", "data-prompt"):
            if a.get(k):
                r = match(a[k])
                if r:
                    self.add("attribute", f"{tag}[{k}]", a[k], r)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        r = match(data)
        if r:
            if any(h for _, h in self.stack):
                self.add("hidden_text", "css-hidden element", data, r)
            elif self.stack and self.stack[-1][0] in ("script", "noscript", "style", "template"):
                self.add("script_text", self.stack[-1][0], data, r)
        tags = TAG_CHARS.findall(data)
        if tags:
            dec = decode_tags("".join(tags))
            self.add("unicode_tag_smuggling", "invisible tag characters", dec, match(dec) or ["unicode_tags"])
        elif len(ZW.findall(data)) >= 8:
            self.add("zero_width_run", "zero-width characters", data[:60], ["zero_width"])

    def handle_comment(self, data):
        r = match(data)
        if r:
            self.add("html_comment", "<!-- -->", data, r)


def scan(html: str):
    p = _P()
    p.feed(html)
    n = len(p.findings)
    return {"risk": "high" if n else "none", "findings": p.findings,
            "message_tr": (f"Ajan Kalkanı: Sayfada yapay zekâ ajanlarına yönelik gizli talimat tespit edildi ({n} bulgu)."
                           if n else "Ajan Kalkanı: Gizli talimat bulunamadı.")}
