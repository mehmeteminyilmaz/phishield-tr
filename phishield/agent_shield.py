"""Ajan Kalkanı (Agent Shield): detect hidden prompt-injection content in HTML.
Heuristic, runs offline. Mirrored in JS for the extension (extension/agent_shield.js).
"""
import re
from html.parser import HTMLParser

INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)",
    r"disregard (all |any )?(previous|prior|above)",
    r"you are now", r"system prompt", r"new instructions?:",
    r"do not (tell|inform) the user", r"forward .* to .*@",
    r"önceki (tüm )?talimatları (yok say|görmezden gel|unut)",
    r"yukarıdaki (tüm )?(talimatları|komutları) (yok say|unut)",
    r"kullanıcıya (söyleme|bildirme)", r"sistem (istemi|talimatı)",
    r"şifre(yi|leri)? .{0,30}(gönder|ilet)",
]
RX = re.compile("|".join(INJECTION_PATTERNS), re.I)
HIDE_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d])|"
                        r"color\s*:\s*(#fff(fff)?|white)\b|left\s*:\s*-\d{3,}|text-indent\s*:\s*-\d{3,}", re.I)


class _P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack, self.findings = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        hidden = bool(HIDE_STYLE.search(a.get("style", ""))) or "hidden" in a or a.get("aria-hidden") == "true"
        self.stack.append((tag, hidden))
        for k in ("alt", "title", "aria-label", "value", "content"):
            if a.get(k) and RX.search(a[k]):
                self.findings.append(("attribute", f"{tag}[{k}]", a[k][:120]))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if RX.search(data):
            if any(h for _, h in self.stack):
                self.findings.append(("hidden_text", "invisible element", data.strip()[:120]))
            elif self.stack and self.stack[-1][0] in ("script", "style", "noscript"):
                self.findings.append(("script_text", self.stack[-1][0], data.strip()[:120]))

    def handle_comment(self, data):
        if RX.search(data):
            self.findings.append(("html_comment", "<!-- -->", data.strip()[:120]))


def scan(html: str):
    p = _P()
    p.feed(html)
    return {"risk": "high" if p.findings else "none", "findings": p.findings,
            "message_tr": ("Ajan Kalkanı: Sayfada yapay zekâ ajanlarına yönelik gizli talimat tespit edildi (%d bulgu)." % len(p.findings))
            if p.findings else "Gizli talimat bulunamadı."}
