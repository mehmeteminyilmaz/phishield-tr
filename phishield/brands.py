"""Turkey-specific brand list, trap keywords and Turkish-character folding."""

# brand label -> official registrable domains
BRANDS = {
    "turkiye": ["turkiye.gov.tr"],  # e-Devlet
    "edevlet": ["turkiye.gov.tr"],
    "ptt": ["ptt.gov.tr", "pttavm.com"],
    "garanti": ["garantibbva.com.tr"],
    "isbank": ["isbank.com.tr"],
    "akbank": ["akbank.com"],
    "yapikredi": ["yapikredi.com.tr"],
    "ziraat": ["ziraatbank.com.tr"],
    "halkbank": ["halkbank.com.tr"],
    "vakifbank": ["vakifbank.com.tr"],
    "qnbfinansbank": ["qnbfinansbank.com"],
    "denizbank": ["denizbank.com"],
    "trendyol": ["trendyol.com"],
    "hepsiburada": ["hepsiburada.com"],
    "n11": ["n11.com"],
    "sahibinden": ["sahibinden.com"],
    "yurticikargo": ["yurticikargo.com"],
    "arascargo": ["araskargo.com.tr"],
    "mngkargo": ["mngkargo.com.tr"],
    "turkcell": ["turkcell.com.tr"],
    "vodafone": ["vodafone.com.tr"],
    "turktelekom": ["turktelekom.com.tr"],
    "getir": ["getir.com"],
    "thy": ["turkishairlines.com"],
    "papara": ["papara.com"],
    "enpara": ["enpara.com"],
    "binance": ["binance.com", "trbinance.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "google": ["google.com", "google.com.tr"],
    "youtube": ["youtube.com", "youtu.be"],
    "github": ["github.com"],
    "amazon": ["amazon.com", "amazon.com.tr"],
    "apple": ["apple.com", "icloud.com"],
    "linkedin": ["linkedin.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com"],
    "chatgpt": ["chatgpt.com", "openai.com"],
    "claude": ["claude.ai", "anthropic.com"],
    "huggingface": ["huggingface.co"],
    "kaggle": ["kaggle.com"],
    "wikipedia": ["wikipedia.org"],
}

# Official Turkish registries requiring legal/governmental verification
RESTRICTED_TR_SUFFIXES = (".gov.tr", ".edu.tr", ".bel.tr", ".k12.tr", ".pol.tr", ".tsk.tr", ".av.tr", ".dr.tr")

# Turkish phishing lures (ASCII-folded; matching is done after fold())
TRAP_WORDS = [
    "askiya", "askida", "borcunuz", "borc", "kargo", "teslimat", "dogrula",
    "guncelle", "giris", "sifre", "hesap", "iade", "odeme", "ceza", "harc",
    "randevu", "kampanya", "hediye", "cekilis", "kimlik", "onay", "guvenlik",
    "musteri", "mobil", "sube", "internet", "bekliyor", "vergi", "emekli",
]

SUSPICIOUS_TLDS = {"xyz", "top", "click", "icu", "site", "online", "live", "shop",
                   "cfd", "sbs", "tk", "ml", "ga", "cf", "gq", "buzz", "info", "work", "vip"}

_FOLD = str.maketrans({"ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g",
                       "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c"})
# look-alike digits / glyphs attackers use
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


def fold(s: str) -> str:
    """Lowercase + fold Turkish letters to ASCII (ı->i, ş->s, ö->o ...)."""
    return s.translate(_FOLD).lower()


def deleet(s: str) -> str:
    return fold(s).translate(_LEET)


def registrable(host: str) -> str:
    """Cheap eTLD+1 (handles .com.tr / .gov.tr / .org.tr style)."""
    p = host.lower().strip(".").split(".")
    if len(p) >= 3 and p[-2] in {"com", "gov", "org", "net", "edu", "gen", "web", "k12", "bel", "pol", "tsk", "av", "dr"} and p[-1] == "tr":
        return ".".join(p[-3:])
    if len(p) >= 3 and p[-2] in {"co", "com"} and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else host


OFFICIAL = {d for v in BRANDS.values() for d in v}
