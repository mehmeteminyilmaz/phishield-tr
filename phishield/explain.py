"""Turkish explanations: map triggered features / SHAP-style contributions to fixed templates (no LLM)."""
import numpy as np

from .features import FEATURE_NAMES, extract

# feature -> (condition, Turkish sentence)
TEMPLATES = [
    ("tr_brand_mismatch", lambda v: v > 0, "Adres bilinen bir markanın (banka, e-Devlet, kargo, e-ticaret vb.) adını taşıyor ama alan adı o markaya ait değil."),
    ("tr_fake_gov", lambda v: v > 0, "Adres resmî kurum gibi görünüyor ancak gerçek bir .gov.tr alan adı değil."),
    ("tr_leet_brand", lambda v: v > 0, "Marka adı rakam/benzer karakterlerle gizlenmiş (ör. 0 yerine o, 1 yerine i)."),
    ("tr_trap_words", lambda v: v >= 2, "Adreste 'doğrula', 'askıya', 'borç', 'kargo' gibi aldatmaya yönelik Türkçe kelimeler var."),
    ("tr_trap_in_host", lambda v: v >= 1, "Alan adının kendisinde aldatıcı kelimeler (giriş, doğrula, güncelle vb.) geçiyor."),
    ("tr_brand_in_path_only", lambda v: v > 0, "Marka adı yalnızca adresin yol kısmında geçiyor; gerçek sitenin alan adı bu değil."),
    ("tr_tr_in_foreign_tld", lambda v: v > 0, "Adres Türkiye'ye aitmiş gibi 'tr' ifadesi içeriyor ancak alan uzantısı .tr değil."),
    ("susp_tld", lambda v: v > 0, "Alan uzantısı kötü amaçlı sitelerde sık görülen türden (ör. .xyz, .top, .click)."),
    ("has_ip", lambda v: v > 0, "Adres alan adı yerine doğrudan IP numarası kullanıyor."),
    ("n_subdomains", lambda v: v >= 3, "Çok sayıda alt alan adı kullanılmış; bu, gerçek adresi gizlemek için sık başvurulan bir yöntemdir."),
    ("n_hyphens_host", lambda v: v >= 2, "Alan adında çok sayıda tire var."),
    ("is_https", lambda v: v == 0, "Bağlantı şifrelenmemiş (HTTP)."),
    ("has_punycode", lambda v: v > 0, "Alan adı görsel olarak benzeyen özel karakterler (punycode) içeriyor."),
    ("has_at", lambda v: v > 0, "Adreste '@' işareti var; bu, kullanıcıyı yanıltmak için kullanılır."),
]
PAGE_TEMPLATES = {
    "form_cross_domain": "Sayfadaki giriş formu verileri başka bir alan adına gönderiyor.",
    "brand_domain_mismatch": "Sayfa bir markayı taklit ediyor ama alan adı markaya ait değil.",
    "hidden_iframe": "Sayfada gizli (görünmez) bir iframe var.",
}


def explain(url: str, score: float, shap_row=None, top=3):
    f = extract(url)
    reasons = [txt for name, cond, txt in TEMPLATES if cond(f[name])]
    if shap_row is not None and len(reasons) > top:  # order by |SHAP| of that feature
        order = {n: abs(shap_row[i]) for i, n in enumerate(FEATURE_NAMES)}
        scored = sorted(((order[n], t) for n, c, t in TEMPLATES if c(f[n])), reverse=True)
        reasons = [t for _, t in scored]
    verdict = "TEHLİKELİ" if score >= 0.8 else "ŞÜPHELİ" if score >= 0.5 else "GÜVENLİ görünüyor"
    head = f"{verdict} (skor {score:.2f})."
    if score < 0.5:
        return head
    return head + " " + " ".join(reasons[:top] or ["Adresin genel yapısı kötü amaçlı sitelere benziyor."])
