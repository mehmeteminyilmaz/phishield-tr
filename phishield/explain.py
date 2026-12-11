"""Turkish explanations: triggered features / page findings -> fixed sentence templates (no LLM).

Two ranking modes are supported:
  1. Per-URL local SHAP (`shap_values` vector from `shap.TreeExplainer` in Python): templates that
     fire on the URL are ordered by that URL's own positive SHAP contribution.
  2. Exported conditional SHAP priority (`priority` dict in `extension/model/meta.json`): templates
     are pre-ordered by `E[max(SHAP_j, 0) | template_j triggers]` so the browser extension produces
     SHAP-aligned Turkish explanations in <0.1 ms without bundling a SHAP runtime.
"""
from .features import FEATURE_NAMES, extract, vectorize

# (feature, op, threshold, Turkish sentence)
TEMPLATES = [
    ("tr_brand_mismatch", ">", 0, "Adres bilinen bir markanın (banka, e-Devlet, kargo, e-ticaret vb.) adını taşıyor ama alan adı o markaya ait değil."),
    ("tr_fake_gov", ">", 0, "Adres resmî kurum gibi görünüyor ancak gerçek bir .gov.tr alan adı değil."),
    ("tr_leet_brand", ">", 0, "Marka adı rakam veya benzer karakterlerle gizlenmiş (ör. 0 yerine o, 1 yerine i)."),
    ("tr_trap_words", ">=", 2, "Adreste 'doğrula', 'askıya', 'borç', 'kargo' gibi aldatmaya yönelik Türkçe kelimeler var."),
    ("tr_trap_in_host", ">=", 1, "Alan adının kendisinde aldatıcı kelimeler (giriş, doğrula, güncelle vb.) geçiyor."),
    ("tr_brand_in_path_only", ">", 0, "Marka adı yalnızca adresin yol kısmında geçiyor; sitenin gerçek alan adı bu marka değil."),
    ("tr_tr_in_foreign_tld", ">", 0, "Adres Türkiye'ye aitmiş gibi 'tr' ifadesi içeriyor ancak alan uzantısı .tr değil."),
    ("susp_tld", ">", 0, "Alan uzantısı kötü amaçlı sitelerde sık görülen türden (ör. .xyz, .top, .click)."),
    ("has_ip", ">", 0, "Adres alan adı yerine doğrudan IP numarası kullanıyor."),
    ("n_subdomains", ">=", 3, "Çok sayıda alt alan adı kullanılmış; gerçek adresi gizlemek için sık başvurulan bir yöntemdir."),
    ("n_hyphens_host", ">=", 2, "Alan adında çok sayıda tire var."),
    ("is_https", "==", 0, "Bağlantı şifrelenmemiş (HTTP)."),
    ("has_punycode", ">", 0, "Alan adı görsel olarak benzeyen özel karakterler (punycode) içeriyor."),
    ("has_at", ">", 0, "Adreste '@' işareti var; bu, kullanıcıyı yanıltmak için kullanılır."),
    ("entropy_host", ">=", 3.6, "Alan adı rastgele üretilmiş gibi görünüyor."),
    ("len_url", ">=", 120, "Adres alışılmadık derecede uzun."),
]
TEMPLATES_META = [{"feature": f, "op": o, "value": v, "text": t} for f, o, v, t in TEMPLATES]

PAGE_TEMPLATES = {
    "form_cross_domain": "Sayfadaki giriş formu, verilerinizi başka bir alan adına gönderiyor.",
    "brand_domain_mismatch": "Sayfa bir markayı taklit ediyor ama alan adı bu markaya ait değil.",
    "hidden_iframe": "Sayfada gizli (görünmez) bir iframe var.",
    "password_over_http": "Şifre alanı şifrelenmemiş (HTTP) bir sayfada.",
    "form_ip_action": "Form verileri doğrudan bir IP adresine gönderiliyor.",
}

OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "==": lambda a, b: a == b}
_IDX = {n: i for i, n in enumerate(FEATURE_NAMES)}


def reasons(url: str, priority: dict | None = None, shap_row=None):
    f = extract(url)
    hit = [(feat, text) for feat, op, v, text in TEMPLATES if OPS[op](f[feat], v)]
    if shap_row is not None:
        hit.sort(key=lambda x: -float(shap_row[_IDX[x[0]]]))
    elif priority:
        hit.sort(key=lambda x: -priority.get(x[0], 0))
    return [t for _, t in hit]


def verdict(score, thr=0.5):
    return "TEHLİKELİ" if score >= max(thr, 0.8) else "ŞÜPHELİ" if score >= thr else "GÜVENLİ görünüyor"


def explain(url: str, score: float, thr: float = 0.5, priority: dict | None = None,
            shap_row=None, page_findings=(), top=3):
    head = f"{verdict(score, thr)} (skor {score:.2f})."
    if score < thr and not page_findings:
        return head
    rs = [PAGE_TEMPLATES[k] for k in page_findings if k in PAGE_TEMPLATES] + reasons(url, priority, shap_row)
    return head + " " + " ".join(rs[:top] or ["Adresin genel yapısı kötü amaçlı sitelere benziyor."])


def explain_with_shap(model, url: str, thr: float = 0.5, explainer=None, page_findings=(), top=3):
    """Compute exact per-URL TreeSHAP values (when `shap` is installed) and render Turkish explanation."""
    x = vectorize([url])
    score = float(model.predict_proba(x)[0, 1])
    shap_row = None
    if score >= thr or page_findings:
        try:
            import shap
            ex = explainer or shap.TreeExplainer(model)
            sv = ex.shap_values(x)
            sv = sv[1] if isinstance(sv, list) else sv
            shap_row = sv[0]
        except Exception:
            shap_row = None
    return explain(url, score, thr=thr, shap_row=shap_row, page_findings=page_findings, top=top)
