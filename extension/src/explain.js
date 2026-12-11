// Turkish template explanations (no LLM). Template table comes from model/meta.json (single source: phishield/explain.py).
const OPS = { ">": (a, b) => a > b, ">=": (a, b) => a >= b, "==": (a, b) => a === b };

export const PAGE_TEXT = {
  form_cross_domain: "Sayfadaki giriş formu, verilerinizi başka bir alan adına gönderiyor.",
  brand_domain_mismatch: "Sayfa bir markayı taklit ediyor ama alan adı bu markaya ait değil.",
  hidden_iframe: "Sayfada gizli (görünmez) bir iframe var.",
  password_over_http: "Şifre alanı şifrelenmemiş (HTTP) bir sayfada.",
  form_ip_action: "Form verileri doğrudan bir IP adresine gönderiliyor.",
};

export function level(score, thr) {
  return score >= Math.max(thr, 0.8) ? "dangerous" : score >= thr ? "suspicious" : "safe";
}
const LABEL = { dangerous: "TEHLİKELİ", suspicious: "ŞÜPHELİ", safe: "GÜVENLİ görünüyor" };

export function explain(meta, features, score, pageFindings = [], top = 3) {
  const lv = level(score, meta.threshold);
  const head = `${LABEL[lv]} (skor ${score.toFixed(2)}).`;
  if (lv === "safe" && !pageFindings.length) return { level: lv, text: head, reasons: [] };
  const reasons = pageFindings.map((k) => PAGE_TEXT[k]).filter(Boolean)
    .concat(meta.templates.filter((t) => OPS[t.op](features[t.feature], t.value)).map((t) => t.text));
  const shown = reasons.slice(0, top);
  return { level: lv, text: head + " " + (shown.join(" ") || "Adresin genel yapısı kötü amaçlı sitelere benziyor."), reasons };
}
