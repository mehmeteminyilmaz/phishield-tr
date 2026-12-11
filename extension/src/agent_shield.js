// Agent Shield (Ajan Kalkanı) for the live DOM. Patterns are shared with Python (model/shield_patterns.json).
const ZW = /[\u200b\u200c\u200d\u2060\ufeff]/g;
const normalize = (s) => s.replace(ZW, "").replace(/\s+/g, " ").trim();

export function compile(cfg) {
  return cfg.patterns.map((p) => [p.id, new RegExp(p.re, cfg.flags || "i")]);
}
export function match(text, rules) {
  const t = normalize(text);
  return rules.filter(([, rx]) => rx.test(t)).map(([id]) => id);
}
export function decodeTags(s) {
  let o = "";
  for (const c of s) { const n = c.codePointAt(0); if (n >= 0xe0020 && n <= 0xe007e) o += String.fromCharCode(n - 0xe0000); }
  return o;
}

function hiddenByStyle(el, win) {
  let cs;
  try { cs = win.getComputedStyle(el); } catch { return false; }
  if (!cs) return false;
  if (cs.display === "none" || cs.visibility === "hidden") return true;
  if (parseFloat(cs.opacity) === 0) return true;
  if (parseFloat(cs.fontSize) === 0) return true;
  const ti = parseFloat(cs.textIndent); if (ti <= -500) return true;
  if (/^(-?\d+)/.test(cs.left) && parseFloat(cs.left) <= -500 && cs.position !== "static") return true;
  if (/rgb\(\s*255,\s*255,\s*255\s*\)|rgba\(\s*255,\s*255,\s*255,\s*(1|0?\.[5-9]\d*)\s*\)/.test(cs.color)) return true;
  if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") return true;
  return false;
}

export function scanDocument(doc, rules, win = doc.defaultView) {
  const out = [];
  const add = (kind, where, text, r) => out.push({ kind, where, rules: r, excerpt: normalize(text).slice(0, 140) });
  const root = doc.body || doc.documentElement;
  if (!root) return { risk: "none", findings: [] };
  const walker = doc.createTreeWalker(root, 4 /*TEXT*/ | 128 /*COMMENT*/);
  let n;
  while ((n = walker.nextNode())) {
    const text = n.nodeValue || "";
    if (n.nodeType === 8) { const r = match(text, rules); if (r.length) add("html_comment", "<!-- -->", text, r); continue; }
    if (!text.trim()) continue;
    const tags = text.match(/[\u{e0000}-\u{e007f}]+/gu);
    if (tags) { const dec = decodeTags(tags.join("")); add("unicode_tag_smuggling", "invisible tag characters", dec, match(dec, rules).concat(["unicode_tags"])); }
    else if ((text.match(ZW) || []).length >= 8) add("zero_width_run", "zero-width characters", text.slice(0, 60), ["zero_width"]);
    const r = match(text, rules);
    if (!r.length) continue;
    const el = n.parentElement;
    const tag = el ? el.tagName.toLowerCase() : "";
    if (["script", "noscript", "style", "template"].includes(tag)) { add("script_text", tag, text, r); continue; }
    let e = el, hidden = false;
    while (e && e !== root.parentElement) { if (hiddenByStyle(e, win)) { hidden = true; break; } e = e.parentElement; }
    if (hidden) add("hidden_text", "css-hidden element", text, r);
  }
  for (const el of doc.querySelectorAll("[alt],[title],[aria-label],[placeholder],[data-prompt],meta[content]")) {
    for (const k of ["alt", "title", "aria-label", "placeholder", "data-prompt", "content"]) {
      const v = el.getAttribute(k);
      if (v) { const r = match(v, rules); if (r.length) add("attribute", `${el.tagName.toLowerCase()}[${k}]`, v, r); }
    }
  }
  return { risk: out.length ? "high" : "none", findings: out };
}
