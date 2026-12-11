// Layer 2: page-structure analysis on a live DOM. Mirrors phishield/page_analysis.py.
import { deleet } from "./features.js";

export const WEIGHTS = { form_cross_domain: 0.45, form_ip_action: 0.5, password_over_http: 0.2, brand_domain_mismatch: 0.45, hidden_iframe: 0.25 };
const IP = /^\d{1,3}(\.\d{1,3}){3}$/;
const MIN_BRAND_LEN = 4;

function hostOf(u, base) {
  try { return new URL(u, base).hostname.toLowerCase(); } catch { return ""; }
}
function isHiddenIframe(el) {
  const s = (el.getAttribute("style") || "").toLowerCase();
  const w = el.getAttribute("width"), h = el.getAttribute("height");
  return /display\s*:\s*none|visibility\s*:\s*hidden|width\s*:\s*0|height\s*:\s*0|left\s*:\s*-\d{3,}/.test(s) ||
    w === "0" || w === "1" || h === "0" || h === "1" || el.hasAttribute("hidden");
}

export function analyzePage(doc, pageUrl, fz) {
  const host = hostOf(pageUrl, pageUrl);
  const reg = fz.registrable(host);
  const found = new Set();
  const forms = [...doc.querySelectorAll("form")].filter((f) => f.querySelector('input[type="password" i]'));
  for (const f of forms) {
    const action = f.getAttribute("action") || "";
    if (!/^(https?:)?\/\//i.test(action)) continue;
    const ah = hostOf(action, pageUrl);
    if (ah && IP.test(ah)) found.add("form_ip_action");
    else if (ah && fz.registrable(ah) !== reg) found.add("form_cross_domain");
  }
  const hasPassword = !!doc.querySelector('input[type="password" i]');
  if (hasPassword && pageUrl.startsWith("http://")) found.add("password_over_http");
  for (const fr of doc.querySelectorAll("iframe")) {
    const sh = hostOf(fr.getAttribute("src") || "", pageUrl);
    if (isHiddenIframe(fr) && sh && fz.registrable(sh) !== reg) found.add("hidden_iframe");
  }
  if (hasPassword) {
    const parts = [doc.title || ""];
    doc.querySelectorAll("h1,h2,img[alt],label,button").forEach((e) => parts.push(e.getAttribute("alt") || e.textContent || ""));
    const text = deleet(parts.join(" ").slice(0, 20000));
    for (const [b, doms] of Object.entries(fz.brands)) {
      if (b.length >= MIN_BRAND_LEN && new RegExp("\\b" + b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).test(text) && !doms.includes(reg)) {
        found.add("brand_domain_mismatch");
        break;
      }
    }
  }
  const findings = [...found];
  const score = Math.min(1, findings.reduce((s, k) => s + WEIGHTS[k], 0));
  return { findings, score: Math.round(score * 1000) / 1000 };
}

export const combine = (pUrl, page) => 1 - (1 - pUrl) * (1 - page.score);
