// Exact JavaScript port of phishield/features.py (parity-tested against Python).
// Configuration (brands, trap words, feature order) is loaded from model/meta.json so Python and JS share one source of truth.

const FOLD = { "ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g", "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c" };
const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a" };

export function fold(s) {
  let o = "";
  for (const c of s) o += FOLD[c] ?? c;
  return o.toLowerCase();
}
export function deleet(s) {
  let o = "";
  for (const c of fold(s)) o += LEET[c] ?? c;
  return o;
}

function entropy(s) {
  if (!s) return 0;
  const cnt = new Map();
  for (const c of s) cnt.set(c, (cnt.get(c) || 0) + 1);
  const n = [...s].length;
  let h = 0;
  for (const v of [...cnt.keys()].sort().map((k) => cnt.get(k))) h -= (v / n) * Math.log2(v / n);
  return Math.round(h * 1e4) / 1e4;
}

// Mirrors Python urllib.parse.urlparse closely enough for http(s) URLs.
export function parse(url) {
  if (!url.includes("://")) url = "http://" + url;
  const m = url.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#.*)?$/s);
  if (!m) return { scheme: "", host: "", port: null, path: "", query: "" };
  const [, scheme, netloc, path, query] = m;
  let hostport = netloc.includes("@") ? netloc.slice(netloc.lastIndexOf("@") + 1) : netloc;
  let host = hostport, port = null;
  if (hostport.startsWith("[")) {
    const e = hostport.indexOf("]");
    host = hostport.slice(1, e);
    const rest = hostport.slice(e + 1);
    if (rest.startsWith(":")) port = rest.slice(1);
  } else if (hostport.includes(":")) {
    const i = hostport.lastIndexOf(":");
    host = hostport.slice(0, i);
    port = hostport.slice(i + 1);
  }
  let portNum = null, portBad = false;
  if (port !== null && port !== "") {
    if (/^[0-9]+$/.test(port) && Number(port) <= 65535) portNum = Number(port);
    else portBad = true;
  }
  return { scheme: scheme.toLowerCase(), host: host.toLowerCase(), port: portNum, portBad, path: path || "", query: query || "" };
}

const RESTRICTED_TR = [".gov.tr", ".edu.tr", ".bel.tr", ".k12.tr", ".pol.tr", ".tsk.tr", ".av.tr", ".dr.tr"];

function hasBrand(text, b) {
  if (b.length <= 3) return new RegExp(`(^|[^a-z0-9])${b}($|[^a-z0-9])`).test(text);
  return text.includes(b);
}

export class Featurizer {
  constructor(meta) {
    this.meta = meta;
    this.brands = meta.brands;
    this.brandKeys = Object.keys(meta.brands);
    this.trap = meta.trap_words;
    this.tlds = new Set(meta.suspicious_tlds);
    this.names = meta.features;
    this.shorteners = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd"]);
  }

  registrable(host) {
    const p = host.toLowerCase().replace(/^\.+|\.+$/g, "").split(".");
    const sld2 = new Set(["com", "gov", "org", "net", "edu", "gen", "web", "k12", "bel", "pol", "tsk", "av", "dr"]);
    if (p.length >= 3 && sld2.has(p[p.length - 2]) && p[p.length - 1] === "tr") return p.slice(-3).join(".");
    if (p.length >= 3 && (p[p.length - 2] === "co" || p[p.length - 2] === "com") && p[p.length - 1].length === 2) return p.slice(-3).join(".");
    return p.length >= 2 ? p.slice(-2).join(".") : host;
  }

  extract(url) {
    const u = parse(url);
    const host = u.host;
    const reg = this.registrable(host);
    const labels = host.split(".");
    const tld = labels[labels.length - 1] || "";
    const regLen = reg.split(".").length;
    const sub = labels.length > regLen ? labels.slice(0, labels.length - regLen).join(".") : "";
    const path = u.path;
    const baseUrl = `${u.scheme}://${host}${path}`;
    const baseChars = [...baseUrl];
    const digits = (s) => [...s].filter((c) => c >= "0" && c <= "9").length;
    const f = {};
    f.len_url = baseChars.length;
    f.len_host = [...host].length;
    f.len_path = [...path].length;
    f.n_dots = (host.match(/\./g) || []).length;
    f.n_subdomains = sub ? sub.split(".").length : 0;
    f.n_hyphens_host = (host.match(/-/g) || []).length;
    f.n_digits_host = digits(host);
    f.digit_ratio_url = digits(baseUrl) / Math.max(baseChars.length, 1);
    f.has_ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? 1 : 0;
    f.has_at = url.includes("@") ? 1 : 0;
    f.is_https = u.scheme === "https" ? 1 : 0;
    f.has_port = !u.portBad && u.port !== null && u.port !== 80 && u.port !== 443 ? 1 : 0;
    f.n_params = Math.min((u.query.match(/&/g) || []).length + (u.query ? 1 : 0), 10);
    f.entropy_host = entropy(reg.split(".")[0]);
    f.entropy_path = entropy(path);
    f.susp_tld = this.tlds.has(tld) ? 1 : 0;
    f.is_tr_tld = tld === "tr" ? 1 : 0;
    f.is_restricted_tr = RESTRICTED_TR.some((s) => host.endsWith(s)) ? 1 : 0;
    f.has_punycode = host.includes("xn--") ? 1 : 0;
    f.non_ascii = baseChars.some((c) => c.codePointAt(0) > 127) ? 1 : 0;
    f.double_slash_path = u.path.includes("//") ? 1 : 0;
    f.has_shortener = this.shorteners.has(reg) ? 1 : 0;

    const folded = deleet(host + u.path);
    const hits = [];
    for (const b of this.brandKeys) {
      const isOff = this.brands[b].includes(reg);
      if (hasBrand(folded, b) || isOff) hits.push([b, isOff]);
    }
    f.tr_brand_count = hits.length;
    f.tr_brand_in_sub_or_path = hits.some(([, off]) => !off) ? 1 : 0;
    f.tr_brand_official = hits.some(([, off]) => off) ? 1 : 0;
    f.tr_brand_mismatch = hits.length && !hits.some(([, off]) => off) ? 1 : 0;
    f.tr_brand_in_path_only = hits.some(([b]) => hasBrand(deleet(u.path), deleet(b)) && !hasBrand(deleet(host), deleet(b))) ? 1 : 0;
    f.tr_trap_words = this.trap.filter((w) => folded.includes(w)).length;
    f.tr_trap_in_host = this.trap.filter((w) => deleet(host).includes(w)).length;
    const plain = fold(host + u.path);
    f.tr_leet_brand = this.brandKeys.some((b) => hasBrand(folded, b) && !hasBrand(plain, b)) ? 1 : 0;
    f.tr_tr_chars = [...url].some((c) => "ıİşŞğĞüÜöÖçÇ".includes(c)) ? 1 : 0;
    f.tr_fake_gov = (host.includes("gov") || folded.includes("devlet")) && !host.endsWith("gov.tr") ? 1 : 0;
    f.tr_tr_in_foreign_tld = /(^|[.-])tr([.-]|$)/.test(host) && tld !== "tr" ? 1 : 0;
    return f;
  }

  vector(url) {
    const f = this.extract(url);
    return Float32Array.from(this.names.map((n) => f[n]));
  }
}
