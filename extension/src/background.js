// Service worker: Layer 1 inference with ONNX Runtime Web, entirely on-device. No network requests are made.
import * as ort from "../vendor/ort.wasm.bundle.min.mjs";
import { Featurizer } from "./features.js";
import { explain } from "./explain.js";
import { combine } from "./page.js";

// Chrome MV3 ServiceWorkerGlobalScope forbids dynamic `import()`. Passing `wasmBinary` directly
// makes ONNX Runtime Web use its statically bundled Emscripten factory with zero `import()` calls.
ort.env.wasm.numThreads = 1;
ort.env.wasm.proxy = false;

let ready;
function init() {
  if (!ready) {
    ready = (async () => {
      const [meta, shield, modelBytes, wasmBytes] = await Promise.all([
        fetch(chrome.runtime.getURL("model/meta.json")).then((r) => r.json()),
        fetch(chrome.runtime.getURL("model/shield_patterns.json")).then((r) => r.json()),
        fetch(chrome.runtime.getURL("model/phishield.onnx")).then((r) => r.arrayBuffer()),
        fetch(chrome.runtime.getURL("vendor/ort-wasm-simd-threaded.wasm")).then((r) => r.arrayBuffer()),
      ]);
      ort.env.wasm.wasmBinary = wasmBytes;
      const session = await ort.InferenceSession.create(modelBytes, { executionProviders: ["wasm"] });
      return { meta, shield, session, fz: new Featurizer(meta) };
    })().catch((err) => {
      ready = null;
      throw err;
    });
  }
  return ready;
}

function isPlainLoopback(url, features) {
  try {
    const h = new URL(url).hostname.toLowerCase();
    if (h === "localhost" || h === "127.0.0.1" || h.endsWith(".localhost")) {
      // Allow local phishing demos that intentionally contain brand/gov/trap signals to fire,
      // while treating ordinary local dev servers (e.g. localhost:8000, agent.localhost:8000) as benign.
      const hasPhishLure =
        features.tr_brand_mismatch > 0 ||
        features.tr_fake_gov > 0 ||
        features.tr_leet_brand > 0 ||
        features.tr_trap_words > 0 ||
        features.tr_trap_in_host > 0;
      return !hasPhishLure;
    }
  } catch { /* ignore */ }
  return false;
}

async function score(url) {
  const { fz, session } = await init();
  const t0 = performance.now();
  const features = fz.extract(url);
  if (isPlainLoopback(url, features)) {
    return { p: 0.01, features, ms: performance.now() - t0 };
  }
  // Verified first-party official brand domains (e.g. google.com, turkiye.gov.tr, sahibinden.com)
  // and HTTPS restricted Turkish institutional domains (.gov.tr, .edu.tr, .bel.tr, .k12.tr)
  // are never brand-impersonation targets for Layer-1 URL lexical heuristics (Agent Shield still runs).
  if ((features.tr_brand_official === 1 && features.tr_brand_mismatch === 0 && features.is_https === 1 && features.has_at === 0) ||
      (features.is_restricted_tr === 1 && features.is_https === 1 && features.has_at === 0)) {
    return { p: 0.01, features, ms: performance.now() - t0 };
  }
  const x = fz.vector(url);
  const out = await session.run({ input: new ort.Tensor("float32", x, [1, x.length]) });
  const probs = Object.values(out).find((t) => t.dims.length === 2 && t.dims[1] === 2);
  const p = Number(probs.data[1]);
  return { p, features, ms: performance.now() - t0 };
}

const SKIP = /^(chrome|chrome-extension|about|edge|moz-extension|file|data|blob):/i;

function updateBadge(tabId, result, shieldMsg) {
  if (!tabId) return;
  const hasAi = shieldMsg && shieldMsg.count > 0;
  if (result && result.level === "dangerous") {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#c62828" });
    chrome.action.setBadgeText({ tabId, text: hasAi ? "!AI" : "!" });
  } else if (result && result.level === "suspicious") {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef6c00" });
    chrome.action.setBadgeText({ tabId, text: hasAi ? "!AI" : "?" });
  } else if (hasAi) {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#6a1b9a" });
    chrome.action.setBadgeText({ tabId, text: "AI" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

async function handle(msg, sender) {
  const { meta, shield } = await init();
  if (msg.type === "meta") return { meta, shield };
  if (msg.type === "analyze") {
    if (!msg.url || SKIP.test(msg.url)) return { skipped: true };
    const l1 = await score(msg.url);
    const [lo, hi] = meta.band;
    const uncertain = l1.p >= lo && l1.p < hi;
    let p = l1.p;
    const findings = msg.findings || [];
    if (msg.pageScore !== undefined) p = combine(l1.p, { score: msg.pageScore });
    const ex = explain(meta, l1.features, p, findings);
    const result = {
      url: msg.url,
      p_url: l1.p,
      score: p,
      uncertain: uncertain && msg.pageScore === undefined,
      level: ex.level,
      text: ex.text,
      latency_ms: Math.round(l1.ms * 100) / 100,
      layer: msg.pageScore !== undefined ? 2 : 1,
    };
    const tabId = msg.tabId ?? sender.tab?.id;
    if (tabId) {
      const prev = await chrome.storage.session.get(["shield" + tabId]);
      await chrome.storage.session.set({ ["tab" + tabId]: result });
      updateBadge(tabId, result, prev["shield" + tabId]);
    }
    return result;
  }
  if (msg.type === "shield") {
    const tabId = msg.tabId ?? sender.tab?.id;
    if (tabId) {
      const prev = await chrome.storage.session.get(["tab" + tabId]);
      await chrome.storage.session.set({ ["shield" + tabId]: msg });
      updateBadge(tabId, prev["tab" + tabId], msg);
    }
    return { ok: true };
  }
  return null;
}

chrome.runtime.onMessage.addListener((msg, sender, send) => {
  handle(msg, sender).then(send).catch((e) => {
    console.error("Phishield background error:", e);
    send({ error: String(e) });
  });
  return true;
});
