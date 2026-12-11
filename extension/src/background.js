// Service worker: Layer 1 inference with ONNX Runtime Web, entirely on-device. No network requests are made.
import * as ort from "../vendor/ort.wasm.bundle.min.mjs";
import { Featurizer } from "./features.js";
import { explain, level } from "./explain.js";
import { combine } from "./page.js";

ort.env.wasm.wasmPaths = chrome.runtime.getURL("vendor/");
ort.env.wasm.numThreads = 1;
ort.env.wasm.proxy = false;

let ready;
function init() {
  if (!ready) {
    ready = (async () => {
      const meta = await (await fetch(chrome.runtime.getURL("model/meta.json"))).json();
      const shield = await (await fetch(chrome.runtime.getURL("model/shield_patterns.json"))).json();
      const bytes = await (await fetch(chrome.runtime.getURL("model/phishield.onnx"))).arrayBuffer();
      const session = await ort.InferenceSession.create(bytes, { executionProviders: ["wasm"] });
      return { meta, shield, session, fz: new Featurizer(meta) };
    })();
  }
  return ready;
}

async function score(url) {
  const { fz, session } = await init();
  const t0 = performance.now();
  const x = fz.vector(url);
  const out = await session.run({ input: new ort.Tensor("float32", x, [1, x.length]) });
  const probs = Object.values(out).find((t) => t.dims.length === 2 && t.dims[1] === 2);
  const p = Number(probs.data[1]);
  return { p, features: fz.extract(url), ms: performance.now() - t0 };
}

const SKIP = /^(chrome|chrome-extension|about|edge|moz-extension|file|data|blob):/i;

async function handle(msg, sender) {
  const { meta, shield } = await init();
  if (msg.type === "meta") return { meta, shield };
  if (msg.type === "analyze") {
    if (SKIP.test(msg.url)) return { skipped: true };
    const l1 = await score(msg.url);
    const [lo, hi] = meta.band;
    const uncertain = l1.p >= lo && l1.p < hi;
    let p = l1.p, findings = msg.findings || [];
    if (msg.pageScore !== undefined) p = combine(l1.p, { score: msg.pageScore });
    const ex = explain(meta, l1.features, p, findings);
    const result = { url: msg.url, p_url: l1.p, score: p, uncertain: uncertain && msg.pageScore === undefined,
      level: ex.level, text: ex.text, latency_ms: Math.round(l1.ms * 100) / 100, layer: msg.pageScore !== undefined ? 2 : 1 };
    if (sender.tab) {
      const color = { dangerous: "#c62828", suspicious: "#ef6c00", safe: "#2e7d32" }[ex.level];
      chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color });
      chrome.action.setBadgeText({ tabId: sender.tab.id, text: ex.level === "safe" ? "" : "!" });
      chrome.storage.session?.set({ ["tab" + sender.tab.id]: result });
    }
    return result;
  }
  if (msg.type === "shield") {
    if (sender.tab) {
      chrome.action.setBadgeText({ tabId: sender.tab.id, text: msg.count ? "AI" : "" });
      chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: "#6a1b9a" });
      chrome.storage.session?.set({ ["shield" + sender.tab.id]: msg });
    }
    return { ok: true };
  }
  return null;
}

chrome.runtime.onMessage.addListener((msg, sender, send) => {
  handle(msg, sender).then(send).catch((e) => send({ error: String(e) }));
  return true;
});
