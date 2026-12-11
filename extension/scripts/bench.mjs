// Benchmark single-URL JS feature extraction + ONNX Runtime WASM inference latency (same WASM backend used in Chrome MV3).
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";
import * as ortNode from "onnxruntime-node";
import * as ortWasm from "onnxruntime-web";
import { Featurizer } from "../src/features.js";

const meta = JSON.parse(fs.readFileSync(new URL("../model/meta.json", import.meta.url), "utf8"));
const parity = JSON.parse(fs.readFileSync(new URL("../test/parity.json", import.meta.url), "utf8"));
const extDir = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1").replaceAll("%20", " ").replace(/%C4%B1/g, "ı")), "..");
const nmDir = fs.existsSync(path.join(extDir, "node_modules"))
  ? path.join(extDir, "node_modules")
  : path.resolve(extDir, "..", "node_modules");
const modelPath = path.join(extDir, "model", "phishield.onnx");
const modelBytes = fs.readFileSync(modelPath);
const fz = new Featurizer(meta);
const urls = parity.rows.map((r) => r.url);

function stats(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const q = (p) => s[Math.min(Math.floor(s.length * p), s.length - 1)];
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  return {
    n: s.length,
    mean_ms: +mean.toFixed(3),
    median_ms: +q(0.5).toFixed(3),
    p95_ms: +q(0.95).toFixed(3),
    p99_ms: +q(0.99).toFixed(3),
  };
}

async function benchSession(label,ortLib, session) {
  // Warmup
  for (let i = 0; i < 25; i++) {
    const x = fz.vector(urls[i % urls.length]);
    await session.run({ input: new ortLib.Tensor("float32", x, [1, x.length]) });
  }
  const times = [];
  for (const u of urls) {
    const t0 = performance.now();
    const x = fz.vector(u);
    await session.run({ input: new ortLib.Tensor("float32", x, [1, x.length]) });
    times.push(performance.now() - t0);
  }
  return [label, stats(times)];
}

ortWasm.env.wasm.numThreads = 1;
ortWasm.env.wasm.wasmPaths = pathToFileURL(path.join(nmDir, "onnxruntime-web", "dist")).href + "/";

const tCold0 = performance.now();
const wasmSession = await ortWasm.InferenceSession.create(modelBytes.buffer.slice(modelBytes.byteOffset, modelBytes.byteOffset + modelBytes.byteLength), { executionProviders: ["wasm"] });
const wasmColdLoadMs = +(performance.now() - tCold0).toFixed(2);

const nodeSession = await ortNode.InferenceSession.create(modelPath);

const [, wasmStats] = await benchSession("ort_wasm_single_thread", ortWasm, wasmSession);
const [, nodeStats] = await benchSession("ort_native_cpu", ortNode, nodeSession);

const out = {
  model_kb: +(modelBytes.length / 1024).toFixed(1),
  wasm_cold_init_ms: wasmColdLoadMs,
  wasm_in_browser_engine_per_url: wasmStats,
  native_ort_per_url: nodeStats,
};
fs.writeFileSync(path.resolve(extDir, "..", "reports", "onnx_benchmark.json"), JSON.stringify(out, null, 2));
console.log(JSON.stringify(out, null, 2));
