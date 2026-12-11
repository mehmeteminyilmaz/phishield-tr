// Copies the ONNX Runtime Web files the service worker needs into extension/vendor (git-ignored, ~15 MB wasm).
import fs from "node:fs";
fs.mkdirSync("vendor", { recursive: true });
for (const f of ["ort.wasm.bundle.min.mjs", "ort-wasm-simd-threaded.wasm", "ort-wasm-simd-threaded.mjs"]) {
  fs.copyFileSync(`node_modules/onnxruntime-web/dist/${f}`, `vendor/${f}`);
  console.log("vendored", f);
}
