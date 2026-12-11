// Copies the ONNX Runtime Web files the service worker needs into extension/vendor (git-ignored, ~15 MB wasm).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const extDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const nmDir = fs.existsSync(path.join(extDir, "node_modules"))
  ? path.join(extDir, "node_modules")
  : path.resolve(extDir, "..", "node_modules");

fs.mkdirSync(path.join(extDir, "vendor"), { recursive: true });
for (const f of ["ort.wasm.bundle.min.mjs", "ort-wasm-simd-threaded.wasm", "ort-wasm-simd-threaded.mjs"]) {
  fs.copyFileSync(path.join(nmDir, "onnxruntime-web", "dist", f), path.join(extDir, "vendor", f));
  console.log("vendored", f);
}
