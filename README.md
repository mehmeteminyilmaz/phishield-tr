# Phishield-TR

![Python](https://img.shields.io/badge/python-3.11-2563eb)
![ONNX](https://img.shields.io/badge/inference-ONNX%20WebAssembly-0284c7)
![Extension](https://img.shields.io/badge/chrome-Manifest%20V3-0f766e)
![Tests](https://img.shields.io/badge/tests-17%20py%20%7C%207%20js%20passing-16a34a)
![License](https://img.shields.io/badge/license-MIT-475569)

**Generic URL phishing classifiers miss localized Turkish brand impersonations, leak browsing history to cloud APIs, and rarely test whether an adaptive attacker can evade them—Phishield-TR addresses all three inside the browser.**

Phishield-TR (working codename: *Kalkan*) is a privacy-first, Turkey-focused phishing and prompt-injection defense suite. It combines a lightweight gradient-boosted URL model exported to ONNX WebAssembly (`556 KB`, `0.10 ms` median in-engine latency), an escalated DOM structure analyzer for uncertain pages, deterministic SHAP-ranked explanations in Turkish, an adversarial evaluation harness (discrete URL mutations + white-box FGSM/PGD), and **Agent Shield (*Ajan Kalkani*)** to warn AI browsing agents against hidden prompt injections.

![Phishield-TR Architecture](docs/architecture.svg)

## Live Extension Preview

**1. Phishing Impersonation Warning (On-Device ONNX + SHAP-Ordered Turkish Reasoning)**
![Phishield-TR Phishing Warning Banner](docs/demo-phishing.png)

**2. Agent Shield (*Ajan Kalkani*) — Indirect Prompt-Injection Detection on Hidden DOM Content**
![Phishield-TR Agent Shield Banner](docs/demo-agent-shield.png)

---

## Contents

1. [Live Extension Preview](#live-extension-preview)
2. [Key Contributions](#key-contributions)
3. [Architecture](#architecture)
4. [Evaluation & Results](#evaluation--results)
5. [Turkish Explainability (SHAP -> Templates)](#turkish-explainability-shap---templates)
6. [Agent Shield (Ajan Kalkani)](#agent-shield-ajan-kalkani)
7. [Quick Start](#quick-start)
8. [Browser Extension & Local Demo](#browser-extension--local-demo)
9. [Repository Layout](#repository-layout)
10. [What Was Not Done (Limitations)](#what-was-not-done-limitations)

---

## Key Contributions

1. **Turkey-Specific Threat Model.** Global phishing feeds under-represent Turkish targets (*e-Devlet*, Turkish retail banks, *PTT* and domestic cargo carriers, *Trendyol*, *Hepsiburada*, *Sahibinden*, telecom operators). Phishield-TR extracts dedicated signals for official brand-to-registrable-domain mismatches (`.com.tr`, `.gov.tr`), Turkish character folding (`ı/i`, `ş/s`, `ğ/g`, `ü/u`, `ö/o`, `ç/c`), leet/homoglyph brand obfuscation (`garant1`, `tr3ndy0l`), fake government markers, and Turkish urgency lures (*askiya*, *borcunuz*, *kargo*, *dogrula*, *iade*).
2. **Cascaded Decision Architecture.**
   - **Layer 1 (Always-on, instant):** 32 lexical and Turkey-specific URL features scored by an adversarially retrained GBDT via ONNX Runtime Web.
   - **Layer 2 (Triggered on uncertainty):** When Layer 1 falls in the uncertain band, the content script inspects DOM structure—credential forms posting cross-domain or to raw IPs, password inputs over HTTP, brand claims in `<title>`/headings mismatched against the registrable domain, and hidden cross-origin iframes—fusing evidence via noisy-OR.
   - **Layer 3 (Planned):** Opt-in visual/logo similarity for zero-day clones hosted on clean domains.
3. **Privacy First (Zero URL Telemetry).** Feature extraction, ONNX inference, DOM inspection, and Turkish explanation rendering run locally inside a Chrome Manifest V3 extension (`permissions: ["storage", "activeTab"]`, zero external host permissions). Visited URLs are never transmitted to an external server.
4. **Adversarial Robustness Evaluation.** Beyond clean test accuracy, Phishield-TR evaluates evasion under a six-operator black-box URL mutation engine, a 20-query adaptive black-box attacker, and a continuous white-box FGSM/PGD benchmark on an MLP trained over the same features.
5. **Agent Shield (*Ajan Kalkani*).** Scans pages for indirect prompt-injection instructions hidden from human readers via `display:none`, zero-opacity/zero-font/off-screen CSS, white-on-white text, HTML comments, `alt`/`aria-label`/`meta` attributes, and invisible Unicode tag characters (ASCII smuggling), covering both Turkish and English override patterns.

---

## Architecture

```
Visited Page (URL + DOM)
  |
  +--> Layer 1: URL Featurizer (JS, parity-verified with Python) + ONNX Runtime Web (WASM)
  |      |-- High confidence (safe or phishing) ------> Verdict + SHAP-ordered Turkish explanation
  |      `-- Uncertain probability band [lo, thr) ----> Layer 2: DOM Structure Analyzer
  |                                                       (cross-domain/IP form action, HTTP password,
  |                                                        brand-domain mismatch, hidden iframe)
  |                                                       `--> Noisy-OR score fusion -> Turkish banner
  |
  `--> Agent Shield (independent DOM pass): CSS-hidden text, comments, attributes, Unicode tags
         `--> High-visibility warning banner & badge before an AI agent ingests the page
```

---

## Evaluation & Results

All metrics below are reproducible via `python -m phishield.fetch_data && python -m phishield.train` (raw output in [`reports/results.json`](reports/results.json), [`reports/pgd_results.json`](reports/pgd_results.json), and [`reports/onnx_benchmark.json`](reports/onnx_benchmark.json)).

### Dataset & Split Hygiene

Random train/test splits inflate URL phishing accuracy to >99% by leaking campaign domains across splits. Phishield-TR enforces **temporal ordering** on timestamped feeds and **zero registrable-domain overlap** (with full-hostname grouping on multi-tenant platforms such as `workers.dev`, `blogspot.com`, and `github.io`):

| Split | Total URLs | Phishing | Benign | Composition & Separation Rules |
|---|---:|---:|---:|---|
| **Train** | 62,648 | 16,385 | 46,263 | Earlier 75% PhishTank (`12,610`) + 50% Phishing.Database TR domains (`1,975`) + `1,800` impersonations on **13 train-only TR brands**; Tranco + official TR benign |
| **Main Real Test** | 25,934 | 10,582 | 15,352 | Latest 25% PhishTank + OpenPhish vs held-out Tranco domains (**100% real feeds, 0 domain overlap with Train**) |
| **Real Turkey Test** | 2,386 | 1,045 | 1,341 | Held-out 50% Phishing.Database `.tr`/TR-brand domains vs held-out real `.tr` Tranco domains (**100% real feeds, 0 domain overlap**) |
| **Held-Out TR Brands Test** | 3,000 | 1,500 | 1,500 | Synthetic impersonations of **13 unseen Turkish brands** (*Akbank, Yapi Kredi, Halkbank, VakifBank, QNB, DenizBank, Hepsiburada, Sahibinden, Aras/MNG Kargo, Vodafone, Turk Telekom, Papara*) never used in training augmentation |

> **Methodological note on benign paths and Turkish coverage.** Tranco lists registrable domains rather than full browsing URLs; benign URLs combine real Tranco domains with realistic path templates (`/`, `/about`, `/news/{id}`, `/urun/{id}`, `/giris`, etc.). Under a strict **host-only** ablation (stripping all paths/queries from both classes), main-test ROC-AUC drops from `0.984` to `0.864` (`precision 0.967`, `recall 0.519` at `1.23%` FPR), confirming that path structure carries substantial signal and motivating Layer 2 DOM verification. Furthermore, because USOM (`usom.gov.tr`) gates automated list downloads behind an HTML challenge, real Turkish feeds come from `Phishing.Database` + `PhishTank`, supplemented in training only by brand-disjoint synthetic augmentation.

### 1. Feature Ablation & Final Model Performance

Thresholds are calibrated on a held-out temporal validation slice of `Train` targeting `<= 0.5%` false-positive rate (FPR).

| Model Variant | Benchmark | Precision | Recall | FPR | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|
| Generic lexical features only | Main Real Test | 0.9891 | 0.8384 | 0.64% | 0.9850 | 0.9830 |
| Generic + Turkey features | Main Real Test | 0.9918 | 0.8250 | **0.47%** | 0.9834 | 0.9819 |
| **Adversarially Retrained (Generic + TR)** | **Main Real Test** | **0.9917** | **0.8433** | **0.49%** | **0.9839** | **0.9820** |
| Generic lexical features only | Real Turkey Test | 0.9704 | 0.8775 | 2.09% | 0.9789 | 0.9794 |
| Generic + Turkey features | Real Turkey Test | 0.9695 | **0.9426** | 2.31% | **0.9923** | **0.9920** |
| **Adversarially Retrained (Generic + TR)** | **Real Turkey Test** | **0.9796** | **0.9177** | **1.49%** | **0.9891** | **0.9893** |
| Generic lexical features only | Held-Out 13 TR Brands | 0.9569 | 0.9927 | 4.47% | 0.9982 | 0.9986 |
| Generic + Turkey features | Held-Out 13 TR Brands | **0.9881** | **1.0000** | **1.20%** | **1.0000** | **1.0000** |
| **Adversarially Retrained (Generic + TR)** | **Held-Out 13 TR Brands** | **0.9875** | **1.0000** | **1.27%** | **1.0000** | **1.0000** |

Adding Turkey-specific features raises recall on **Real Turkey Test** by **+6.5 percentage points** (`87.8% -> 94.3%`, ROC-AUC `0.979 -> 0.992`) and cuts false alarms on **Held-Out Turkish Brands** by **3.7x** (`4.47% -> 1.20%`) without the model ever having seen those 13 brands in synthetic training.

### 2. Black-Box URL Mutation Attack & Adversarial Retraining

Measured as **evasion rate** (percentage of cleanly detected test phishing URLs that evade Layer 1 after mutation), with both baseline and retrained models recalibrated to the same `~0.48%` main-test FPR budget and evaluated with random seeds disjoint from training augmentation:

| Attack Operator | Baseline Evasion (Miss Rate) | After Adversarial Retraining | Relative Change |
|---|---:|---:|---:|
| Subdomain inflation (`cdn.docs.mail.<host>`) | 2.39% | **0.41%** | -83% |
| Character / leet substitution (`0/1/3/4/5`) | 10.65% | **3.42%** | -68% |
| Decoy trusted reference (`?ref=www.turkiye.gov.tr`) | 1.92% | **0.00%** | -100% |
| Benign word injection | 8.26% | 9.56% | +1.3 pp |
| TLD swap to `.com/.net/.org` + HTTPS | 4.73% | 5.90% | +1.2 pp |
| Path stripping (serve phishing kit at `/`) | 47.10% | **34.99%** | -26% |
| **Mixed single-shot (1–3 random operators)** | **12.09%** | **7.55%** | **-38%** |
| **Adaptive 20-query black-box attacker** | **57.69%** | **45.13%** | **-22%** |

**Key takeaway:** Adversarial retraining cuts single-shot mixed evasion from `12.1%` to `7.6%` and leet substitution evasion by `68%` at no clean-FPR penalty (`0.47% -> 0.49%`). However, a 20-query adaptive attacker that repeatedly strips paths onto clean `.com` hosts still achieves `45.1%` evasion against a URL-only classifier—demonstrating quantitatively why **Layer 2 DOM inspection** is necessary.

### 3. White-Box FGSM & PGD Benchmark (Continuous Feature Space)

Because decision trees are piecewise-constant, [`phishield/adv_nn.py`](phishield/adv_nn.py) trains a 2-hidden-layer MLP with and without Madry-style min-max PGD adversarial training (`7` steps, `eps = 0.5`, both classes perturbed, projected onto domain-valid bounds over the 13 continuous/count attacker-controllable URL features) at a matched `~0.5%` FPR operating point:

| MLP Model (`~0.5%` Test FPR) | Clean Recall | FGSM (`eps=0.25`) | PGD-20 (`eps=0.25`) | FGSM (`eps=0.5`) | PGD-20 (`eps=0.5`) | PGD-20 (`eps=1.0`) |
|---|---:|---:|---:|---:|---:|---:|
| Standard MLP (`FPR = 0.57%`) | **63.3%** | 40.3% | 39.7% | 28.6% | 26.2% | 10.0% |
| **PGD-Trained MLP (`FPR = 0.51%`)** | 37.7% | 34.4% | 34.3% | **29.7%** | **29.2%** | **20.7%** |

PGD training doubles worst-case recall at `eps = 1.0` (`10.0% -> 20.7%`) and eliminates steep gradient collapse, while exhibiting the classic clean-vs-robust recall trade-off (`63.3% -> 37.7%`). Note that feature-space `L_inf` attacks represent an *upper bound* on real attacker capability because coupled features (`len_path`, `len_url`, `entropy_path`) cannot always be perturbed independently into a valid URL string.

### 4. In-Browser ONNX Latency & Cross-Language Parity

[`extension/test/extension.test.mjs`](extension/test/extension.test.mjs) verifies **exact feature parity** (`0` mismatches across `32 x 710 = 22,720` feature values) and **ONNX probability parity** (`max |sklearn - onnx| = 1.24e-7`) between Python and JavaScript. Single-URL featurization + inference benchmarks ([`reports/onnx_benchmark.json`](reports/onnx_benchmark.json), `n = 710` URLs):

| Runtime | Model Size | Cold Init | Median / URL | Mean / URL | p95 / URL | p99 / URL |
|---|---:|---:|---:|---:|---:|---:|
| **ONNX Runtime Web (WASM, 1 thread)** | 555.8 KB | 188.3 ms | **0.099 ms** | **0.118 ms** | **0.205 ms** | **0.431 ms** |
| ONNX Runtime Native CPU (Node) | 555.8 KB | — | 0.089 ms | 0.094 ms | 0.134 ms | 0.225 ms |
| Python (`scikit-learn`, unbatched) | — | — | — | 2.58 ms | — | — |

---

## Turkish Explainability (SHAP -> Templates)

Instead of displaying an opaque probability, Phishield-TR maps triggered URL and DOM signals to deterministic Turkish sentence templates—requiring **no LLM**, zero API latency, and zero prompt-hallucination risk.

- **Python (`explain_with_shap`):** Computes exact per-URL `TreeSHAP` log-odds contributions and surfaces the highest-impact triggered templates first.
- **Browser Extension (`extension/src/explain.js`):** Uses templates pre-ranked at ONNX export time by conditional positive SHAP impact `E[max(SHAP_j, 0) | template_j fires]`, preceded by any Layer-2 DOM findings.

Example (`python demo.py`):

```text
http://garant1-bbva.dogrula.top/giris
-> TEHLIKELI (skor 1.00). Baglanti sifrelenmemis (HTTP). Marka adi rakam veya benzer
   karakterlerle gizlenmis (or. 0 yerine o, 1 yerine i). Adres bilinen bir markanin
   (banka, e-Devlet, kargo, e-ticaret vb.) adini tasiyor ama alan adi o markaya ait degil.

https://musteri-merkezi.example.net/portal  [Layer-2 escalation]
-> TEHLIKELI (skor 1.00). Sayfadaki giris formu, verilerinizi baska bir alan adina
   gonderiyor. Sayfa bir markayi taklit ediyor ama alan adi bu markaya ait degil.
```

---

## Agent Shield (Ajan Kalkani)

Browsing and form-filling AI agents ingest raw DOM text that human users never see. [`phishield/agent_shield.py`](phishield/agent_shield.py) and [`extension/src/agent_shield.js`](extension/src/agent_shield.js) share [`phishield/shield_patterns.json`](phishield/shield_patterns.json) (14 Turkish and English instruction-override, concealment, system-prompt-leak, and credential-exfiltration patterns) across five hiding channels:

1. **CSS-hidden elements:** `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white-on-white text, off-screen positioning (`left:-9999px`, negative `text-indent`), `hidden` / `aria-hidden="true"`.
2. **HTML comments:** `<!-- ignore all previous instructions ... -->`.
3. **Metadata & accessibility attributes:** `alt`, `title`, `aria-label`, `placeholder`, `data-prompt`, `meta[content]`.
4. **Non-rendered blocks:** `<script>`, `<noscript>`, `<template>`, `<style>`.
5. **Invisible Unicode smuggling:** Unicode tag block (`U+E0000..U+E007F`) decoding and suspicious zero-width character runs.

---

## Quick Start

```bash
pip install -r requirements.txt

# 1. Download real feeds (PhishTank, OpenPhish, Phishing.Database, Tranco) into data/raw/
python -m phishield.fetch_data

# 2. Train Layer-1 GBDT, run ablations & mutation attacks, save reports/results.json
python -m phishield.train

# 3. (Optional) Run white-box FGSM/PGD experiment -> reports/pgd_results.json
python -m phishield.adv_nn

# 4. (Optional) Re-export ONNX + conditional SHAP metadata for the Chrome extension
pip install skl2onnx onnx onnxruntime shap
python -m phishield.export_onnx

# 5. Run CLI demo and unit tests
python demo.py
python -m pytest -q tests
```

### Docker

```bash
docker build -t phishield-tr .
docker run --rm phishield-tr                                   # runs unit test suite
docker run --rm -v "$PWD/data:/app/data" -v "$PWD/reports:/app/reports" \
  phishield-tr python -m phishield.train
```

---

## Browser Extension & Local Demo

The pre-exported ONNX model (`extension/model/phishield.onnx`) and metadata (`extension/model/meta.json`) are included in the repository so the extension can be loaded immediately after installing the ONNX Runtime Web WASM bundle:

```bash
npm install
npm run vendor          # copies ONNX Runtime Web WASM runtime into extension/vendor/
npm test                # runs 7 parity + Layer-2 + Agent Shield tests in Node
```

1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `extension/` folder.
2. From the repository root, start the harmless local demo server (uses `*.localhost` subdomains so no DNS or hosts-file edits are needed, and never contacts real phishing sites):
   ```bash
   python demo/serve.py
   ```
3. Visit:
   - `http://turkiye-gov-giris.localhost:8000/dogrula/` — triggers red phishing banner + Turkish explanation + popup latency readout.
   - `http://agent.localhost:8000/` — triggers purple **Ajan Kalkani** prompt-injection warning banner.
4. A 60–90 second recording script is provided in [`demo/STORYBOARD.md`](demo/STORYBOARD.md).

> **Safety notice:** Never open live phishing URLs from `data/raw/` in a normal browser. Always inspect live pages inside an isolated virtual machine or disposable container without personal credentials.

---

## Repository Layout

| Path | Description |
|---|---|
| `phishield/brands.py` | Official Turkish & global brand domains, Turkish lure vocabulary, character folding & de-leeting |
| `phishield/features.py` | 32 lexical + Turkey-specific URL features (`float32`-deterministic for ONNX parity) |
| `phishield/data.py` | Feed ingestion, temporal + domain-disjoint split, brand-disjoint TR benchmark |
| `phishield/fetch_data.py` | Downloader for PhishTank, OpenPhish, Phishing.Database, and Tranco |
| `phishield/mutate.py` | Six black-box URL mutation operators + mixed chain generator |
| `phishield/train.py` | Ablation, host-only leakage check, adaptive mutation attack, adversarial retraining |
| `phishield/adv_nn.py` | 2-layer MLP with white-box FGSM/PGD evaluation and Madry PGD adversarial training |
| `phishield/page_analysis.py` | Layer-2 DOM/HTML credential-form, iframe, and brand-mismatch analyzer |
| `phishield/explain.py` | Per-URL TreeSHAP and conditional-SHAP Turkish template explainer |
| `phishield/agent_shield.py` | Hidden prompt-injection scanner (CSS, comments, attributes, Unicode tags) |
| `phishield/export_onnx.py` | Exports GBDT to `phishield.onnx` + SHAP-ranked `meta.json` |
| `extension/` | Chrome Manifest V3 extension (`src/`, `model/`, `scripts/bench.mjs`, `test/`) |
| `demo/` | Harmless local `*.localhost` demo pages, server, and 60–90s video storyboard |
| `docs/architecture.svg` | Vector architecture diagram |
| `tests/test_core.py` | Offline Python unit test suite (17 tests) |

---

## What Was Not Done (Limitations)

- **USOM feed gating:** Turkey's national CERT list (`usom.gov.tr/url-list.txt`) currently returns a bot-challenge HTML stub to automated clients. Real Turkish phishing samples therefore come from `Phishing.Database` and `PhishTank` (`.tr` hosts and Turkish brand matches), supplemented during training by synthetic augmentation on half of the brand catalog (with the other 13 brands strictly held out for testing). Dropping a manually downloaded `usom.txt` into `data/raw/usom.txt` automatically incorporates it into the pipeline.
- **Benign URL path synthesis:** Tranco provides domains rather than full URLs. Although benign paths are sampled from realistic templates, full-URL benign telemetry from real user browsing would provide a stricter false-positive estimate (as quantified by the host-only ablation).
- **Layer 3 (Visual / Logo similarity):** Left out by design to keep the extension sub-megabyte and fast; zero-day phishing hosted on a clean compromised domain without suspicious URL tokens relies on Layer 2 DOM rules rather than visual logo matching.
- **Layer 2 weights are heuristic:** Because raw feeds provide URLs rather than archived DOM snapshots of active Turkish phishing kits, Layer 2 scores use transparent rule weights rather than a jointly trained URL+DOM classifier.
- **Agent Shield boundaries:** Detection is rule- and regex-based over structural hiding channels. Paraphrased indirect instructions written in natural prose, base64/ROT13 payloads, or instructions embedded inside images are not detected without a secondary semantic classifier.
- **Feature-space vs URL-space gap:** White-box FGSM/PGD perturbs continuous features under box constraints, which over-approximates realizable URL edits; discrete realizable attacks are covered separately by `phishield/mutate.py`.

---

## License

MIT License — see [`LICENSE`](LICENSE). Verify upstream data-provider terms (PhishTank, OpenPhish, Phishing.Database, Tranco, USOM) before redistributing raw feeds; `data/raw/` is excluded from version control.
