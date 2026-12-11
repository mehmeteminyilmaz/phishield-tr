# Phishield-TR

![Python](https://img.shields.io/badge/python-3.11-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

**A privacy-first, Turkey-focused phishing detector that measures its own robustness against an adversary who mutates malicious URLs to evade it.**

Phishield-TR (working name: Kalkan) targets threats that generic datasets under-represent: e-Devlet, bank, PTT/cargo, e-commerce and mobile-operator impersonation. It combines a lightweight URL model with Turkey-specific features, an adversarial mutation engine, template-based Turkish explanations, and a scanner for hidden prompt-injection content aimed at AI agents.

---

## Contents

1. [Architecture](#architecture)
2. [Results](#results)
3. [Features](#features)
4. [Quick start](#quick-start)
5. [Repository layout](#repository-layout)
6. [Roadmap](#roadmap)
7. [Limitations](#limitations)

---

## Architecture

```
                  URL
                   |
                   v
   Layer 1: URL model (gradient boosting; generic + Turkey features)
                   |
        confident -+-> verdict + Turkish explanation
                   |
        uncertain  v
   Layer 2: page structure                      [planned]
      cross-domain login form, brand/domain mismatch, hidden iframe
                   |
        optional   v
   Layer 3: logo / screenshot similarity        [planned]

   Agent Shield (independent): scans HTML for hidden prompt-injection
   (invisible text, HTML comments, attributes)  [core implemented]
```

Design principles:

- **Cheap first, expensive only when needed.** Layer 1 always runs; heavier layers run on uncertain cases only.
- **Privacy by design.** The target deployment runs inference in the browser (ONNX) so visited URLs never leave the device. A server API is intended only as an opt-in "advanced analysis" mode.
- **Measure the adversary.** Robustness is evaluated against a mutation engine, not only on clean test data.

## Results

Reproduce with `python -m phishield.train`. Raw output is in `reports/results.json`.

> **Important.** The malicious set is mostly synthetic (about 6,000 generated URLs plus about 300 real OpenPhish URLs). URLhaus returned HTTP 410 and the USOM endpoint returned HTML instead of a list when fetched, so no real Turkish feed is included yet. The near-perfect numbers below measure how well the model recovers the project's own generator. They are **not** an estimate of real-world performance and should not be quoted as such.

### Detection (time-ordered, domain-disjoint split)

| Model | Test set | Precision | Recall | False-positive rate |
|---|---|---|---|---|
| Generic features | Main | 0.990 | 0.976 | 0.0047 |
| Generic + Turkey features | Main | 0.995 | 0.991 | 0.0022 |
| Generic features | Synthetic TR | 1.000 | 0.979 | 0.0000 |
| Generic + Turkey features | Synthetic TR | 0.981 | 0.991 | 0.0193 |

The Turkey features improve the main test set but increase false positives on the synthetic Turkish set. This needs investigation with real data.

### Evasion by mutation (share of phishing URLs missed)

| Mutation | Baseline model | After adversarial retraining |
|---|---|---|
| None (clean) | 0.9% | 0.0% |
| Benign word insertion | 1.0% | 0.0% |
| Subdomain inflation | 0.1% | 0.0% |
| Character substitution (0/1/3/4/5) | 2.0% | 0.1% |
| TLD swap to .com + HTTPS | 2.7% | 0.1% |
| Path stripping | 0.5% | 0.0% |
| Decoy `?ref=` parameter | 0.5% | 0.0% |
| Mixed (1 to 3 operations) | 2.6% | 0.1% |

Retraining adds mutated copies of training phishing URLs only; test data is never mutated into training. The attack is weak here because synthetic phishing is easy to separate. The harness is reusable; the table becomes informative on real data. Mutations are black-box edits in URL space. FGSM/PGD are not implemented (tree models are non-differentiable); an MLP variant is planned.

### Latency

About 1 ms per URL in Python (feature extraction plus prediction). In-browser ONNX latency is not yet measured.

## Features

- **Turkey-specific threat model.** Brand-to-official-domain map (e-Devlet, banks, cargo, e-commerce, operators), Turkish lure keywords ("askiya", "borcunuz", "kargo", "dogrula"), Turkish character folding (ı/i, ş/s, ö/o) and leet de-obfuscation.
- **Adversarial evaluation.** Six mutation operators plus a mixed mode, with before/after reporting.
- **Explainable output in Turkish.** Triggered features map to fixed sentence templates; no LLM is involved, so output is fast and deterministic.
- **Agent Shield (Ajan Kalkanı).** Detects instruction-override text hidden via CSS, comments or attributes, with Turkish and English patterns.

Example explanation:

```
http://turkiye-gov-giris.xyz/dogrula
TEHLİKELİ (skor 1.00). Adres bilinen bir markanın adını taşıyor ama alan adı o markaya
ait değil. Adres resmî kurum gibi görünüyor ancak gerçek bir .gov.tr alan adı değil.
```

## Quick start

```bash
pip install -r requirements.txt
python -m phishield.fetch_data     # optional: download Tranco / OpenPhish / USOM
python -m phishield.train          # train, attack, retrain, write reports/results.json
python demo.py                     # Turkish explanations + Agent Shield demo
```

Without `data/raw_urls.csv` the pipeline falls back to fully synthetic data.

Data sources and terms: check each provider's terms before use or redistribution. Raw feeds and trained models are excluded from version control. Never open live phishing pages in a normal browser; collect page content only inside an isolated VM or container.

## Repository layout

| Path | Purpose |
|---|---|
| `phishield/brands.py` | Brand map, lure keywords, character folding |
| `phishield/features.py` | URL features (`tr_*` are Turkey-specific) |
| `phishield/data.py` | Dataset builder, synthetic generators, time and domain split |
| `phishield/fetch_data.py` | Feed downloader |
| `phishield/mutate.py` | Mutation engine |
| `phishield/train.py` | Ablation, attack, adversarial retraining |
| `phishield/explain.py` | Turkish template explanations |
| `phishield/agent_shield.py` | Hidden prompt-injection scanner |

## Roadmap

| Stage | Status |
|---|---|
| URL model, time/domain split | Done (synthetic-heavy data) |
| Turkey-specific features | Done |
| Mutation engine, adversarial retraining | Done |
| Turkish explanations | Done (rule-triggered) |
| Agent Shield core | Done (heuristic) |
| Real Turkish data (USOM, PhishTank) | Pending |
| Page analysis (Layer 2) | Planned |
| ONNX export and browser extension | Planned |
| SHAP-based explanation ordering | Planned |
| Logo similarity (Layer 3) | Planned |
| Docker, demo video, architecture diagram | Planned |

## Limitations

- No real Turkish phishing data is ingested; most malicious samples are synthetic.
- No page analysis, logo similarity, ONNX export or browser extension yet.
- Explanations are rule-triggered; SHAP is not yet wired to templates.
- Agent Shield is regex-based; paraphrased or encoded injections will be missed, and it has not been tested on real pages.
- Mutation attacks are black-box URL edits; no gradient-based attacks.
- No live sandboxed crawl of phishing pages has been performed.

## License

MIT
