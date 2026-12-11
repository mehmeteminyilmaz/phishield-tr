# Phishield-TR

**Phishield-TR (working name: Kalkan) is a privacy-first, Turkey-focused phishing detector that measures its own robustness against an adversary who mutates malicious URLs to evade it.**

> Status: Weeks 1, 2, 4 and the Agent Shield core are implemented as a Python research pipeline. Page layer (3), ONNX/extension (5), Docker/demo (6) are **not built yet**. See "What I did not do".

## Architecture (target)

```
URL ──► Layer 1: URL model (GBDT, generic + Turkey features, runs in-browser via ONNX)
          │ confident → verdict + Turkish explanation
          ▼ uncertain
        Layer 2: page structure (cross-domain login form, brand/domain mismatch, hidden iframe)   [planned]
          ▼ optional
        Layer 3: logo / screenshot similarity                                                      [planned]
Agent Shield: scans HTML for hidden prompt-injection (white text, display:none, comments)          [core done]
```

## Results (current run: `python -m phishield.train`, see `reports/results.json`)

> ⚠️ **Read this first.** The malicious set is mostly *synthetic* (6k generated URLs + 300 real OpenPhish URLs). URLhaus returned HTTP 410 and the USOM endpoint returned HTML instead of a list when I fetched them, so no real Turkish feed is in the data. The near-perfect numbers below therefore measure "can the model recover my own generator", **not real-world performance**. Re-run with real feeds before quoting any number.

| Setting | Precision | Recall | False-positive rate |
|---|---|---|---|
| Generic features only (main test) | 0.990 | 0.975 | 0.0047 |
| Generic + Turkey features (main test) | 0.995 | 0.991 | 0.0022 |
| Generic only, synthetic TR test set | 1.000 | 0.978 | 0.000 |
| Generic + Turkey, synthetic TR test set | 0.980 | 0.991 | 0.020 |

Split: time-ordered (latest 25% = test) and **domain-disjoint** (0 overlapping registrable domains).
Honest note: on the TR set the Turkey features did *not* reduce errors on precision (more false positives on official-brand URLs); this needs investigation with real data.

### Mutation attack (share of phishing URLs missed)

| Mutation | Before | After adversarial retraining |
|---|---|---|
| none | 0.9% | 0.0% |
| benign words | 1.0% | 0.0% |
| subdomain inflation | 0.5% | 0.0% |
| char swap (0/1/3/4/5) | 2.0% | 0.1% |
| TLD→.com + https | 1.6% | 0.1% |
| strip path | 0.5% | 0.0% |
| decoy `?ref=` | 0.5% | 0.0% |
| mixed (1–3 ops) | 2.5% | 0.1% |

The attack is weak against this model because synthetic phishing is easy. The harness is what is reusable; the table will only become impressive/meaningful on real data. Mutations are black-box URL-space edits; **no FGSM/PGD yet** (tree models are non-differentiable; planned for an MLP variant).

Latency: ~0.87 ms/URL in Python (features + predict). Browser/ONNX latency not measured yet.

## Components

- `phishield/brands.py` – brand→official-domain map, Turkish lures, ı/ş/ö folding, leet de-obfuscation
- `phishield/features.py` – 40+ URL features (`tr_*` are Turkey-specific)
- `phishield/data.py` – dataset builder, synthetic generators, time + domain split
- `phishield/fetch_data.py` – Tranco / OpenPhish / URLhaus / USOM downloader (check each source's terms)
- `phishield/mutate.py` – mutation engine
- `phishield/train.py` – ablation, attack, adversarial retraining
- `phishield/explain.py` – Turkish template explanations (rule-triggered; SHAP ordering optional)
- `phishield/agent_shield.py` – hidden-prompt-injection scanner (TR + EN patterns)

## What I did not do

- No real Turkish phishing data; USOM/PhishTank/URLhaus not ingested.
- No page analysis (Layer 2), no logo similarity (Layer 3).
- No ONNX export, browser extension, or in-browser latency numbers.
- Explanations use rule triggers, not real SHAP→template mapping yet.
- Agent Shield is regex/heuristic; paraphrased or encoded injections will be missed; untested on real pages.
- No safe sandbox crawl of live phishing pages. When doing so, use an isolated VM/container only.
