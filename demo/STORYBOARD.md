# Demo video storyboard (60-90 s)

Setup: `cd extension && npm i && npm run vendor`, load `extension/` via `chrome://extensions` (Developer mode, Load unpacked), run `python demo/serve.py`.

| Time | Scene | Narration (EN subtitle) |
|---|---|---|
| 0:00-0:08 | README title + one-line problem statement | "Phishing detection that never sends your browsing history anywhere." |
| 0:08-0:30 | Open `http://turkiye-gov-giris.localhost:8000/dogrula/`; red banner and Turkish reasoning appear; open popup (layer, latency in ms) | "Looks like e-Devlet, domain is not .gov.tr, lure words in the URL. All on-device." |
| 0:30-0:42 | DevTools > Network tab: no requests from the extension | "No network calls. The ONNX model runs inside the browser." |
| 0:42-1:05 | Open `http://agent.localhost:8000/`; purple Ajan Kalkanı banner | "Hidden white text and comments telling AI agents to ignore their instructions." |
| 1:05-1:20 | Terminal: `python -m phishield.train` summary / results table in README | "Evasion by mutation drops after adversarial retraining, at the same false-alarm budget." |
