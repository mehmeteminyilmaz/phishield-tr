// Content script (classic): loads ES modules, runs Layer 2 only when Layer 1 is unsure, runs Agent Shield, shows Turkish banner.
(async () => {
  if (window.top !== window) return;
  const ext = (p) => chrome.runtime.getURL(p);
  const send = (m) => chrome.runtime.sendMessage(m);
  try {
    const [{ Featurizer }, page, shield] = await Promise.all([
      import(ext("src/features.js")), import(ext("src/page.js")), import(ext("src/agent_shield.js"))]);
    const url = location.href;
    const { meta, shield: cfg } = await send({ type: "meta" });
    const fz = new Featurizer(meta);

    let res = await send({ type: "analyze", url });
    if (!res || res.skipped || res.error) return;
    if (res.uncertain) {                       // Layer 2 only when the fast model is unsure
      const pg = page.analyzePage(document, url, fz);
      res = await send({ type: "analyze", url, findings: pg.findings, pageScore: pg.score });
    }
    const phishShown = res.level !== "safe";
    if (phishShown) banner(res.level === "dangerous" ? "#b71c1c" : "#e65100", "Phishield-TR", res.text, 0);

    const sh = shield.scanDocument(document, shield.compile(cfg));
    await send({ type: "shield", count: sh.findings.length });
    if (sh.findings.length) {
      banner("#4a148c", "Ajan Kalkanı", `Bu sayfada yapay zekâ ajanlarına yönelik gizli talimat olabilir (${sh.findings.length} bulgu). ` +
        "Bir yapay zekâ ajanı kullanıyorsanız bu sayfayı işlemesine izin vermeyin.", phishShown ? 1 : 0);
    }
  } catch (e) { /* never break the page */ console.debug("Phishield:", e); }

  function banner(color, title, text, slot = 0) {
    const host = document.createElement("div");
    host.style.cssText = `all:initial;position:fixed;left:0;right:0;top:${slot * 74}px;z-index:2147483647`;
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
      .b{font:14px/1.45 system-ui,Segoe UI,sans-serif;background:${color};color:#fff;padding:12px 16px;display:flex;gap:12px;align-items:flex-start;box-shadow:0 2px 8px #0006}
      .t{font-weight:700;white-space:nowrap}.x{margin-left:auto;background:#fff2;border:0;color:#fff;border-radius:4px;padding:4px 10px;cursor:pointer}</style>
      <div class="b"><span class="t"></span><span class="m"></span><button class="x">Kapat</button></div>`;
    root.querySelector(".t").textContent = title;
    root.querySelector(".m").textContent = text;     // textContent: never inject page-derived strings as HTML
    root.querySelector(".x").onclick = () => host.remove();
    document.documentElement.appendChild(host);
  }
})();
