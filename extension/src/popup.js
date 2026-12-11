(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const st = await chrome.storage.session.get(["tab" + tab.id, "shield" + tab.id]);
  const r = st["tab" + tab.id], s = st["shield" + tab.id];
  const o = document.getElementById("o");
  const el = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; e.textContent = txt; return e; };
  if (!r) { o.textContent = "Bu sayfa için sonuç yok."; return; }
  const names = { safe: "Güvenli", suspicious: "Şüpheli", dangerous: "Tehlikeli" };
  o.replaceChildren(el("span", "pill " + r.level, names[r.level]), el("p", "", r.text),
    el("small", "", `Katman ${r.layer} · ${r.latency_ms} ms · tarayıcı içi`));
  if (s && s.count) o.append(el("p", "", ""), el("span", "pill sh", "Ajan Kalkanı"), el("p", "", `${s.count} gizli talimat bulgusu.`));
})();
