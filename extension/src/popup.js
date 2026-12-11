(async () => {
  const o = document.getElementById("o");
  const el = (tag, cls, txt) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.textContent = txt;
    return e;
  };
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) {
      o.textContent = "Aktif sekme bulunamadı.";
      return;
    }
    let st = await chrome.storage.session.get(["tab" + tab.id, "shield" + tab.id]);
    let r = st["tab" + tab.id];
    const s = st["shield" + tab.id];

    // Fallback: if the tab was opened before the extension was loaded/reloaded, run Layer-1 on demand
    if (!r && tab.url && /^https?:/i.test(tab.url)) {
      const res = await chrome.runtime.sendMessage({ type: "analyze", url: tab.url, tabId: tab.id });
      if (res && !res.skipped && !res.error) r = res;
      else if (res && res.error) {
        o.textContent = "Hata: " + res.error;
        return;
      }
    }

    if (!r) {
      o.textContent = "Bu sayfa (tarayıcı iç sayfası) analiz kapsamı dışındadır.";
      return;
    }
    const names = { safe: "Güvenli", suspicious: "Şüpheli", dangerous: "Tehlikeli" };
    o.replaceChildren(
      el("span", "pill " + r.level, names[r.level]),
      el("p", "", r.text),
      el("small", "", `Katman ${r.layer} · ${r.latency_ms} ms · tarayıcı içi ONNX`)
    );
    if (s && s.count) {
      o.append(
        el("p", "", ""),
        el("span", "pill sh", "Ajan Kalkanı"),
        el("p", "", `Bu sayfada ${s.count} adet gizli talimat (prompt injection) bulgusu tespit edildi.`)
      );
    }
  } catch (e) {
    o.textContent = "Hata: " + String(e);
  }
})();
