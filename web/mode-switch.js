(function () {
  const KEY = "authshield_ui_ctx_v1";
  const ids = ["baseUrl", "apiKey", "userId"];

  function readCtx() {
    try { return JSON.parse(sessionStorage.getItem(KEY) || "{}"); } catch { return {}; }
  }
  function writeCtx(patch) {
    const next = Object.assign(readCtx(), patch);
    try { sessionStorage.setItem(KEY, JSON.stringify(next)); } catch {}
  }

  function bind() {
    const ctx = readCtx();
    for (const id of ids) {
      const el = document.getElementById(id);
      if (!el) continue;
      if (ctx[id] && !el.value) el.value = ctx[id];
      el.addEventListener("input", () => writeCtx({ [id]: el.value.trim() }));
      el.addEventListener("change", () => writeCtx({ [id]: el.value.trim() }));
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bind);
  } else {
    bind();
  }
})();