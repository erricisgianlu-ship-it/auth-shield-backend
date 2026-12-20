(() => {
  const STORAGE_KEY = "authshield_extra_help";

  const FIELD_HINTS = {
    baseUrl: "Indirizzo del server AuthShield (in locale di solito http://localhost:8080).",
    apiKey: "Chiave o token opzionale; serve solo se il server protegge le rotte /v1/.",
    userId: "Identificativo del proprietario della cassaforte (es. u-1).",
    vaultUserId: "Deve corrispondere all'utente autenticato per evitare errori 403.",
    deviceId: "ID del dispositivo da controllare o revocare con il Kill Switch.",
    vaultDeviceId: "Opzionale: associa l'operazione a un dispositivo specifico.",
    targetDevice: "Dispositivo interessato dalla richiesta di recupero con attesa.",
    recUserId: "Utente per cui aprire, controllare o annullare il recupero.",
    recDeviceId: "Dispositivo di destinazione del recupero Time-Lock.",
    passphrase: "Resta nel browser: se la perdi, il blob cifrato non e recuperabile.",
    vaultVersion: "Numero di versione atteso: evita sovrascritture concorrenti (409 Conflict).",
    entryTitle: "Nome leggibile della voce (es. Email, Banca).",
    entryTotp: "Solo salvataggio nel blob cifrato; non genera codici in questa UI."
  };

  const style = document.createElement("style");
  style.textContent = `
    #asMenuBtn{position:fixed;right:14px;bottom:14px;z-index:10000;padding:10px 14px;border-radius:999px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font:600 13px/1 system-ui,sans-serif;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}
    #asDrawer{position:fixed;top:0;right:0;width:min(360px,92vw);height:100vh;z-index:10001;background:#0b1220;color:#e2e8f0;border-left:1px solid #334155;padding:18px;box-sizing:border-box;overflow:auto;transform:translateX(100%);transition:transform .2s ease;font:14px/1.45 system-ui,sans-serif}
    #asDrawer.open{transform:translateX(0)}
    #asDrawer h2{margin:0 0 12px;font-size:17px}
    #asDrawer details{margin:10px 0;padding:10px 12px;border:1px solid #1e293b;border-radius:10px;background:#111a2e}
    #asDrawer summary{cursor:pointer;font-weight:600}
    #asDrawer .row{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap;align-items:center}
    #asDrawer button{padding:8px 10px;border-radius:8px;border:1px solid #334155;background:#1e293b;color:#f8fafc;cursor:pointer}
    .as-toggle{display:flex;gap:8px;align-items:center;cursor:pointer;user-select:none}
    .as-field-hint{display:block;margin-top:4px;font-size:12px;line-height:1.35;color:#94a3b8}
  `;
  document.head.appendChild(style);

  const btn = document.createElement("button");
  btn.id = "asMenuBtn";
  btn.type = "button";
  btn.textContent = "Menu & Aiuto";

  const drawer = document.createElement("aside");
  drawer.id = "asDrawer";
  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center">
      <h2>AuthShield</h2>
      <button id="asClose" type="button">Chiudi</button>
    </div>
    <details open>
      <summary>Manuale veloce</summary>
      <ol style="padding-left:18px;margin:8px 0">
        <li><b>Dispositivi:</b> controlla o blocca subito un device perso.</li>
        <li><b>Cassaforte:</b> cifratura locale; se perdi la frase non si recupera.</li>
        <li><b>Recupero:</b> l'attesa protegge da sblocchi abusivi.</li>
      </ol>
      <p style="margin:6px 0;font-size:12px;color:#94a3b8">401/403: accesso negato · 409: modifica in conflitto · 423: attesa attiva.</p>
    </details>
    <details open>
      <summary>Impostazioni base</summary>
      <label class="as-toggle" style="margin-top:8px">
        <input id="asExtraHelp" type="checkbox" />
        <span>Spiegazioni extra nei campi</span>
      </label>
      <div class="row">
        <button id="asResetUrl" type="button">Server locale (:8080)</button>
        <button id="asClearCache" type="button">Pulisci cache SW</button>
      </div>
    </details>
    <details>
      <summary>Avanzate</summary>
      <p style="margin:8px 0;font-size:12px;color:#94a3b8">Usa Bearer / API Key solo se il server richiede autenticazione sulle rotte /v1/.</p>
    </details>
  `;

  function applyExtraHints(enabled) {
    Object.entries(FIELD_HINTS).forEach(([id, text]) => {
      const field = document.getElementById(id);
      if (!field) return;

      const anchor = field.closest(".secret-wrap") || field;
      const hintId = `as-hint-${id}`;
      let hint = document.getElementById(hintId);

      if (!enabled) {
        if (hint) hint.remove();
        return;
      }

      if (!hint) {
        hint = document.createElement("small");
        hint.id = hintId;
        hint.className = "as-field-hint";
        hint.textContent = text;
        anchor.insertAdjacentElement("afterend", hint);
      }
    });
  }

  document.body.append(btn, drawer);

  const toggle = drawer.querySelector("#asExtraHelp");
  const saved = localStorage.getItem(STORAGE_KEY) === "1";
  toggle.checked = saved;
  applyExtraHints(saved);

  toggle.addEventListener("change", () => {
    const enabled = toggle.checked;
    localStorage.setItem(STORAGE_KEY, enabled ? "1" : "0");
    applyExtraHints(enabled);
  });

  btn.onclick = () => drawer.classList.toggle("open");
  drawer.querySelector("#asClose").onclick = () => drawer.classList.remove("open");
  drawer.querySelector("#asResetUrl").onclick = () => {
    const el = document.querySelector("#baseUrl");
    if (el) el.value = "http://localhost:8080";
  };
  drawer.querySelector("#asClearCache").onclick = async () => {
    if ("caches" in window) {
      const keys = await caches.keys();
      await Promise.all(keys.map((k) => caches.delete(k)));
    }
    if ("serviceWorker" in navigator) {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.all(regs.map((r) => r.unregister()));
    }
    location.reload();
  };

  // Controllo visivo lunghezza minima passphrase (min. 6 caratteri)
  const passInput = document.getElementById("passphrase");
  if (passInput) {
    const warn = document.createElement("small");
    warn.id = "as-pass-warn";
    warn.style.cssText = "display:none;margin-top:4px;font-size:12px;color:#f59e0b;";
    warn.textContent = "Frase segreta corta: usa almeno 6 caratteri.";
    const anchor = passInput.closest(".secret-wrap") || passInput;
    anchor.insertAdjacentElement("afterend", warn);

    const updatePassWarn = () => {
      const len = passInput.value.length;
      warn.style.display = len > 0 && len < 6 ? "block" : "none";
    };
    passInput.addEventListener("input", updatePassWarn);
    updatePassWarn();
  }
})();
