const $ = (id) => document.getElementById(id);

let activeRecoveryId = "";
let unlockAtMs = 0;
let timerId = null;

let vaultVersion = 0;
let lastServerBlob = null;
let editingId = null;
let clipboardClearTimer = null;

let vaultDoc = { schema: 1, entries: [] };

function headers() {
  const h = { "Content-Type": "application/json" };
  const key = $("apiKey").value.trim();
  if (key) h["Authorization"] = `Bearer ${key}`;
  return h;
}

function authErrorHint(status, data) {
  const code = data && typeof data === "object" ? data.error : "";
  if (status === 401) return "Accesso non autorizzato (401): controlla la Token / API Key.";
  if (status === 403 && code === "vault_user_mismatch") {
    return "Accesso negato (403): l'ID utente non corrisponde al token autenticato.";
  }
  if (status === 403) return "Accesso bloccato o non consentito (403).";
  if (status === 409) return "Conflitto di versione (409): ricarica la cassaforte prima di salvare.";
  return null;
}

async function api(path, method = "GET", body = null) {
  const base = $("baseUrl").value.trim().replace(/\/+$/, "");
  const res = await fetch(`${base}${path}`, {
    method,
    headers: headers(),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, ok: res.ok, data };
}

function setBanner(msg, danger = false) {
  const el = $("statusBanner");
  el.textContent = msg;
  el.className = `banner ${danger ? "warn" : "ok"}`;
}

function updateVersionBox() {
  $("vaultVersion").textContent = `Versione server: ${vaultVersion} (voci in memoria: ${vaultDoc.entries.length})`;
}

function startCountdown(unlockAtIso) {
  clearInterval(timerId);
  if (!unlockAtIso) {
    $("recCountdown").textContent = "Nessuna richiesta attiva.";
    return;
  }
  unlockAtMs = Date.parse(unlockAtIso);
  const tick = () => {
    const leftSec = Math.max(0, Math.ceil((unlockAtMs - Date.now()) / 1000));
    $("recCountdown").textContent = leftSec > 0
      ? `Periodo di attesa: ${leftSec}s rimanenti prima del completamento.`
      : "Attesa completata: puoi premere Completa.";
  };
  tick();
  timerId = setInterval(tick, 1000);
}

async function deriveKey(passphrase, saltBytes, iterations = 150000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

function generatePassword(length = 20) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=";
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (b) => chars[b % chars.length]).join("");
}

async function copyWithAutoClear(value, label) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(async () => {
      try { await navigator.clipboard.writeText(""); } catch {}
    }, 20000);
    $("vaultFeedback").textContent = `${label} copiato negli appunti (pulizia automatica tra 20s).`;
  } catch {
    $("vaultFeedback").textContent = "Impossibile accedere agli appunti del browser.";
  }
}

function renderEntries() {
  const q = $("searchEntries").value.trim().toLowerCase();
  const listEl = $("entriesList");
  listEl.innerHTML = "";

  const filtered = (vaultDoc.entries || []).filter((e) => {
    if (!q) return true;
    return [e.title, e.username, e.url, e.notes].some((v) => (v || "").toLowerCase().includes(q));
  });

  if (!filtered.length) {
    const empty = document.createElement("div");
    empty.className = "entry-meta";
    empty.textContent = vaultDoc.entries.length ? "Nessun risultato per il filtro." : "Nessuna voce salvata.";
    listEl.appendChild(empty);
    return;
  }

  for (const e of filtered) {
    const card = document.createElement("div");
    card.className = "entry";

    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = e.title || "(Senza titolo)";
    const meta = document.createElement("div");
    meta.className = "entry-meta";
    meta.textContent = [e.username, e.url].filter(Boolean).join(" · ") || "Nessun username/URL";
    info.append(title, meta);

    const actions = document.createElement("div");
    actions.className = "btn-group";

    const btnUser = document.createElement("button");
    btnUser.type = "button";
    btnUser.textContent = "Copia user";
    btnUser.onclick = () => copyWithAutoClear(e.username || "", "Username");

    const btnPass = document.createElement("button");
    btnPass.type = "button";
    btnPass.className = "primary";
    btnPass.textContent = "Copia password";
    btnPass.onclick = () => copyWithAutoClear(e.password || "", "Password");

    const btnEdit = document.createElement("button");
    btnEdit.type = "button";
    btnEdit.className = "ghost";
    btnEdit.textContent = "Modifica";
    btnEdit.onclick = () => {
      editingId = e.id;
      $("entryTitle").value = e.title || "";
      $("entryUrl").value = e.url || "";
      $("entryUser").value = e.username || "";
      $("entryPass").value = e.password || "";
      $("entryTotp").value = e.totp_secret || "";
      $("entryNotes").value = e.notes || "";
      $("btnAddEntry").textContent = "Salva modifica voce";
    };

    const btnDel = document.createElement("button");
    btnDel.type = "button";
    btnDel.className = "danger";
    btnDel.textContent = "Elimina";
    btnDel.onclick = () => {
      if (!confirm(`Eliminare la voce "${e.title || e.id}"?`)) return;
      vaultDoc.entries = vaultDoc.entries.filter((x) => x.id !== e.id);
      if (editingId === e.id) editingId = null;
      updateVersionBox();
      renderEntries();
    };

    actions.append(btnUser, btnPass, btnEdit, btnDel);
    card.append(info, actions);
    listEl.appendChild(card);
  }
}

function clearEntryForm() {
  editingId = null;
  $("entryTitle").value = "";
  $("entryUrl").value = "";
  $("entryUser").value = "";
  $("entryPass").value = "";
  $("entryTotp").value = "";
  $("entryNotes").value = "";
  $("btnAddEntry").textContent = "Aggiungi / Aggiorna voce";
}

$("btnTogglePass").onclick = () => {
  const inp = $("passphrase");
  const isPwd = inp.type === "password";
  inp.type = isPwd ? "text" : "password";
  $("btnTogglePass").textContent = isPwd ? "Nascondi" : "Mostra";
};

$("btnGenPass").onclick = () => {
  $("entryPass").type = "text";
  $("entryPass").value = generatePassword(20);
};

$("btnClearForm").onclick = clearEntryForm;
$("searchEntries").oninput = renderEntries;

$("btnAddEntry").onclick = () => {
  const title = $("entryTitle").value.trim();
  if (!title) return ($("vaultFeedback").textContent = "Inserisci almeno un titolo per la voce.");
  const now = new Date().toISOString();
  const payload = {
    id: editingId || crypto.randomUUID(),
    title,
    url: $("entryUrl").value.trim(),
    username: $("entryUser").value.trim(),
    password: $("entryPass").value,
    totp_secret: $("entryTotp").value.trim(),
    notes: $("entryNotes").value.trim(),
    updated_at: now,
  };
  const idx = vaultDoc.entries.findIndex((x) => x.id === payload.id);
  if (idx >= 0) vaultDoc.entries[idx] = payload;
  else vaultDoc.entries.unshift(payload);

  clearEntryForm();
  updateVersionBox();
  renderEntries();
  $("vaultFeedback").textContent = "Voce aggiornata in memoria. Premi 'Salva cassaforte sul server' per cifrare e sincronizzare.";
};

$("btnSaveVault").onclick = async () => {
  const pass = $("passphrase").value;
  if (pass.length < 6) return ($("vaultFeedback").textContent = "Usa una frase segreta di almeno 6 caratteri.");
  if (!window.isSecureContext || !crypto.subtle) {
    return ($("vaultFeedback").textContent = "La cifratura nel browser richiede HTTPS o localhost.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pass, salt, 150000);
  const plain = new TextEncoder().encode(JSON.stringify(vaultDoc));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);

  const uid = encodeURIComponent($("userId").value.trim());
  const r = await api(`/v1/vault/${uid}/blob`, "PUT", {
    expected_version: vaultVersion,
    ciphertext_b64: toB64(ct),
    iv_b64: toB64(iv),
    kdf_params: { algo: "PBKDF2-SHA256", iterations: 150000, salt_b64: toB64(salt) },
  });

  if (r.ok) {
    if (r.data && typeof r.data.version === "number") vaultVersion = r.data.version;
    else vaultVersion += 1;
    lastServerBlob = r.data || null;
    updateVersionBox();
    $("vaultFeedback").textContent = `Cassaforte cifrata e salvata (versione ${vaultVersion}).`;
  } else {
    $("vaultFeedback").textContent = authErrorHint(r.status, r.data) || `Salvataggio non riuscito (${r.status}).`;
  }
};

$("btnLoadVault").onclick = async () => {
  const pass = $("passphrase").value;
  if (!pass) return ($("vaultFeedback").textContent = "Inserisci la frase segreta per aprire la cassaforte.");
  if (!window.isSecureContext || !crypto.subtle) {
    return ($("vaultFeedback").textContent = "La cifratura nel browser richiede HTTPS o localhost.");
  }

  const uid = encodeURIComponent($("userId").value.trim());
  const r = await api(`/v1/vault/${uid}/blob`, "GET");
  if (!r.ok || !r.data) {
    $("vaultFeedback").textContent = authErrorHint(r.status, r.data) || `Nessuna cassaforte trovata (${r.status}).`;
    return;
  }

  lastServerBlob = r.data;
  if (typeof r.data.version === "number") vaultVersion = r.data.version;

  try {
    const iters = r.data.kdf_params?.iterations || 150000;
    const salt = fromB64(r.data.kdf_params.salt_b64);
    const iv = fromB64(r.data.iv_b64);
    const key = await deriveKey(pass, salt, iters);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, fromB64(r.data.ciphertext_b64));
    const text = new TextDecoder().decode(pt);
    const parsed = JSON.parse(text);
    if (parsed && Array.isArray(parsed.entries)) {
      vaultDoc = { schema: 1, entries: parsed.entries };
    } else {
      vaultDoc = {
        schema: 1,
        entries: [{ id: crypto.randomUUID(), title: "Nota importata", notes: text, updated_at: new Date().toISOString() }],
      };
    }
    updateVersionBox();
    renderEntries();
    $("vaultFeedback").textContent = `Cassaforte aperta (${vaultDoc.entries.length} voci).`;
  } catch {
    $("vaultFeedback").textContent = "Frase segreta errata o dati danneggiati.";
  }
};

$("btnExportBlob").onclick = () => {
  if (!lastServerBlob) return ($("vaultFeedback").textContent = "Apri o salva prima la cassaforte per esportare il blob cifrato.");
  const blob = new Blob([JSON.stringify(lastServerBlob, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `authshield-vault-${$("userId").value.trim() || "user"}.json`;
  a.click();
  URL.revokeObjectURL(url);
  $("vaultFeedback").textContent = "Backup cifrato esportato.";
};

$("btnImportBlob").onclick = () => $("importFile").click();
$("importFile").onchange = async (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  try {
    const raw = JSON.parse(await file.text());
    const uid = encodeURIComponent($("userId").value.trim());
    const r = await api(`/v1/vault/${uid}/blob`, "PUT", {
      expected_version: vaultVersion,
      ciphertext_b64: raw.ciphertext_b64,
      iv_b64: raw.iv_b64,
      kdf_params: raw.kdf_params,
    });
    if (r.ok) {
      if (r.data && typeof r.data.version === "number") vaultVersion = r.data.version;
      updateVersionBox();
      $("vaultFeedback").textContent = "Blob cifrato importato e salvato sul server.";
    } else {
      $("vaultFeedback").textContent = authErrorHint(r.status, r.data) || `Importazione non riuscita (${r.status}).`;
    }
  } catch {
    $("vaultFeedback").textContent = "File JSON non valido.";
  }
};

$("btnCheck").onclick = async () => {
  const dev = $("deviceId").value.trim();
  const r = await api("/v1/session/check", "GET");
  if (r.status === 403 || (r.data && r.data.allowed === false)) {
    $("deviceFeedback").textContent = `Dispositivo ${dev} bloccato o non autorizzato.`;
    setBanner("Attenzione: risulta un blocco di sicurezza attivo.", true);
  } else if (r.ok) {
    $("deviceFeedback").textContent = `Dispositivo ${dev} attivo e autorizzato.`;
    setBanner("Pronto: dispositivo autorizzato.", false);
  } else {
    $("deviceFeedback").textContent = authErrorHint(r.status, r.data) || `Impossibile verificare lo stato (codice ${r.status}).`;
  }
};

$("btnRevoke").onclick = async () => {
  const dev = $("deviceId").value.trim();
  if (!confirm(`Vuoi davvero bloccare il dispositivo "${dev}"? Non potra piu accedere.`)) return;
  const r = await api(`/v1/devices/${encodeURIComponent(dev)}/revoke`, "POST");
  $("deviceFeedback").textContent = r.ok ? `Dispositivo ${dev} bloccato con successo.` : (authErrorHint(r.status, r.data) || `Errore durante il blocco (${r.status}).`);
  if (r.ok) setBanner(`Dispositivo ${dev} bloccato.`, true);
};

$("btnRecReq").onclick = async () => {
  const r = await api("/v1/recovery/request", "POST", {
    user_id: $("userId").value.trim(),
    target_device_id: $("targetDevice").value.trim(),
  });
  if (r.ok && r.data?.id) {
    activeRecoveryId = r.data.id;
    startCountdown(r.data.unlock_at);
    $("recFeedback").textContent = `Richiesta avviata (${activeRecoveryId}).`;
  } else {
    $("recFeedback").textContent = authErrorHint(r.status, r.data) || `Impossibile avviare la richiesta (${r.status}).`;
  }
};

$("btnRecStatus").onclick = async () => {
  if (!activeRecoveryId) return ($("recFeedback").textContent = "Avvia prima una richiesta di sblocco.");
  const r = await api(`/v1/recovery/${encodeURIComponent(activeRecoveryId)}`, "GET");
  if (r.ok && r.data) {
    startCountdown(r.data.unlock_at);
    $("recFeedback").textContent = `Stato attuale: ${r.data.status || "in attesa"}.`;
  }
};

$("btnRecComplete").onclick = async () => {
  if (!activeRecoveryId) return ($("recFeedback").textContent = "Nessuna richiesta attiva da completare.");
  const r = await api(`/v1/recovery/${encodeURIComponent(activeRecoveryId)}/complete`, "POST");
  if (r.status === 423) {
    $("recFeedback").textContent = "Troppo presto: attendi la fine del conto alla rovescia.";
  } else if (r.ok) {
    startCountdown("");
    $("recFeedback").textContent = "Sblocco completato.";
  } else {
    $("recFeedback").textContent = authErrorHint(r.status, r.data) || `Errore (${r.status}).`;
  }
};

$("btnRecCancel").onclick = async () => {
  if (!activeRecoveryId) return;
  const r = await api(`/v1/recovery/${encodeURIComponent(activeRecoveryId)}/cancel`, "POST");
  startCountdown("");
  $("recFeedback").textContent = r.ok ? "Richiesta annullata." : (authErrorHint(r.status, r.data) || `Errore (${r.status}).`);
};

$("btnAlerts").onclick = async () => {
  const r = await api("/v1/alerts", "GET");
  const list = r.data?.alerts || [];
  if (!list.length) return ($("alertsFeedback").textContent = authErrorHint(r.status, r.data) || "Nessun avviso recente.");
  $("alertsFeedback").textContent = list.slice(0, 5)
    .map((a) => `• ${a.event_type} (${a.sent_at ? "inviato" : "in attesa di invio"})`)
    .join("\n");
};

updateVersionBox();
renderEntries();