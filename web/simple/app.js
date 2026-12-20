const $ = (id) => document.getElementById(id);
let activeRecoveryId = "";
let unlockAtMs = 0;
let timerId = null;

function headers() {
  const h = { "Content-Type": "application/json" };
  const key = $("apiKey").value.trim();
  if (key) h["Authorization"] = `Bearer ${key}`;
  return h;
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

async function deriveKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: 150000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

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
    $("deviceFeedback").textContent = `Impossibile verificare lo stato (codice ${r.status}).`;
  }
};

$("btnRevoke").onclick = async () => {
  const dev = $("deviceId").value.trim();
  if (!confirm(`Vuoi davvero bloccare il dispositivo "${dev}"? Non potrà più accedere.`)) return;
  const r = await api(`/v1/devices/${encodeURIComponent(dev)}/revoke`, "POST");
  $("deviceFeedback").textContent = r.ok ? `Dispositivo ${dev} bloccato con successo.` : `Errore durante il blocco (${r.status}).`;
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
    $("recFeedback").textContent = `Impossibile avviare la richiesta (${r.status}).`;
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
    $("recFeedback").textContent = `Errore (${r.status}).`;
  }
};

$("btnRecCancel").onclick = async () => {
  if (!activeRecoveryId) return;
  const r = await api(`/v1/recovery/${encodeURIComponent(activeRecoveryId)}/cancel`, "POST");
  startCountdown("");
  $("recFeedback").textContent = r.ok ? "Richiesta annullata." : `Errore (${r.status}).`;
};

$("btnSaveSecret").onclick = async () => {
  const pass = $("passphrase").value;
  if (pass.length < 6) return ($("vaultFeedback").textContent = "Usa una frase segreta di almeno 6 caratteri.");
  if (!window.isSecureContext || !crypto.subtle) {
    return ($("vaultFeedback").textContent = "La cifratura nel browser richiede HTTPS o localhost.");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pass, salt);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode($("secretText").value));
  const uid = encodeURIComponent($("userId").value.trim());
  const r = await api(`/v1/vault/${uid}/blob`, "PUT", {
    expected_version: 0,
    ciphertext_b64: toB64(ct),
    iv_b64: toB64(iv),
    kdf_params: { algo: "PBKDF2-SHA256", iterations: 150000, salt_b64: toB64(salt) },
  });
  $("vaultFeedback").textContent = r.ok ? "Nota cifrata e salvata." : `Salvataggio non riuscito (${r.status}).`;
};

$("btnLoadSecret").onclick = async () => {
  const pass = $("passphrase").value;
  if (!pass) return ($("vaultFeedback").textContent = "Inserisci la frase segreta per aprire la cassaforte.");
  const uid = encodeURIComponent($("userId").value.trim());
  const r = await api(`/v1/vault/${uid}/blob`, "GET");
  if (!r.ok || !r.data) return ($("vaultFeedback").textContent = `Nessuna nota trovata (${r.status}).`);
  try {
    const salt = fromB64(r.data.kdf_params.salt_b64);
    const iv = fromB64(r.data.iv_b64);
    const key = await deriveKey(pass, salt);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, fromB64(r.data.ciphertext_b64));
    $("secretText").value = new TextDecoder().decode(pt);
    $("vaultFeedback").textContent = "Cassaforte aperta con successo.";
  } catch {
    $("vaultFeedback").textContent = "Frase segreta errata o dati danneggiati.";
  }
};

$("btnAlerts").onclick = async () => {
  const r = await api("/v1/alerts", "GET");
  const list = r.data?.alerts || [];
  if (!list.length) return ($("alertsFeedback").textContent = "Nessun avviso recente.");
  $("alertsFeedback").textContent = list.slice(0, 5)
    .map((a) => `• ${a.event_type} (${a.sent_at ? "inviato" : "in attesa di invio"})`)
    .join("\n");
};