const enc = new TextEncoder();
const dec = new TextDecoder();

const $ = (id) => document.getElementById(id);
const baseUrl = () => $("baseUrl").value.replace(/\/+$/, "");

function toB64(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function fromB64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesKey(passphrase, saltBytes, iterations = 250000) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function api(path, { method = "GET", body = null, deviceId = "" } = {}) {
  const headers = {};
  if (body !== null) headers["Content-Type"] = "application/json";
  if (deviceId) headers["X-Device-ID"] = deviceId;

  const res = await fetch(`${baseUrl()}${path}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = text;
  try { parsed = JSON.parse(text); } catch {}
  return { status: res.status, ok: res.ok, body: parsed };
}

function show(elId, data) {
  $(elId).textContent = typeof data === "string" ? data : JSON.stringify(data, null, 2);
}

$("checkBtn").onclick = async () => {
  const dev = $("deviceId").value.trim();
  show("deviceOut", await api("/v1/session/check", { deviceId: dev }));
};

$("revokeBtn").onclick = async () => {
  const dev = $("deviceId").value.trim();
  show("deviceOut", await api(`/v1/devices/${encodeURIComponent(dev)}/revoke`, { method: "POST" }));
};

$("recReqBtn").onclick = async () => {
  const res = await api("/v1/recovery/request", {
    method: "POST",
    body: { user_id: $("recUserId").value.trim(), target_device_id: $("recDeviceId").value.trim() },
  });
  const id = res?.body?.request?.id;
  if (id) $("recId").value = id;
  show("recOut", res);
};

$("recGetBtn").onclick = async () => {
  show("recOut", await api(`/v1/recovery/${encodeURIComponent($("recId").value.trim())}`));
};
$("recCancelBtn").onclick = async () => {
  show("recOut", await api(`/v1/recovery/${encodeURIComponent($("recId").value.trim())}/cancel`, { method: "POST" }));
};
$("recCompleteBtn").onclick = async () => {
  show("recOut", await api(`/v1/recovery/${encodeURIComponent($("recId").value.trim())}/complete`, { method: "POST" }));
};

$("vaultPutBtn").onclick = async () => {
  const pass = $("passphrase").value;
  if (!pass) return show("vaultOut", "Inserisci una passphrase prima di cifrare.");
  if (!crypto.subtle) return show("vaultOut", "Web Crypto richiede HTTPS o localhost.");

  const iterations = 250000;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(pass, salt, iterations);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    key,
    enc.encode($("secretPlain").value)
  );

  const userId = $("vaultUserId").value.trim();
  const devId = $("vaultDeviceId").value.trim();
  const version = Number($("vaultVersion").value || 0);

  const payload = {
    ciphertext_b64: toB64(cipherBuf),
    nonce_b64: toB64(nonce),
    kdf_salt_b64: toB64(salt),
    kdf_params_json: JSON.stringify({ kdf: "pbkdf2-sha256", iterations, cipher: "aes-256-gcm" }),
    version,
  };

  const res = await api(`/v1/vault/${encodeURIComponent(userId)}/blob`, {
    method: "PUT",
    body: payload,
    deviceId: devId,
  });
  if (res?.body?.blob?.version) $("vaultVersion").value = res.body.blob.version;
  show("vaultOut", res);
};

$("vaultGetBtn").onclick = async () => {
  const pass = $("passphrase").value;
  const userId = $("vaultUserId").value.trim();
  const devId = $("vaultDeviceId").value.trim();
  const res = await api(`/v1/vault/${encodeURIComponent(userId)}/blob`, { deviceId: devId });
  if (!res.ok || !res.body?.blob) return show("vaultOut", res);

  if (!pass) return show("vaultOut", { ...res, note: "Inserisci passphrase per decifrare in locale." });
  try {
    const blob = res.body.blob;
    const params = JSON.parse(blob.kdf_params_json || "{}");
    const iterations = Number(params.iterations || 250000);
    const key = await deriveAesKey(pass, fromB64(blob.kdf_salt_b64), iterations);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(blob.nonce_b64) },
      key,
      fromB64(blob.ciphertext_b64)
    );
    $("secretPlain").value = dec.decode(plainBuf);
    $("vaultVersion").value = blob.version;
    show("vaultOut", { status: res.status, version: blob.version, decrypted: true });
  } catch (err) {
    show("vaultOut", { status: res.status, decrypt_error: String(err) });
  }
};

$("vaultDelBtn").onclick = async () => {
  const userId = $("vaultUserId").value.trim();
  const devId = $("vaultDeviceId").value.trim();
  show("vaultOut", await api(`/v1/vault/${encodeURIComponent(userId)}/blob`, { method: "DELETE", deviceId: devId }));
};

const loadAlerts = async () => show("alertsOut", await api("/v1/alerts"));
$("alertsListBtn").onclick = loadAlerts;
$("pingBtn").onclick = loadAlerts;
$("alertsDispatchBtn").onclick = async () => {
  show("alertsOut", await api("/v1/alerts/dispatch", { method: "POST" }));
};