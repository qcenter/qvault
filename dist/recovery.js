// src/extension-api.js
var extensionApi = () => globalThis.browser || globalThis.chrome;

// src/recovery-messages.js
function restoredMessage() {
  return "Vault restored. Click the QVault icon and choose Unlock with passkey. If your passkey is not on this computer, use your recovery key in that window.";
}
function backupMessage() {
  return "Backup downloaded. Store it safely. To restore it you need your passkey or your recovery key.";
}

// src/profile-label.js
async function showProfile(store, element) {
  try {
    const list = await store.listProfiles();
    const current = list.profiles.find((p) => p.id === list.active);
    element.textContent = "Profile: " + current.name;
    element.hidden = list.profiles.length < 2;
  } catch {
    if (element) element.hidden = true;
  }
}
var passkeyLabelOf = (profile2) => profile2?.id === "default" || !profile2 ? "QVault vault" : "QVault vault \xB7 " + profile2.name;
var passkeyLeft = (profile2) => "A passkey made for it (\u201C" + passkeyLabelOf(profile2) + "\u201D, or an earlier name of the profile) stays in your password manager; delete it there if you no longer need it.";

// src/import-export.js
var MAX_ROWS = 2e3;
var MAX_FIELD = 4096;
function parseCsv(text) {
  if (typeof text !== "string") throw Error("This is not a valid CSV file.");
  if (text.charCodeAt(0) === 65279) text = text.slice(1);
  const rows = [];
  let row = [], field2 = "", quoted = false, started = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field2 += '"';
          i++;
        } else quoted = false;
      } else field2 += c;
      continue;
    }
    if (c === '"' && field2 === "") {
      quoted = true;
      started = true;
    } else if (c === ",") {
      row.push(field2);
      field2 = "";
      started = true;
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      if (started || field2 !== "" || row.length) {
        row.push(field2);
        rows.push(row);
      }
      row = [];
      field2 = "";
      started = false;
    } else {
      field2 += c;
      started = true;
    }
  }
  if (quoted) throw Error("This is not a valid CSV file.");
  if (started || field2 !== "" || row.length) {
    row.push(field2);
    rows.push(row);
  }
  return rows;
}
var COLUMNS = { url: ["url", "login_uri", "website", "website address", "web site", "login url", "uri", "location"], username: ["username", "login_username", "user name", "login", "email", "user"], password: ["password", "login_password", "pass"], title: ["name", "title", "account"], note: ["note", "notes", "extra", "comments"], totp: ["login_totp", "otpauth", "totp", "otp", "one-time password"] };
function website(value) {
  let text = String(value || "").trim();
  if (!text) return null;
  text = text.split(/[,\s]/)[0];
  if (/^http:\/\//i.test(text)) text = "https://" + text.slice(7);
  else if (!/^[a-z][a-z0-9+.-]*:/i.test(text) && /^[^/\s]+\.[^/\s]+/.test(text)) text = "https://" + text;
  try {
    const u = new URL(text);
    return u.protocol === "https:" && u.hostname.includes(".") ? u.origin : null;
  } catch {
    return null;
  }
}
function readPasswordCsv(text) {
  const rows = parseCsv(text);
  if (!rows.length) throw Error("This file has no rows.");
  const header = rows[0].map((h) => h.trim().toLowerCase()), at = Object.fromEntries(Object.entries(COLUMNS).map(([field2, names]) => [field2, names.map((n) => header.indexOf(n)).find((i) => i >= 0) ?? -1]));
  let data = rows.slice(1);
  if (at.password < 0) {
    const sites = rows.filter((r) => r.length >= 5 && website(r[4])).length;
    if (!sites || rows.some((r) => r.length < 5)) throw Error("This file has no password column. Export the passwords as CSV from the other password manager.");
    Object.assign(at, { title: 1, username: 2, password: 3, url: 4, note: 5 });
    data = rows;
  }
  const body = data.filter((r) => r.some((v) => v.trim() !== ""));
  if (!body.length) throw Error("This file has no rows.");
  if (body.length > MAX_ROWS) throw Error("This file has more than " + MAX_ROWS + " rows.");
  const entries = [], rejected = [], cell = (row, i) => i >= 0 ? String(row[i] ?? "") : "";
  for (const row of body) {
    const url = website(cell(row, at.url)), password = cell(row, at.password), username = cell(row, at.username), named = cell(row, at.title).trim();
    let host = "";
    try {
      host = url ? new URL(url).hostname : "";
    } catch {
    }
    const title = (named || host || "(no name)").slice(0, MAX_FIELD);
    if (!url) {
      rejected.push({ title, reason: "no website address" });
      continue;
    }
    if (!password) {
      rejected.push({ title, reason: "no password" });
      continue;
    }
    if (password.length > MAX_FIELD || username.length > MAX_FIELD) {
      rejected.push({ title, reason: "too long" });
      continue;
    }
    const note2 = cell(row, at.note).slice(0, MAX_FIELD), totp = cell(row, at.totp).trim();
    entries.push({ title, url, username, password, ...note2 ? { note: note2 } : {}, ...totp && totp.length <= 512 ? { totp } : {} });
  }
  return { entries, rejected };
}
var quote = (value) => {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
};
function passwordCsv(entries) {
  const codes = entries.some((e) => e.totp);
  return "name,url,username,password,note" + (codes ? ",totp" : "") + "\r\n" + entries.map((e) => [e.title, e.url, e.username, e.password, e.note || "", ...codes ? [e.totp || ""] : []].map(quote).join(",") + "\r\n").join("");
}

// src/profile-crypto.js
var FORMAT2 = "qvault-profile-v2";
var MAX = 4 * 1024 * 1024;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var toBase64 = (b) => {
  let s = "";
  for (const n of b) s += String.fromCharCode(n);
  return btoa(s);
};
function fromBase64(s, max = MAX) {
  if (typeof s !== "string" || s.length > max * 2 || !s.length || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw Error("Invalid encrypted profile");
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (b.length > max) throw Error("Oversized encrypted profile");
  return b;
}
var isPasskeyProfile = (record) => record?.format === FORMAT2;
var sized = (value, size) => {
  try {
    return fromBase64(value, size).length === size;
  } catch {
    return false;
  }
};
function validateSlot(slot) {
  if (!slot || !["passkey", "recovery"].includes(slot.type) || !sized(slot.salt, 16) || !sized(slot.nonce, 12) || !sized(slot.wrapped, 48)) throw Error("Invalid encrypted profile");
  if (slot.type === "passkey") {
    let id;
    try {
      id = fromBase64(slot.credentialId, 1024);
    } catch {
      throw Error("Invalid encrypted profile");
    }
    if (!id.length || !sized(slot.prfSalt, 32)) throw Error("Invalid encrypted profile");
  }
}
function validateEnvelope(record) {
  if (isPasskeyProfile(record)) {
    if (!/^[a-f0-9-]{36}$/.test(record.profileId) || !/^[a-f0-9-]{36}$/.test(record.revision) || !Array.isArray(record.slots) || record.slots.length < 1 || record.slots.length > 8) throw Error("Unsupported encrypted profile");
    for (const slot of record.slots) validateSlot(slot);
    if (!record.slots.some((s) => s.type === "recovery")) throw Error("Invalid encrypted profile");
    if (fromBase64(record.nonce, 12).length !== 12 || fromBase64(record.ciphertext).length < 16) throw Error("Invalid encrypted profile");
    return record;
  }
  throw Error("Unsupported encrypted profile");
}
var ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
var NO_OPEN = "This passkey or recovery key does not open the saved vault";
function generateRecoveryKey() {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  let bits = 0, value = 0, out = "";
  for (const b of raw) {
    value = value << 8 | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits) out += ALPHABET[value << 5 - bits & 31];
  raw.fill(0);
  return out.match(/.{4}/g).join("-");
}
function parseRecoveryKey(text) {
  if (typeof text !== "string") throw Error("Invalid recovery key");
  const clean3 = text.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[A-Z2-7]{52}$/.test(clean3)) throw Error("Invalid recovery key");
  const out = new Uint8Array(32);
  let bits = 0, value = 0, index = 0;
  for (const c of clean3) {
    value = value << 5 | ALPHABET.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      if (index < 32) out[index++] = value >>> bits - 8 & 255;
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  if (index !== 32 || value !== 0) {
    out.fill(0);
    throw Error("Invalid recovery key");
  }
  return out;
}
var slotAad = (profileId, slot) => encoder.encode(JSON.stringify({ format: FORMAT2, purpose: "profile-key", profileId, type: slot.type, credentialId: slot.credentialId ?? null, prfSalt: slot.prfSalt ?? null }));
var aad2 = (record) => encoder.encode(JSON.stringify({ format: FORMAT2, profileId: record.profileId, revision: record.revision }));
async function slotKey(secret, salt, type, usage) {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("qvault-profile-key/" + type) }, material, { name: "AES-GCM", length: 256 }, false, [usage]);
}
async function wrapSlot(slot, secret, raw, profileId) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), nonce = crypto.getRandomValues(new Uint8Array(12)), key = await slotKey(secret, salt, slot.type, "encrypt");
  return { ...slot, salt: toBase64(salt), nonce: toBase64(nonce), wrapped: toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: slotAad(profileId, slot) }, key, raw))) };
}
async function unwrapSlot(slot, secret, profileId) {
  const key = await slotKey(secret, fromBase64(slot.salt, 16), slot.type, "decrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(slot.nonce, 12), additionalData: slotAad(profileId, slot) }, key, fromBase64(slot.wrapped, 48)));
  try {
    if (raw.length !== 32) throw Error();
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally {
    raw.fill(0);
  }
}
async function createPasskeyProfile({ prf, credentialId, prfSalt, profileId = crypto.randomUUID() }) {
  if (!(prf instanceof Uint8Array) || prf.length < 32) throw Error("Invalid passkey secret");
  if (!/^[a-f0-9-]{36}$/.test(profileId)) throw Error("Invalid profile identifier");
  const raw = crypto.getRandomValues(new Uint8Array(32)), recoveryKey = generateRecoveryKey(), recoveryBytes = parseRecoveryKey(recoveryKey);
  try {
    const slots = [await wrapSlot({ type: "passkey", credentialId, prfSalt }, prf, raw, profileId), await wrapSlot({ type: "recovery" }, recoveryBytes, raw, profileId)];
    for (const slot of slots) validateSlot(slot);
    return { handle: { format: FORMAT2, key: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]), profileId, slots }, recoveryKey };
  } finally {
    raw.fill(0);
    recoveryBytes.fill(0);
  }
}
async function profileKeyBytes(record, secret) {
  let bytes2, type;
  if (secret?.prf instanceof Uint8Array && secret.prf.length >= 32) {
    bytes2 = secret.prf;
    type = "passkey";
  } else if (typeof secret?.recoveryKey === "string") {
    try {
      bytes2 = parseRecoveryKey(secret.recoveryKey);
    } catch {
      throw Error(NO_OPEN);
    }
    type = "recovery";
  } else throw Error(NO_OPEN);
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        const key = await slotKey(bytes2, fromBase64(slot.salt, 16), slot.type, "decrypt");
        const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(slot.nonce, 12), additionalData: slotAad(record.profileId, slot) }, key, fromBase64(slot.wrapped, 48)));
        if (raw.length === 32) return raw;
        raw.fill(0);
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes2.fill(0);
  }
  throw Error(NO_OPEN);
}
async function sealPasskeyProfile(payload, handle) {
  const record = { format: FORMAT2, profileId: handle.profileId, revision: crypto.randomUUID(), slots: handle.slots, nonce: toBase64(crypto.getRandomValues(new Uint8Array(12))) };
  const bytes2 = encoder.encode(JSON.stringify(payload));
  if (bytes2.length > MAX - 16) {
    bytes2.fill(0);
    throw Error("Profile is too large");
  }
  try {
    record.ciphertext = toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: aad2(record) }, handle.key, bytes2)));
    return record;
  } finally {
    bytes2.fill(0);
  }
}
async function openPasskeyProfile(record, secret) {
  let bytes2 = null, type;
  if (secret?.prf instanceof Uint8Array && secret.prf.length >= 32) {
    bytes2 = secret.prf;
    type = "passkey";
  } else if (typeof secret?.recoveryKey === "string") {
    try {
      bytes2 = parseRecoveryKey(secret.recoveryKey);
    } catch {
      throw Error(NO_OPEN);
    }
    type = "recovery";
  } else throw Error(NO_OPEN);
  let key = null;
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        key = await unwrapSlot(slot, bytes2, record.profileId);
        break;
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes2.fill(0);
  }
  if (!key) throw Error(NO_OPEN);
  let plain2;
  try {
    plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: aad2(record) }, key, fromBase64(record.ciphertext)));
    return { payload: JSON.parse(decoder.decode(plain2)), handle: { format: FORMAT2, key, profileId: record.profileId, slots: record.slots } };
  } catch {
    throw Error(NO_OPEN);
  } finally {
    plain2?.fill(0);
  }
}
async function sealProfile(payload, handle) {
  if (handle?.format !== FORMAT2) throw Error("Unsupported profile key");
  return sealPasskeyProfile(payload, handle);
}
async function openProfile(record, secret) {
  validateEnvelope(record);
  return openPasskeyProfile(record, secret);
}

// src/password-generator.js
var KINDS = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!@#$%*-_" };
var NAMES = Object.keys(KINDS);
var GENERATOR_DEFAULT = Object.freeze({ length: 24, lower: true, upper: true, digits: true, symbols: true });
var GENERATOR_MIN = 8;
var GENERATOR_MAX = 64;
function generatorOptions(value) {
  if (value === void 0) return { ...GENERATOR_DEFAULT };
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid password options");
  const out = { length: value.length ?? GENERATOR_DEFAULT.length };
  if (!Number.isInteger(out.length) || out.length < GENERATOR_MIN || out.length > GENERATOR_MAX) throw Error("Invalid password options");
  for (const name of NAMES) {
    const v = value[name] ?? GENERATOR_DEFAULT[name];
    if (typeof v !== "boolean") throw Error("Invalid password options");
    out[name] = v;
  }
  if (!NAMES.some((name) => out[name])) throw Error("Invalid password options");
  return out;
}
var alphabetOf = (o) => NAMES.filter((name) => o[name]).map((name) => KINDS[name]).join("");
function generatePassword(options) {
  const o = typeof options === "number" ? (() => {
    if (!Number.isInteger(options) || options < 16 || options > 128) throw Error("Invalid password length");
    return { ...GENERATOR_DEFAULT, length: options };
  })() : generatorOptions(options);
  const alphabet = alphabetOf(o), limit = 256 - 256 % alphabet.length, chosen = NAMES.filter((name) => o[name]);
  for (; ; ) {
    let password = "";
    while (password.length < o.length) {
      const bytes2 = crypto.getRandomValues(new Uint8Array(64));
      for (const b of bytes2) if (b < limit && password.length < o.length) password += alphabet[b % alphabet.length];
      bytes2.fill(0);
    }
    if (chosen.every((name) => [...password].some((c) => KINDS[name].includes(c)))) return password;
  }
}

// src/profile-store.js
var DB = "qvault-protected";
var STORE = "profiles";
var KEY = "active";
var LOCK_MINUTES = [1, 5, 15, 30];
var INDEX = "profiles-index";
var DEFAULT_ID = "default";
var DEFAULT_NAME = "Main";
var MAX_PROFILES = 8;
var SLOT_KEYS = [KEY, "device-id", "setup-storage", "snapshot-cache", "sync-capability", "notification-binding"];
var prefixOf = (id) => id === DEFAULT_ID ? "" : "p:" + id + ":";
function profileName(value) {
  const name = typeof value === "string" ? value.trim() : "";
  if (!name || name.length > 32 || !/^[\p{L}\p{N} ._-]+$/u.test(name)) throw Error("Enter a profile name: up to 32 letters, digits, spaces, dots, dashes or underscores.");
  return name;
}
function validIndex(v) {
  if (!v || typeof v.active !== "string" || !Array.isArray(v.profiles) || v.profiles.length < 1 || v.profiles.length > MAX_PROFILES) return null;
  const seen = /* @__PURE__ */ new Set();
  for (const p of v.profiles) {
    if (!p || typeof p.id !== "string" || !(p.id === DEFAULT_ID || /^[a-f0-9-]{36}$/.test(p.id)) || seen.has(p.id)) return null;
    try {
      profileName(p.name);
    } catch {
      return null;
    }
    seen.add(p.id);
  }
  return seen.has(v.active) ? { active: v.active, profiles: v.profiles.map((p) => ({ id: p.id, name: p.name })) } : null;
}
var ProfileStore = class {
  constructor(idb = globalThis.indexedDB) {
    this.idb = idb;
  }
  async db() {
    if (!this.idb) throw Error("Protected browser storage is unavailable");
    return new Promise((resolve, reject) => {
      const r = this.idb.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onerror = () => reject(Error("Could not open protected browser storage"));
      r.onblocked = () => reject(Error("Close other QVault tabs before opening storage"));
      r.onsuccess = () => resolve(r.result);
    });
  }
  // ---- profiles
  async index() {
    return validIndex(await this.value(INDEX)) || { active: DEFAULT_ID, profiles: [{ id: DEFAULT_ID, name: DEFAULT_NAME }] };
  }
  async prefix() {
    return prefixOf((await this.index()).active);
  }
  async currentProfile() {
    const i = await this.index(), p = i.profiles.find((p2) => p2.id === i.active);
    return { id: p.id, name: p.name };
  }
  async listProfiles() {
    const i = await this.index(), db = await this.db();
    try {
      const saved = await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), store = tx.objectStore(STORE), out = /* @__PURE__ */ new Map();
        for (const p of i.profiles) {
          const r = store.get(prefixOf(p.id) + KEY);
          r.onsuccess = () => out.set(p.id, !!r.result);
        }
        tx.oncomplete = () => resolve(out);
        tx.onerror = () => reject(Error("Could not read the profiles"));
        tx.onabort = () => reject(Error("Profile list read aborted"));
      });
      return { active: i.active, profiles: i.profiles.map((p) => ({ id: p.id, name: p.name, saved: saved.get(p.id) === true })) };
    } finally {
      db.close();
    }
  }
  async addProfile(name) {
    const clean3 = profileName(name), i = await this.index();
    if (i.profiles.length >= MAX_PROFILES) throw Error("This browser holds at most " + MAX_PROFILES + " profiles.");
    if (i.profiles.some((p) => p.name.toLowerCase() === clean3.toLowerCase())) throw Error("There is already a profile with this name.");
    const profile2 = { id: crypto.randomUUID(), name: clean3 };
    await this.put(INDEX, { active: profile2.id, profiles: [...i.profiles, profile2] });
    return profile2;
  }
  async selectProfile(id) {
    const i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    await this.put(INDEX, { ...i, active: id });
  }
  async renameProfile(id, name) {
    const clean3 = profileName(name), i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    if (i.profiles.some((p) => p.id !== id && p.name.toLowerCase() === clean3.toLowerCase())) throw Error("There is already a profile with this name.");
    await this.put(INDEX, { ...i, profiles: i.profiles.map((p) => p.id === id ? { id, name: clean3 } : p) });
  }
  // Only a profile without a vault can be removed (reset it first), and one profile always stays.
  async removeProfile(id) {
    const i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    if (i.profiles.length < 2) throw Error("This is the only profile; it cannot be removed.");
    const db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(prefixOf(id) + KEY);
        let held = false;
        r.onsuccess = () => {
          if (r.result) {
            held = true;
            tx.abort();
            return;
          }
          for (const k of SLOT_KEYS) store.delete(prefixOf(id) + k);
          const profiles = i.profiles.filter((p) => p.id !== id);
          store.put({ active: i.active === id ? profiles[0].id : i.active, profiles }, INDEX);
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(held ? "This profile still has a vault. Reset it on the Backup & restore page first." : "Profile removal aborted"));
        tx.onerror = () => reject(Error("Could not remove the profile"));
      });
    } finally {
      db.close();
    }
  }
  // ---- the selected profile
  async getDeviceId() {
    const P = await this.prefix();
    const db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + "device-id");
        let value;
        r.onsuccess = () => {
          value = r.result;
          if (!value) {
            value = crypto.randomUUID();
            store.put(value, P + "device-id");
          }
        };
        tx.oncomplete = () => resolve(value);
        tx.onerror = () => reject(Error("Could not read device identity"));
        tx.onabort = () => reject(Error("Device identity read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async read() {
    const P = await this.prefix(), db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), r = tx.objectStore(STORE).get(P + KEY);
        let value = null;
        r.onsuccess = () => {
          value = r.result ?? null;
        };
        tx.oncomplete = () => resolve(value);
        tx.onerror = () => reject(Error("Could not read protected profile"));
        tx.onabort = () => reject(Error("Profile read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async save(record, expectedRevision = null) {
    validateEnvelope(record);
    const P = await this.prefix(), db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + KEY);
        let conflict = false;
        r.onsuccess = () => {
          const current = r.result;
          if ((current?.revision ?? null) !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          store.put(record, P + KEY);
          store.delete(P + "setup-storage");
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(conflict ? "Profile changed in another tab; lock and unlock before saving" : "Profile save aborted"));
        tx.onerror = () => reject(Error("Could not save protected profile"));
      });
    } finally {
      db.close();
    }
  }
  // Small device-local helpers. The snapshot copy is the same ciphertext as the cloud object; the capability record holds no secret.
  // A key that belongs to a profile is read and written for the selected profile; everything else is shared by the browser.
  async value(key) {
    if (SLOT_KEYS.includes(key)) key = await this.prefix() + key;
    const db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), r = tx.objectStore(STORE).get(key);
        let result = null;
        r.onsuccess = () => result = r.result ?? null;
        tx.oncomplete = () => resolve(result);
        tx.onerror = () => reject(Error("Could not read local data"));
        tx.onabort = () => reject(Error("Local data read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async put(key, value) {
    if (SLOT_KEYS.includes(key)) key = await this.prefix() + key;
    const db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(Error("Could not save local data"));
        tx.onabort = () => reject(Error("Local data save aborted"));
      });
    } finally {
      db.close();
    }
  }
  async readSnapshotCache(object) {
    const entry = await this.value("snapshot-cache");
    return entry && entry.object === object && typeof entry.text === "string" ? entry.text : null;
  }
  async writeSnapshotCache(object, text) {
    if (typeof object !== "string" || !/^qvault\/[a-f0-9-]{36}\/[a-f0-9-]{36}\.json$/.test(object) || typeof text !== "string") throw Error("Invalid snapshot copy");
    if (text.length > 2 * 1024 * 1024 + 65536) throw Error("Snapshot copy is too large");
    await this.put("snapshot-cache", { object, text });
  }
  // How long an unlocked vault may sit unused before it locks itself. Not a secret; kept beside the profile.
  // The saved password generator settings of this browser; null until they were saved once or if what is stored is not valid.
  async readGenerator() {
    const v = await this.value("generator");
    try {
      return v ? generatorOptions(v) : null;
    } catch {
      return null;
    }
  }
  async writeGenerator(v) {
    await this.put("generator", generatorOptions(v));
  }
  async readLockMinutes() {
    const v = await this.value("lock-minutes");
    return LOCK_MINUTES.includes(v) ? v : null;
  }
  async writeLockMinutes(v) {
    if (!LOCK_MINUTES.includes(v)) throw Error("Invalid lock time");
    await this.put("lock-minutes", v);
  }
  // Whether showing a saved password in the editor needs the passkey again. On unless the person turned it off.
  async readConfirmReveal() {
    return await this.value("confirm-reveal") !== false;
  }
  async writeConfirmReveal(v) {
    if (typeof v !== "boolean") throw Error("Invalid setting");
    await this.put("confirm-reveal", v);
  }
  // Clearing the clipboard 30 seconds after a copy: on unless turned off.
  async readClipboardClear() {
    return await this.value("clipboard-clear") !== false;
  }
  async writeClipboardClear(v) {
    if (typeof v !== "boolean") throw Error("Invalid setting");
    await this.put("clipboard-clear", v);
  }
  async readCapability() {
    const c = await this.value("sync-capability");
    return c && typeof c.profileId === "string" && typeof c.bucket === "string" && typeof c.region === "string" && ["shared", "single"].includes(c.mode) && Number.isFinite(c.checkedAt) ? c : null;
  }
  async writeCapability({ profileId, bucket, region, mode, checkedAt }) {
    if (typeof profileId !== "string" || typeof bucket !== "string" || typeof region !== "string" || !["shared", "single"].includes(mode) || !Number.isFinite(checkedAt)) throw Error("Invalid capability record");
    await this.put("sync-capability", { profileId, bucket, region, mode, checkedAt });
  }
  async reset(expectedRevision, kind = "profile") {
    if (typeof expectedRevision !== "string" || !/^[a-f0-9-]{36}$/.test(expectedRevision)) throw Error("Refresh Setup before resetting this device");
    const P = await this.prefix(), db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + (kind === "settings" ? "setup-storage" : KEY));
        let conflict = false;
        r.onsuccess = () => {
          if (r.result?.revision !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          const active = store.get(P + KEY);
          active.onsuccess = () => {
            if (kind === "settings" && active.result) {
              conflict = true;
              tx.abort();
              return;
            }
            for (const k of SLOT_KEYS) store.delete(P + k);
          };
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(conflict ? "Profile changed. Open Reset this device again and review it." : "Local reset aborted"));
        tx.onerror = () => reject(Error("Could not reset this device"));
      });
    } finally {
      db.close();
    }
  }
};
async function acquireProfileLease(locks = globalThis.navigator?.locks) {
  if (!locks?.request) throw Error("This browser does not support exclusive QVault sessions");
  let release;
  const done = new Promise((r) => {
    release = r;
  });
  let resolveReady, rejectReady;
  const ready = new Promise((r, j) => {
    resolveReady = r;
    rejectReady = j;
  });
  const request = locks.request("qvault-profile-session", { mode: "exclusive", ifAvailable: true }, async (lock) => {
    if (!lock) {
      rejectReady(Error("QVault is already unlocked in another tab"));
      return;
    }
    resolveReady(release);
    await done;
  });
  request.catch(rejectReady);
  return ready;
}

// src/setup-profile.js
var SetupProfile = class {
  constructor({ store = new ProfileStore(), lease = acquireProfileLease } = {}) {
    this.store = store;
    this.lease = lease;
  }
  async read() {
    const record = await this.store.read();
    return record ? validateEnvelope(record) : null;
  }
  async backup() {
    const record = await this.read();
    if (!record) throw Error("No saved profile to back up");
    return JSON.stringify(record);
  }
  async restore(file) {
    if (!file || file.size > 8 * 1024 * 1024) throw Error("Choose an encrypted QVault backup smaller than 8 MB");
    const record = validateEnvelope(JSON.parse(await file.text()));
    const release = await this.lease();
    try {
      await this.store.save(record, null);
      return record.profileId;
    } finally {
      release();
    }
  }
  async resetTarget() {
    return this.read();
  }
  // Proven with the recovery key, or with secret {prf} from a passkey when no recovery key is typed.
  async reset({ revision, recoveryKey, confirmation, acknowledged, secret }) {
    if (confirmation !== "RESET" || acknowledged !== true) throw Error("Type RESET and confirm that you understand the local data removal");
    const release = await this.lease();
    try {
      const record = await this.read();
      if (!record || record.revision !== revision) throw Error("Profile changed. Open Reset this device again and review it.");
      await openProfile(record, secret?.prf ? { prf: secret.prf } : { recoveryKey });
      await this.store.reset(revision, "profile");
    } finally {
      release();
    }
  }
};

// src/passkey-rp.js
function passkeyRpId() {
  return globalThis.location?.protocol === "moz-extension:" ? "qvault.invalid" : void 0;
}

// src/passkey.js
var PasskeyError = class extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
};
var bytes = (n) => crypto.getRandomValues(new Uint8Array(n));
var failure = (e) => e instanceof PasskeyError ? e : e?.name === "AbortError" ? new PasskeyError("withdrawn", "The passkey request was withdrawn.") : e?.name === "NotAllowedError" ? new PasskeyError("cancelled", "The passkey request was cancelled or timed out.") : new PasskeyError("failed", "The passkey request failed (" + (typeof e?.name === "string" && /^[A-Za-z]{1,40}$/.test(e.name) ? e.name : "Error") + ").");
var copy = (value) => value ? new Uint8Array(value.buffer ? value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) : value.slice(0)) : null;
var base64url = (b64) => b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
var usable = (container) => {
  if (typeof container?.create !== "function" || typeof container?.get !== "function") throw new PasskeyError("unavailable", "This browser does not offer passkeys to the extension.");
};
var NO_SECRET = "This passkey provider does not return the secret QVault needs. Choose a different provider, such as iCloud Keychain or the browser profile.";
async function passkeySecret({ container = globalThis.navigator?.credentials, slots, signal }) {
  usable(container);
  const usableSlots = (slots || []).filter((s) => s?.type === "passkey");
  if (!usableSlots.length) throw new PasskeyError("no-passkey", "This vault has no passkey. Use the recovery key.");
  let assertion;
  try {
    assertion = await container.get({ ...signal ? { signal } : {}, publicKey: { ...passkeyRpId() ? { rpId: passkeyRpId() } : {}, challenge: bytes(32), allowCredentials: usableSlots.map((s) => ({ type: "public-key", id: fromBase64(s.credentialId, 1024) })), userVerification: "required", timeout: 12e4, extensions: { prf: { evalByCredential: Object.fromEntries(usableSlots.map((s) => [base64url(s.credentialId), { first: fromBase64(s.prfSalt, 32) }])) } } } });
  } catch (e) {
    throw failure(e);
  }
  const prf = copy(assertion?.getClientExtensionResults?.().prf?.results?.first);
  if (!prf || prf.length < 32) throw new PasskeyError("no-secret", NO_SECRET);
  return { prf, credentialId: assertion.rawId ? toBase64(new Uint8Array(assertion.rawId)) : null };
}
async function createPasskey({ container = globalThis.navigator?.credentials, label = "QVault vault" } = {}) {
  usable(container);
  const salt = bytes(32);
  let created;
  try {
    created = await container.create({ publicKey: { rp: { name: "QVault", ...passkeyRpId() ? { id: passkeyRpId() } : {} }, user: { id: bytes(16), name: label, displayName: label }, challenge: bytes(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], authenticatorSelection: { residentKey: "preferred", userVerification: "required" }, timeout: 12e4, extensions: { prf: { eval: { first: salt } } } } });
  } catch (e) {
    throw failure(e);
  }
  if (!created?.rawId) throw new PasskeyError("failed", "The passkey was not created.");
  const credentialId = toBase64(new Uint8Array(created.rawId)), prfSalt = toBase64(salt), results = created.getClientExtensionResults?.().prf;
  let prf = copy(results?.results?.first);
  if (prf && prf.length < 32) prf = null;
  if (!prf) {
    if (!results) throw new PasskeyError("no-secret", NO_SECRET);
    prf = (await passkeySecret({ container, slots: [{ type: "passkey", credentialId, prfSalt }] })).prf;
  }
  return { credentialId, prfSalt, prf };
}

// src/storage-config.js
function validateStorageCredentials(value) {
  if (!value || typeof value.accessKey !== "string" || !value.accessKey || typeof value.secretKey !== "string" || !value.secretKey || typeof value.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(value.region) || typeof value.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value.bucket)) throw Error("Invalid saved cloud storage settings");
  return value;
}
var storageCredentialsFor = (payload) => validateStorageCredentials(payload.storageCredentials || payload.credentials);

// src/participant-state.js
function validateParticipantState(state, keyId) {
  const bls = state?.kind === "bls", shareName = (bls ? "blskeyshare/" : "keyshare/") + keyId;
  if (!state || state.kind !== void 0 && !bls || state.version !== 1 || state.keyId !== keyId || typeof keyId !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId) || !/^[a-f0-9]{32}$/.test(state.sidecarId) || !Array.isArray(state.entries) || state.entries.length !== 2) throw Error("Invalid saved participant");
  const map = /* @__PURE__ */ new Map();
  for (const pair of state.entries) {
    if (!Array.isArray(pair) || pair.length !== 2 || !["identity", shareName].includes(pair[0]) || map.has(pair[0])) throw Error("Invalid saved participant entries");
    map.set(pair[0], fromBase64(pair[1], 65536));
  }
  const identity = JSON.parse(new TextDecoder().decode(map.get("identity"))), share = JSON.parse(new TextDecoder().decode(map.get(shareName)));
  if (identity.sidecarId !== state.sidecarId) throw Error("Saved participant identity mismatch");
  for (const field2 of ["identityPrivateX448", "identityPublicX448", "signedPreKeyPrivateX448", "signedPreKeyPublicX448", "signingPrivateEd448", "signingPublicEd448", "preKeySignature"]) if (typeof identity[field2] !== "string" || !/^([a-f0-9]{2}){32,128}$/.test(identity[field2])) throw Error("Incomplete saved participant identity");
  if (bls) {
    let ok = false;
    try {
      ok = share.curve === "BLS12-381" && Number.isInteger(share.partyId) && share.partyId >= 1 && share.partyId <= 16 && fromBase64(share.skShareB64, 32).length === 32 && fromBase64(share.verificationKeyB64, 48).length === 48;
    } catch {
    }
    if (!ok) throw Error("Invalid saved BLS share");
    return map;
  }
  if (fromBase64(share.n, 512).length !== 256 || fromBase64(share.e, 8).length === 0 || fromBase64(share.dShare, 2048).length === 0) throw Error("Invalid saved RSA share");
  return map;
}
function blsPublicKey(state) {
  try {
    if (state?.kind !== "bls" || !Array.isArray(state.entries)) return null;
    const entry = state.entries.find((e) => e?.[0] === "blskeyshare/" + state.keyId);
    if (!entry) return null;
    const raw = fromBase64(entry[1], 65536), key = JSON.parse(new TextDecoder().decode(raw)).verificationKeyB64;
    return typeof key === "string" && fromBase64(key, 48).length === 48 ? key : null;
  } catch {
    return null;
  }
}
function validateProfilePayload(payload) {
  if (!payload || payload.version !== 1 || typeof payload.credentials?.accessKey !== "string" || !payload.credentials.accessKey || typeof payload.credentials?.secretKey !== "string" || !payload.credentials.secretKey || typeof payload.credentials.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(payload.credentials.region) || typeof payload.credentials.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(payload.credentials.bucket) || !Array.isArray(payload.participants)) throw Error("Invalid protected profile payload");
  if (payload.topology !== void 0 && !["hosted", "local"].includes(payload.topology) || payload.participants.length !== ({ hosted: 1, local: 0 }[payload.topology] ?? 2)) throw Error("Invalid protected profile payload");
  if (payload.topology === "local" && (payload.keyId !== "local" || payload.localKey === void 0)) throw Error("Invalid protected profile payload");
  for (const p of payload.participants) validateParticipantState(p, payload.keyId);
  if (new Set(payload.participants.map((p) => p.sidecarId)).size !== payload.participants.length) throw Error("Duplicate participant identity");
  if (payload.storageCredentials) validateStorageCredentials(payload.storageCredentials);
  if (payload.localKey !== void 0) {
    let raw;
    try {
      raw = fromBase64(payload.localKey, 32);
    } catch {
      throw Error("Invalid protected profile payload");
    }
    const size = raw.length;
    raw.fill(0);
    if (size !== 32) throw Error("Invalid protected profile payload");
  }
  return payload;
}

// src/snapshot-discovery.js
function field(xml, name) {
  const matches = [...xml.matchAll(new RegExp("<" + name + ">([\\s\\S]*?)</" + name + ">", "g"))];
  if (matches.length !== 1) throw Error("Invalid cloud snapshot listing");
  return matches[0][1].replace(/&(?:amp|lt|gt|quot|apos);/g, (e) => ({ "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'" })[e]).replace(/&#(?:x([0-9a-f]+)|(\d+));/gi, (_, h, d) => String.fromCodePoint(parseInt(h || d, h ? 16 : 10)));
}
function parseSnapshotPage(xml, profileId) {
  if (xml.length > 4 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml) || !/<ListBucketResult(?:\s[^>]*)?>/.test(xml) || !/<\/ListBucketResult>\s*$/.test(xml)) throw Error("Invalid cloud snapshot listing");
  const prefix = "qvault/" + profileId + "/", items = [];
  for (const match of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
    const key = field(match[1], "Key");
    if (!key.startsWith(prefix)) throw Error("Cloud listing returned another vault");
    if (!/^[a-f0-9-]{36}\.json$/.test(key.slice(prefix.length))) continue;
    const modified = Date.parse(field(match[1], "LastModified"));
    if (!Number.isFinite(modified)) throw Error("Invalid cloud snapshot date");
    items.push({ object: key, modified });
  }
  const truncated = field(xml, "IsTruncated");
  if (!["true", "false"].includes(truncated)) throw Error("Invalid cloud snapshot listing");
  return { items, next: truncated === "true" ? field(xml, "NextContinuationToken") : null };
}
async function listSnapshots({ requestPage, profileId, signal }) {
  let token = null;
  const items = [], seen = /* @__PURE__ */ new Set(), tokens = /* @__PURE__ */ new Set();
  do {
    if (signal?.aborted) throw Error("Vault locked");
    const page = parseSnapshotPage(await requestPage(token), profileId);
    for (const item of page.items) {
      if (seen.has(item.object)) continue;
      seen.add(item.object);
      if (items.length >= 1e4) throw Error("Too many cloud snapshots. Recovery needs review.");
      items.push(item);
    }
    token = page.next;
    if (token) {
      if (tokens.has(token) || tokens.size >= 100) throw Error("Invalid cloud snapshot pagination");
      tokens.add(token);
    }
  } while (token);
  return items;
}
async function discoverSnapshot({ requestPage, profileId, reference, signal }) {
  const items = await listSnapshots({ requestPage, profileId, signal });
  let latest = null, tied = false;
  for (const item of items) {
    if (!latest || item.modified > latest.modified) {
      latest = item;
      tied = false;
    } else if (item.modified === latest.modified) tied = true;
  }
  if (tied) throw Error("Several cloud snapshots have the same date. Recovery needs review; no snapshot was selected.");
  if (reference && !items.some((item) => item.object === reference.object)) throw Error("Saved cloud snapshot is missing from the listing. Your profile was not changed.");
  return latest ? { object: latest.object } : null;
}

// node_modules/aws4fetch/dist/aws4fetch.esm.mjs
var encoder2 = new TextEncoder();
var HOST_SERVICES = {
  appstream2: "appstream",
  cloudhsmv2: "cloudhsm",
  email: "ses",
  marketplace: "aws-marketplace",
  mobile: "AWSMobileHubService",
  pinpoint: "mobiletargeting",
  queue: "sqs",
  "git-codecommit": "codecommit",
  "mturk-requester-sandbox": "mturk-requester",
  "personalize-runtime": "personalize"
};
var UNSIGNABLE_HEADERS = /* @__PURE__ */ new Set([
  "authorization",
  "content-type",
  "content-length",
  "user-agent",
  "presigned-expires",
  "expect",
  "x-amzn-trace-id",
  "range",
  "connection"
]);
var AwsClient = class {
  constructor({ accessKeyId, secretAccessKey, sessionToken, service, region, cache, retries, initRetryMs }) {
    if (accessKeyId == null) throw new TypeError("accessKeyId is a required option");
    if (secretAccessKey == null) throw new TypeError("secretAccessKey is a required option");
    this.accessKeyId = accessKeyId;
    this.secretAccessKey = secretAccessKey;
    this.sessionToken = sessionToken;
    this.service = service;
    this.region = region;
    this.cache = cache || /* @__PURE__ */ new Map();
    this.retries = retries != null ? retries : 10;
    this.initRetryMs = initRetryMs || 50;
  }
  async sign(input, init) {
    if (input instanceof Request) {
      const { method, url, headers, body } = input;
      init = Object.assign({ method, url, headers }, init);
      if (init.body == null && headers.has("Content-Type")) {
        init.body = body != null && headers.has("X-Amz-Content-Sha256") ? body : await input.clone().arrayBuffer();
      }
      input = url;
    }
    const signer = new AwsV4Signer(Object.assign({ url: input.toString() }, init, this, init && init.aws));
    const signed = Object.assign({}, init, await signer.sign());
    delete signed.aws;
    try {
      return new Request(signed.url.toString(), signed);
    } catch (e) {
      if (e instanceof TypeError) {
        return new Request(signed.url.toString(), Object.assign({ duplex: "half" }, signed));
      }
      throw e;
    }
  }
  async fetch(input, init) {
    for (let i = 0; i <= this.retries; i++) {
      const fetched = fetch(await this.sign(input, init));
      if (i === this.retries) {
        return fetched;
      }
      const res = await fetched;
      if (res.status < 500 && res.status !== 429) {
        return res;
      }
      await new Promise((resolve) => setTimeout(resolve, Math.random() * this.initRetryMs * Math.pow(2, i)));
    }
    throw new Error("An unknown error occurred, ensure retries is not negative");
  }
};
var AwsV4Signer = class {
  constructor({ method, url, headers, body, accessKeyId, secretAccessKey, sessionToken, service, region, cache, datetime, signQuery, appendSessionToken, allHeaders, singleEncode }) {
    if (url == null) throw new TypeError("url is a required option");
    if (accessKeyId == null) throw new TypeError("accessKeyId is a required option");
    if (secretAccessKey == null) throw new TypeError("secretAccessKey is a required option");
    this.method = method || (body ? "POST" : "GET");
    this.url = new URL(url);
    this.headers = new Headers(headers || {});
    this.body = body;
    this.accessKeyId = accessKeyId;
    this.secretAccessKey = secretAccessKey;
    this.sessionToken = sessionToken;
    let guessedService, guessedRegion;
    if (!service || !region) {
      [guessedService, guessedRegion] = guessServiceRegion(this.url, this.headers);
    }
    this.service = service || guessedService || "";
    this.region = region || guessedRegion || "us-east-1";
    this.cache = cache || /* @__PURE__ */ new Map();
    this.datetime = datetime || (/* @__PURE__ */ new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
    this.signQuery = signQuery;
    this.appendSessionToken = appendSessionToken || this.service === "iotdevicegateway";
    this.headers.delete("Host");
    if (this.service === "s3" && !this.signQuery && !this.headers.has("X-Amz-Content-Sha256")) {
      this.headers.set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD");
    }
    const params = this.signQuery ? this.url.searchParams : this.headers;
    params.set("X-Amz-Date", this.datetime);
    if (this.sessionToken && !this.appendSessionToken) {
      params.set("X-Amz-Security-Token", this.sessionToken);
    }
    this.signableHeaders = ["host", ...this.headers.keys()].filter((header) => allHeaders || !UNSIGNABLE_HEADERS.has(header)).sort();
    this.signedHeaders = this.signableHeaders.join(";");
    this.canonicalHeaders = this.signableHeaders.map((header) => header + ":" + (header === "host" ? this.url.host : (this.headers.get(header) || "").replace(/\s+/g, " "))).join("\n");
    this.credentialString = [this.datetime.slice(0, 8), this.region, this.service, "aws4_request"].join("/");
    if (this.signQuery) {
      if (this.service === "s3" && !params.has("X-Amz-Expires")) {
        params.set("X-Amz-Expires", "86400");
      }
      params.set("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
      params.set("X-Amz-Credential", this.accessKeyId + "/" + this.credentialString);
      params.set("X-Amz-SignedHeaders", this.signedHeaders);
    }
    if (this.service === "s3") {
      try {
        this.encodedPath = decodeURIComponent(this.url.pathname.replace(/\+/g, " "));
      } catch (e) {
        this.encodedPath = this.url.pathname;
      }
    } else {
      this.encodedPath = this.url.pathname.replace(/\/+/g, "/");
    }
    if (!singleEncode) {
      this.encodedPath = encodeURIComponent(this.encodedPath).replace(/%2F/g, "/");
    }
    this.encodedPath = encodeRfc3986(this.encodedPath);
    const seenKeys = /* @__PURE__ */ new Set();
    this.encodedSearch = [...this.url.searchParams].filter(([k]) => {
      if (!k) return false;
      if (this.service === "s3") {
        if (seenKeys.has(k)) return false;
        seenKeys.add(k);
      }
      return true;
    }).map((pair) => pair.map((p) => encodeRfc3986(encodeURIComponent(p)))).sort(([k1, v1], [k2, v2]) => k1 < k2 ? -1 : k1 > k2 ? 1 : v1 < v2 ? -1 : v1 > v2 ? 1 : 0).map((pair) => pair.join("=")).join("&");
  }
  async sign() {
    if (this.signQuery) {
      this.url.searchParams.set("X-Amz-Signature", await this.signature());
      if (this.sessionToken && this.appendSessionToken) {
        this.url.searchParams.set("X-Amz-Security-Token", this.sessionToken);
      }
    } else {
      this.headers.set("Authorization", await this.authHeader());
    }
    return {
      method: this.method,
      url: this.url,
      headers: this.headers,
      body: this.body
    };
  }
  async authHeader() {
    return [
      "AWS4-HMAC-SHA256 Credential=" + this.accessKeyId + "/" + this.credentialString,
      "SignedHeaders=" + this.signedHeaders,
      "Signature=" + await this.signature()
    ].join(", ");
  }
  async signature() {
    const date = this.datetime.slice(0, 8);
    const cacheKey = [this.secretAccessKey, date, this.region, this.service].join();
    let kCredentials = this.cache.get(cacheKey);
    if (!kCredentials) {
      const kDate = await hmac("AWS4" + this.secretAccessKey, date);
      const kRegion = await hmac(kDate, this.region);
      const kService = await hmac(kRegion, this.service);
      kCredentials = await hmac(kService, "aws4_request");
      this.cache.set(cacheKey, kCredentials);
    }
    return buf2hex(await hmac(kCredentials, await this.stringToSign()));
  }
  async stringToSign() {
    return [
      "AWS4-HMAC-SHA256",
      this.datetime,
      this.credentialString,
      buf2hex(await hash(await this.canonicalString()))
    ].join("\n");
  }
  async canonicalString() {
    return [
      this.method.toUpperCase(),
      this.encodedPath,
      this.encodedSearch,
      this.canonicalHeaders + "\n",
      this.signedHeaders,
      await this.hexBodyHash()
    ].join("\n");
  }
  async hexBodyHash() {
    let hashHeader = this.headers.get("X-Amz-Content-Sha256") || (this.service === "s3" && this.signQuery ? "UNSIGNED-PAYLOAD" : null);
    if (hashHeader == null) {
      if (this.body && typeof this.body !== "string" && !("byteLength" in this.body)) {
        throw new Error("body must be a string, ArrayBuffer or ArrayBufferView, unless you include the X-Amz-Content-Sha256 header");
      }
      hashHeader = buf2hex(await hash(this.body || ""));
    }
    return hashHeader;
  }
};
async function hmac(key, string) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder2.encode(key) : key,
    { name: "HMAC", hash: { name: "SHA-256" } },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", cryptoKey, encoder2.encode(string));
}
async function hash(content) {
  return crypto.subtle.digest("SHA-256", typeof content === "string" ? encoder2.encode(content) : content);
}
var HEX_CHARS = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"];
function buf2hex(arrayBuffer) {
  const buffer = new Uint8Array(arrayBuffer);
  let out = "";
  for (let idx = 0; idx < buffer.length; idx++) {
    const n = buffer[idx];
    out += HEX_CHARS[n >>> 4 & 15];
    out += HEX_CHARS[n & 15];
  }
  return out;
}
function encodeRfc3986(urlEncodedStr) {
  return urlEncodedStr.replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
function guessServiceRegion(url, headers) {
  const { hostname, pathname } = url;
  if (hostname.endsWith(".on.aws")) {
    const match2 = hostname.match(/^[^.]{1,63}\.lambda-url\.([^.]{1,63})\.on\.aws$/);
    return match2 != null ? ["lambda", match2[1] || ""] : ["", ""];
  }
  if (hostname.endsWith(".r2.cloudflarestorage.com")) {
    return ["s3", "auto"];
  }
  if (hostname.endsWith(".backblazeb2.com")) {
    const match2 = hostname.match(/^(?:[^.]{1,63}\.)?s3\.([^.]{1,63})\.backblazeb2\.com$/);
    return match2 != null ? ["s3", match2[1] || ""] : ["", ""];
  }
  const match = hostname.replace("dualstack.", "").match(/([^.]{1,63})\.(?:([^.]{0,63})\.)?amazonaws\.com(?:\.cn)?$/);
  let service = match && match[1] || "";
  let region = match && match[2];
  if (region === "us-gov") {
    region = "us-gov-west-1";
  } else if (region === "s3" || region === "s3-accelerate") {
    region = "us-east-1";
    service = "s3";
  } else if (service === "iot") {
    if (hostname.startsWith("iot.")) {
      service = "execute-api";
    } else if (hostname.startsWith("data.jobs.iot.")) {
      service = "iot-jobs-data";
    } else {
      service = pathname === "/mqtt" ? "iotdevicegateway" : "iotdata";
    }
  } else if (service === "autoscaling") {
    const targetPrefix = (headers.get("X-Amz-Target") || "").split(".")[0];
    if (targetPrefix === "AnyScaleFrontendService") {
      service = "application-autoscaling";
    } else if (targetPrefix === "AnyScaleScalingPlannerFrontendService") {
      service = "autoscaling-plans";
    }
  } else if (region == null && service.startsWith("s3-")) {
    region = service.slice(3).replace(/^fips-|^external-1/, "");
    service = "s3";
  } else if (service.endsWith("-fips")) {
    service = service.slice(0, -5);
  } else if (region && /-\d$/.test(service) && !/-\d$/.test(region)) {
    [service, region] = [region, service];
  }
  return [HOST_SERVICES[service] || service, region || ""];
}

// src/sync-transport.js
var FORMAT = "qvault-sync-head-v1";
var SyncUnavailable = class extends Error {
  constructor(message) {
    super(message);
    this.name = "SyncUnavailable";
    this.code = "SYNC_UNAVAILABLE";
  }
};
var SyncConflict = class extends Error {
  constructor() {
    super("Cloud state changed. Retrying the merge.");
    this.name = "SyncConflict";
  }
};
var sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(Error("Vault locked"));
  const abort = () => {
    clearTimeout(timer);
    reject(Error("Vault locked"));
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener("abort", abort);
    resolve();
  }, ms);
  signal?.addEventListener("abort", abort, { once: true });
});
var SyncTransport = class {
  constructor({ credentials, profileId, keyId, handle, fetcher, now = () => Date.now(), leaseWaitMs = 6e4, leaseTtlMs = 3e5, operationMs = 12e4 }) {
    if (!/^[a-f0-9-]{36}$/.test(profileId)) throw Error("Invalid sync profile");
    Object.assign(this, { credentials, profileId, keyId, handle, now, leaseWaitMs, leaseTtlMs, operationMs });
    this.prefix = "qvault/" + profileId + "/sync/v1/";
    this.fetcher = fetcher || new AwsClient({ accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey, service: "s3", region: credentials.region, retries: 0 });
  }
  page(signal) {
    return async (token) => {
      const url = new URL("https://qstorage.quilibrium.com/" + this.credentials.bucket);
      url.searchParams.set("list-type", "2");
      url.searchParams.set("prefix", "qvault/" + this.profileId + "/");
      url.searchParams.set("max-keys", "1000");
      if (token) url.searchParams.set("continuation-token", token);
      const r = await this.fetcher.fetch(url.toString(), { method: "GET", redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
      if (!r.ok) throw Object.assign(Error(r.status === 403 ? "QVault cannot list cloud backups. Allow this account to list the vault\u2019s storage, then unlock again. No saved data was changed." : "Cloud backup discovery HTTP " + r.status), { status: r.status });
      return r.text();
    };
  }
  async latestSnapshot(reference, signal) {
    return discoverSnapshot({ profileId: this.profileId, reference, signal, requestPage: this.page(signal) });
  }
  async listSnapshotItems(signal) {
    return listSnapshots({ profileId: this.profileId, signal, requestPage: this.page(signal) });
  }
  // Only this profile's own immutable snapshots (<uuid>.json directly under its prefix) can be deleted.
  async deleteSnapshot(object, signal) {
    const base = "qvault/" + this.profileId + "/";
    if (typeof object !== "string" || !object.startsWith(base) || !/^[a-f0-9-]{36}\.json$/.test(object.slice(base.length))) throw Error("Invalid cloud snapshot name");
    return this.fetcher.fetch("https://qstorage.quilibrium.com/" + this.credentials.bucket + "/" + object, { method: "DELETE", redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
  }
  // Housekeeping after a save. Keeps the newest snapshots and anything recent, never the ones in `protect`; quiet when not permitted.
  async pruneSnapshots({ keep = 20, minAgeMs = 30 * 864e5, maxDeletes = 50, protect = [], signal } = {}) {
    let items;
    try {
      items = await this.listSnapshotItems(signal);
    } catch {
      return { deleted: 0, denied: true };
    }
    const safe = new Set(protect.filter(Boolean)), cutoff = this.now() - minAgeMs;
    const victims = items.sort((a, b) => b.modified - a.modified || a.object.localeCompare(b.object)).slice(keep).filter((i) => i.modified < cutoff && !safe.has(i.object)).reverse().slice(0, maxDeletes);
    let deleted = 0;
    for (const item of victims) {
      let r;
      try {
        r = await this.deleteSnapshot(item.object, signal);
      } catch {
        return { deleted, denied: true };
      }
      if (r.ok || r.status === 404) deleted++;
      else return { deleted, denied: true };
    }
    return { deleted, denied: false };
  }
  async request(name, { method = "GET", body, etag, create = false, signal } = {}) {
    if (!/^[a-z0-9/._-]+$/.test(name)) throw Error("Invalid sync object");
    const headers = {};
    if (body !== void 0) headers["Content-Type"] = "application/json";
    if (etag) headers["If-Match"] = etag;
    if (create) headers["If-None-Match"] = "*";
    if (method === "GET") headers.Range = "bytes=0-";
    return this.fetcher.fetch("https://qstorage.quilibrium.com/" + this.credentials.bucket + "/" + this.prefix + name, { method, body: body === void 0 ? void 0 : JSON.stringify(body), headers, redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
  }
  etag(response) {
    const value = response.headers.get("etag");
    if (!value || !/^"[^"\r\n]{1,200}"$/.test(value)) throw Error("QStorage must return a strong ETag for safe sync");
    return value;
  }
  async json(response, max = 131072) {
    const text = await response.text();
    if (text.length > max) throw Error("Oversized sync metadata");
    try {
      return JSON.parse(text);
    } catch {
      throw Error("Invalid sync metadata");
    }
  }
  async verify(signal) {
    if (this.verified) return;
    const name = "probes/" + crypto.randomUUID() + ".json";
    try {
      await this.probe(name, signal);
    } finally {
      try {
        await this.request(name, { method: "DELETE", signal });
      } catch {
      }
    }
  }
  async probe(name, signal) {
    let r = await this.request(name, { method: "PUT", body: { probe: 1 }, create: true, signal });
    if (!r.ok) throw Error("QStorage sync check HTTP " + r.status);
    let tag = this.etag(r);
    r = await this.request(name, { method: "PUT", body: { probe: 2 }, create: true, signal });
    if (r.status !== 412) {
      if (r.ok || [405, 501].includes(r.status)) throw new SyncUnavailable("QStorage does not enforce conditional create; automatic sync is unavailable");
      throw Error("QStorage conditional create check HTTP " + r.status);
    }
    r = await this.request(name, { method: "PUT", body: { probe: 3 }, etag: '"qvault-stale-etag"', signal });
    if (r.status !== 412) {
      if (r.ok || [405, 501].includes(r.status)) throw new SyncUnavailable("QStorage does not enforce conditional update; automatic sync is unavailable");
      throw Error("QStorage conditional update check HTTP " + r.status);
    }
    r = await this.request(name, { method: "PUT", body: { probe: 4 }, etag: tag, signal });
    if (!r.ok) throw Error("QStorage conditional update check failed");
    const current = this.etag(r);
    r = await this.request(name, { method: "PUT", body: { probe: 5 }, etag: tag, signal });
    if (r.status !== 412) {
      if (r.ok) throw new SyncUnavailable("QStorage accepts stale updates; automatic sync is unavailable");
      throw Error("QStorage stale update check HTTP " + r.status);
    }
    r = await this.request(name, { signal });
    if (!r.ok || this.etag(r) !== current || (await this.json(r)).probe !== 4) throw Error("QStorage sync readback check failed");
    this.verified = true;
  }
  aad() {
    return new TextEncoder().encode(JSON.stringify({ format: FORMAT, profileId: this.profileId, keyId: this.keyId }));
  }
  async encode(state) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const bytes2 = new TextEncoder().encode(JSON.stringify(state));
    try {
      return { format: FORMAT, profileId: this.profileId, keyId: this.keyId, nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: this.aad() }, this.handle.key, bytes2))) };
    } finally {
      bytes2.fill(0);
    }
  }
  async decode(record) {
    if (record.format !== FORMAT || record.profileId !== this.profileId || record.keyId !== this.keyId || fromBase64(record.nonce, 12).length !== 12) throw Error("Unexpected cloud sync head");
    let bytes2;
    try {
      bytes2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: this.aad() }, this.handle.key, fromBase64(record.ciphertext, 65536)));
      const s = JSON.parse(new TextDecoder().decode(bytes2));
      if (s.version !== 1 || !/^[a-f0-9-]{36}$/.test(s.revision) || !Number.isSafeInteger(s.generation) || s.generation < 1 || !s.applied || typeof s.applied !== "object" || Array.isArray(s.applied) || Object.keys(s.applied).length > 128) throw Error();
      for (const [id, n] of Object.entries(s.applied)) if (!/^[a-f0-9-]{36}$/.test(id) || !Number.isSafeInteger(n) || n < 1) throw Error();
      if (s.reference && (!s.reference.object?.startsWith("qvault/" + this.profileId + "/") || !/^[-a-zA-Z0-9/._]+$/.test(s.reference.object))) throw Error();
      return s;
    } catch {
      throw Error("Cloud sync head authentication/format check failed");
    } finally {
      bytes2?.fill(0);
    }
  }
  async readHead(signal) {
    const r = await this.request("head.json", { signal });
    if (r.status === 404) return null;
    if (!r.ok) throw Error("QStorage sync read HTTP " + r.status);
    return { etag: this.etag(r), state: await this.decode(await this.json(r)) };
  }
  async publish(expected, state, signal) {
    const body = await this.encode(state);
    let r;
    try {
      r = await this.request("head.json", { method: "PUT", body, etag: expected?.etag, create: !expected, signal });
    } catch (e) {
      if (signal?.aborted) throw e;
      const found = await this.readHead(signal);
      if (found?.state.revision === state.revision) return found;
      throw Error("Cloud save outcome is unknown. Pending changes are retained for retry.");
    }
    if (r.status === 412) throw new SyncConflict();
    if (!r.ok) throw Error("QStorage sync publish HTTP " + r.status);
    return { etag: this.etag(r), state };
  }
  async withMpcLease(fn, { signal, onLost = () => {
  } } = {}) {
    await this.verify(signal);
    const owner = crypto.randomUUID(), started = this.now();
    let owned = null;
    while (!owned) {
      if (signal?.aborted) throw Error("Vault locked");
      if (this.now() - started > this.leaseWaitMs) throw Error("Another device is using the QKMS key. Sync will retry.");
      const r = await this.request("mpc-lease.json", { signal });
      let previous = null, serverTime;
      if (r.status === 404) {
        serverTime = Date.parse(r.headers.get("date"));
      } else {
        if (!r.ok) throw Error("QStorage key lease HTTP " + r.status);
        previous = { etag: this.etag(r), body: await this.json(r, 4096) };
        serverTime = Date.parse(r.headers.get("date"));
        if (typeof previous.body.owner !== "string" || !Number.isFinite(previous.body.expiresAt)) throw Error("Invalid key-operation lease");
      }
      if (!Number.isFinite(serverTime)) throw Error("QStorage server time is required for safe key-operation leases");
      if (previous && previous.body.expiresAt > serverTime) {
        await sleep(400 + Math.random() * 400, signal);
        continue;
      }
      const body = { owner, expiresAt: serverTime + this.leaseTtlMs };
      const put = await this.request("mpc-lease.json", { method: "PUT", body, etag: previous?.etag, create: !previous, signal });
      if (put.status === 412) continue;
      if (!put.ok) throw Error("QStorage lease acquire HTTP " + put.status);
      owned = { etag: this.etag(put), body };
    }
    const guard = new AbortController();
    let lost = false;
    const timer = setTimeout(() => {
      lost = true;
      guard.abort();
      onLost();
    }, this.operationMs);
    try {
      return await fn(AbortSignal.any([guard.signal, ...signal ? [signal] : []]));
    } finally {
      clearTimeout(timer);
      if (!lost) try {
        const r = await this.request("mpc-lease.json");
        if (r.ok) {
          const current = await this.json(r, 4096);
          if (current.owner === owner) await this.request("mpc-lease.json", { method: "PUT", etag: this.etag(r), body: { owner, expiresAt: 0 } });
        }
      } catch {
      }
    }
  }
};

// src/cloud-vault.js
var FORMAT3 = "qvault-passwords-v1";
var FORMAT22 = "qvault-passwords-v2";
var MAX2 = 1024 * 1024;
var enc = new TextEncoder();
function location(credentials, profileId, object) {
  if (!/^[a-f0-9-]{36}$/.test(profileId) || typeof object !== "string" || !object.startsWith("qvault/" + profileId + "/") || !/^[a-zA-Z0-9/._-]+$/.test(object) || object.split("/").some((s) => s === "" || s === "." || s === "..")) throw Error("Invalid cloud vault reference");
  return "https://qstorage.quilibrium.com/" + credentials.bucket + "/" + object;
}
function client(c) {
  return new AwsClient({ accessKeyId: c.accessKey, secretAccessKey: c.secretKey, service: "s3", region: c.region, retries: 0 });
}
function aad(profileId, keyId, object, format = FORMAT3) {
  return enc.encode(JSON.stringify({ format, profileId, keyId, object }));
}
var wrapAad = (profileId, keyId, object) => enc.encode(JSON.stringify({ format: FORMAT22, purpose: "key-wrap", profileId, keyId, object }));
async function importLocalKey(localKey, usage) {
  let raw;
  try {
    raw = fromBase64(localKey, 32);
  } catch {
    throw Error("Invalid local vault key");
  }
  try {
    if (raw.length !== 32) throw Error("Invalid local vault key");
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
  } finally {
    raw.fill(0);
  }
}
function validateEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 1e3) throw Error("Invalid password collection");
  const ids = /* @__PURE__ */ new Set();
  for (const e of entries) {
    if (!e || typeof e.id !== "string" || !/^[a-f0-9-]{36}$/.test(e.id) || ids.has(e.id)) throw Error("Invalid password entry");
    ids.add(e.id);
    for (const f of ["title", "url", "username", "password"]) if (typeof e[f] !== "string" || e[f].length > 4096) throw Error("Invalid password entry");
    if (e.url) {
      const u = new URL(e.url);
      if (u.protocol !== "https:") throw Error("Use an HTTPS website URL");
    }
    if (e.note !== void 0 && (typeof e.note !== "string" || e.note.length > 4096)) throw Error("Invalid password entry");
    if (e.totp !== void 0 && (typeof e.totp !== "string" || !e.totp || e.totp.length > 512)) throw Error("Invalid password entry");
    const sealedOk = (v) => typeof v === "string" && v.length >= 64 && v.length <= 24e3;
    if (e.sealed !== void 0 && (!sealedOk(e.sealed) || e.password !== "")) throw Error("Invalid password entry");
    if (e.previous !== void 0 && (!e.previous || typeof e.previous.password !== "string" || e.previous.password.length > 4096 || typeof e.previous.at !== "string" || e.previous.at.length > 40 || e.previous.sealed !== void 0 && (!sealedOk(e.previous.sealed) || e.previous.password !== ""))) throw Error("Invalid password entry");
  }
  return entries;
}
var cached = async (cache, object) => {
  try {
    const text = await cache?.get?.(object);
    return typeof text === "string" && text.length <= MAX2 * 2 ? text : null;
  } catch {
    return null;
  }
};
var remember = async (cache, object, text) => {
  try {
    await cache?.put?.(object, text);
  } catch {
  }
};
async function saveCloudVault({ credentials, profileId, keyId, entries, peer, signal, localKey, cache, check = () => {
} }) {
  validateEntries(entries);
  const object = "qvault/" + profileId + "/" + crypto.randomUUID() + ".json";
  const bytes2 = enc.encode(JSON.stringify({ version: 1, entries }));
  if (bytes2.length > MAX2) throw Error("Password collection is too large");
  const keyBytes = crypto.getRandomValues(new Uint8Array(32)), nonce = crypto.getRandomValues(new Uint8Array(12));
  const format = localKey === void 0 ? FORMAT3 : FORMAT22;
  let inner = null;
  try {
    check();
    if (format === FORMAT22) {
      const local = await importLocalKey(localKey, "encrypt"), wrapNonce = crypto.getRandomValues(new Uint8Array(12));
      inner = new Uint8Array(60);
      inner.set(wrapNonce);
      inner.set(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: wrapAad(profileId, keyId, object) }, local, keyBytes)), 12);
      check();
    }
    const wrapped = await peer.call("encrypt", { keyId, value: toBase64(inner || keyBytes) });
    check();
    if (typeof wrapped.CiphertextBlob !== "string") throw Error("QKMS returned no wrapped key");
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, object, format) }, key, bytes2));
    check();
    const body = JSON.stringify({ format, profileId, keyId, wrappedKey: wrapped.CiphertextBlob, nonce: toBase64(nonce), ciphertext: toBase64(cipher) });
    const response = await client(credentials).fetch(location(credentials, profileId, object), { method: "PUT", body, headers: { "Content-Type": "application/json", "If-None-Match": "*" }, redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
    check();
    if (!response.ok) throw Error("QStorage save HTTP " + response.status);
    await remember(cache, object, body);
    return { object };
  } finally {
    keyBytes.fill(0);
    bytes2.fill(0);
    inner?.fill(0);
  }
}
async function loadCloudVault({ credentials, profileId, keyId, reference, peer, signal, localKey, cache, check = () => {
} }) {
  if (!reference) return [];
  check();
  location(credentials, profileId, reference.object);
  const download = async () => {
    const response = await client(credentials).fetch(location(credentials, profileId, reference.object), { method: "GET", redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
    check();
    if (!response.ok) throw Error("QStorage read HTTP " + response.status);
    const text2 = await response.text();
    check();
    if (text2.length > MAX2 * 2) throw Error("Cloud vault is too large");
    return text2;
  };
  const local = await cached(cache, reference.object);
  check();
  if (local !== null) {
    try {
      return await openSnapshot(local, { profileId, keyId, reference, peer, localKey, check });
    } catch {
      check();
    }
  }
  const text = await download(), entries = await openSnapshot(text, { profileId, keyId, reference, peer, localKey, check });
  await remember(cache, reference.object, text);
  return entries;
}
async function openSnapshot(text, { profileId, keyId, reference, peer, localKey, check }) {
  const record = JSON.parse(text);
  const v2 = record.format === FORMAT22;
  if (localKey !== void 0 && record.format === FORMAT3) throw Error("This cloud snapshot is not protected by the local vault key. It was rejected.");
  if (v2 && localKey === void 0) throw Error("This cloud snapshot needs the local vault key from its profile.");
  if (!v2 && record.format !== FORMAT3 || record.profileId !== profileId || record.keyId !== keyId || typeof record.wrappedKey !== "string" || record.wrappedKey.length > 16384) throw Error("Unexpected cloud vault");
  const nonce = fromBase64(record.nonce, 12);
  if (nonce.length !== 12) throw Error("Invalid cloud vault nonce");
  const local = v2 ? await importLocalKey(localKey, "decrypt") : null;
  const unwrapped = await peer.call("decrypt", { keyId, value: record.wrappedKey });
  check();
  let keyBytes;
  if (v2) {
    const blob = fromBase64(unwrapped.Plaintext, 60);
    try {
      if (blob.length !== 60) throw Error();
      keyBytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: wrapAad(profileId, keyId, reference.object) }, local, blob.subarray(12)));
    } catch {
      throw Error("The local vault key does not open this cloud snapshot.");
    } finally {
      blob.fill(0);
    }
  } else keyBytes = fromBase64(unwrapped.Plaintext, 32);
  if (keyBytes.length !== 32) throw Error("Invalid recovered vault key");
  let bytes2;
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    bytes2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, reference.object, record.format) }, key, fromBase64(record.ciphertext, MAX2 + 16)));
    check();
    const payload = JSON.parse(new TextDecoder().decode(bytes2));
    if (payload.version !== 1) throw Error("Unsupported password collection");
    return validateEntries(payload.entries);
  } finally {
    keyBytes.fill(0);
    bytes2?.fill(0);
  }
}

// src/single-device-session.js
var SingleDeviceSession = class {
  constructor(options) {
    Object.assign(this, options);
    this.entries = null;
    this.conflicts = [];
    this.mode = "single-device";
  }
  args() {
    return { credentials: storageCredentialsFor(this.payload), profileId: this.handle.profileId, keyId: this.payload.keyId, localKey: this.payload.localKey, cache: this.cache, peer: this.peer, signal: this.signal, check: this.check };
  }
  async init() {
    if (this.payload.sync?.generation || this.payload.sync?.pending) throw Error("This profile has shared sync history or pending changes. Single-computer mode cannot replace that history.");
    return this.refresh();
  }
  // Load the newest cloud copy if it is not the one already open, and remember it in the saved profile.
  async refresh() {
    const reference = await this.transport.latestSnapshot(this.payload.vault, this.signal);
    this.check();
    if (this.entries && reference?.object === this.payload.vault?.object) return this.entries;
    const entries = reference ? await this.withMpc((peer, signal) => this.load({ ...this.args(), reference, peer, signal }), this.signal) : [];
    this.check();
    if (reference?.object !== this.payload.vault?.object) {
      const payload = { ...this.payload, vault: reference };
      const record = await sealProfile(payload, this.handle);
      this.check();
      await this.store.save(record, this.recordRevision);
      this.check();
      this.payload = payload;
      this.recordRevision = record.revision;
    }
    this.entries = entries;
    return this.entries;
  }
  async commit(entries) {
    validateEntries(entries);
    const latest = await this.transport.latestSnapshot(this.payload.vault, this.signal);
    this.check();
    if (latest?.object !== this.payload.vault?.object) throw Error("Another computer just saved changes. They load within a few seconds; then make your change again. This change was not uploaded.");
    const reference = await this.save({ ...this.args(), entries });
    this.check();
    const payload = { ...this.payload, vault: reference };
    const record = await sealProfile(payload, this.handle);
    this.check();
    await this.store.save(record, this.recordRevision);
    this.check();
    this.payload = payload;
    this.recordRevision = record.revision;
    this.entries = entries;
    return entries;
  }
  async sync() {
    return this.refresh();
  }
  // Best-effort cloud housekeeping after a save; never affects the save itself.
  async prune() {
    try {
      if (typeof this.transport?.pruneSnapshots !== "function") return null;
      return await this.transport.pruneSnapshots({ protect: [this.payload?.vault?.object], signal: this.signal });
    } catch {
      return null;
    }
  }
  close() {
    this.entries = null;
    this.payload = null;
    this.handle = null;
  }
};

// src/sync-merge.js
var fields = ["title", "url", "username", "password", "note", "totp", "sealed"];
var optional = /* @__PURE__ */ new Set(["note", "totp", "sealed"]);
var canonical = (e) => e ? JSON.stringify([e.id, ...fields.map((k) => e[k] ?? "")]) : "null";
function sameEntries(a, b) {
  return JSON.stringify([...a].sort((x, y) => x.id.localeCompare(y.id)).map(canonical)) === JSON.stringify([...b].sort((x, y) => x.id.localeCompare(y.id)).map(canonical));
}
async function entryVersion(e) {
  const bytes2 = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(e))));
  return Array.from(bytes2, (b) => b.toString(16).padStart(2, "0")).join("");
}
async function copy2(local, remote) {
  const bytes2 = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("qvault-conflict-v1|" + canonical(local) + "|" + canonical(remote))));
  bytes2[6] = bytes2[6] & 15 | 80;
  bytes2[8] = bytes2[8] & 63 | 128;
  const h = Array.from(bytes2.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  return { ...local, id: [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-"), title: local.title.slice(0, 4e3) + " (conflict copy)" };
}
async function mergeEntries(base, local, remote) {
  for (const list of [base, local, remote]) validateEntries(list);
  const maps = [base, local, remote].map((a) => new Map(a.map((e) => [e.id, e]))), result = /* @__PURE__ */ new Map(), conflicts = [];
  for (const id of /* @__PURE__ */ new Set([...maps[0].keys(), ...maps[1].keys(), ...maps[2].keys()])) {
    const [b, l, r] = maps.map((m) => m.get(id) || null);
    const put = (e) => {
      if (e) result.set(e.id, { ...e });
    };
    if (canonical(l) === canonical(b)) {
      put(r);
      continue;
    }
    if (canonical(r) === canonical(b) || canonical(l) === canonical(r)) {
      put(l);
      continue;
    }
    if (!l) {
      put(r);
      conflicts.push({ entryId: id, type: "delete-versus-edit" });
      continue;
    }
    if (!r) {
      put(await copy2(l, null));
      conflicts.push({ entryId: id, type: "edit-versus-delete" });
      continue;
    }
    if (b) {
      const merged = { ...r };
      let collision = false;
      for (const f of fields) {
        const lv = l[f] ?? "", bv = b[f] ?? "", rv = r[f] ?? "";
        if (lv === bv) continue;
        if (rv === bv || lv === rv) {
          if (lv === "" && optional.has(f)) delete merged[f];
          else merged[f] = lv;
        } else collision = true;
      }
      if (merged.sealed && merged.password) collision = true;
      if (!collision) {
        put(merged);
        continue;
      }
    }
    put(r);
    put(await copy2(l, r));
    conflicts.push({ entryId: id, type: "conflicting-edit" });
  }
  const entries = [...result.values()].sort((a, b) => a.id.localeCompare(b.id));
  validateEntries(entries);
  return { entries, conflicts };
}

// src/sync-session.js
var SyncSession = class {
  constructor({ transport, cache, store, recordRevision, handle, payload, deviceId, peer, withMpc, check = () => {
  }, signal, onLost = () => {
  }, load = loadCloudVault, save = saveCloudVault }) {
    Object.assign(this, { transport, cache, store, recordRevision, handle, payload, deviceId, peer, withMpc, check, signal, onLost, load, save });
    this.entries = null;
    this.head = null;
    this.conflicts = [];
  }
  args() {
    return { credentials: storageCredentialsFor(this.payload), profileId: this.handle.profileId, keyId: this.payload.keyId, localKey: this.payload.localKey, cache: this.cache, peer: this.peer, signal: this.signal, check: this.check };
  }
  floor(head) {
    const old = this.payload.sync;
    if (old?.generation && head.state.generation < old.generation) throw Error("Cloud sync rollback detected");
    if (old?.generation === head.state.generation && old.revision !== head.state.revision) throw Error("Cloud sync history changed unexpectedly");
  }
  async readHead() {
    let head = await this.transport.readHead(this.signal);
    this.check();
    if (!head) {
      if (this.payload.sync?.generation) throw Error("Cloud sync head is missing; previous state was not reset");
      const state = { version: 1, revision: crypto.randomUUID(), generation: 1, reference: this.payload.vault ?? null, applied: {} };
      try {
        head = await this.transport.publish(null, state, this.signal);
      } catch (e) {
        if (!(e instanceof SyncConflict)) throw e;
        head = await this.transport.readHead(this.signal);
        if (!head) throw Error("Cloud sync initialization race; retry");
      }
    }
    this.floor(head);
    return head;
  }
  async readEntries(head) {
    if (this.entries && this.head?.state.reference?.object === head.state.reference?.object) return this.entries;
    if (!head.state.reference) return [];
    const load = (signal) => this.withMpc((peer, operationSignal) => this.load({ ...this.args(), reference: head.state.reference, peer, signal: operationSignal }), signal);
    const result = this.payload.topology === "local" ? await load(this.signal) : await this.transport.withMpcLease(load, { signal: this.signal, onLost: this.onLost });
    this.check();
    return result;
  }
  async persist(payload) {
    const record = await sealProfile(payload, this.handle);
    this.check();
    await this.store.save(record, this.recordRevision);
    this.check();
    this.recordRevision = record.revision;
    this.payload = payload;
  }
  async adopt(head, entries, clearPending = false) {
    const sync = { ...this.payload.sync, generation: head.state.generation, revision: head.state.revision };
    if (clearPending) delete sync.pending;
    await this.persist({ ...this.payload, vault: head.state.reference, sync });
    this.head = head;
    this.entries = entries;
    return entries;
  }
  async init() {
    await this.transport.verify(this.signal);
    this.check();
    if (this.payload.sync?.pending) return this.flush();
    return this.pull();
  }
  async pull() {
    const head = await this.readHead();
    if (this.head?.etag === head.etag) return this.entries;
    const entries = await this.readEntries(head);
    return this.adopt(head, entries);
  }
  async commit(entries, base = this.entries) {
    validateEntries(entries);
    validateEntries(base);
    if (this.payload.sync?.pending) await this.flush();
    const counter = Math.max(this.payload.sync?.counter || 0, this.head?.state.applied[this.deviceId] || 0) + 1;
    const pending = { device: this.deviceId, sequence: counter, base, entries };
    await this.persist({ ...this.payload, sync: { ...this.payload.sync, counter, pending } });
    return this.flush();
  }
  async flush() {
    const pending = this.payload.sync?.pending;
    if (!pending) return this.pull();
    if (!/^[a-f0-9-]{36}$/.test(pending.device) || !Number.isSafeInteger(pending.sequence) || pending.sequence < 1) throw Error("Invalid pending sync change");
    validateEntries(pending.base);
    validateEntries(pending.entries);
    for (let attempt = 0; attempt < 6; attempt++) {
      this.check();
      const head = await this.readHead();
      const remote = await this.readEntries(head);
      if ((head.state.applied[pending.device] || 0) >= pending.sequence) {
        await this.adopt(head, remote, true);
        return this.entries;
      }
      const merged = await mergeEntries(pending.base, pending.entries, remote);
      this.check();
      const reference = sameEntries(merged.entries, remote) ? head.state.reference : await this.save({ ...this.args(), entries: merged.entries });
      this.check();
      const applied = { ...head.state.applied, [pending.device]: pending.sequence };
      if (Object.keys(applied).length > 128) throw Error("Too many linked device identities for this sync format");
      const next = { version: 1, revision: crypto.randomUUID(), generation: head.state.generation + 1, reference, applied, parent: head.state.revision };
      try {
        const published = await this.transport.publish(head, next, this.signal);
        this.check();
        this.conflicts = merged.conflicts;
        await this.adopt(published, merged.entries, true);
        return this.entries;
      } catch (e) {
        if (!(e instanceof SyncConflict)) throw e;
      }
    }
    throw Error("Other devices are saving repeatedly. Pending changes remain protected and will retry.");
  }
  async sync() {
    return this.payload.sync?.pending ? this.flush() : this.pull();
  }
  // Best-effort cloud housekeeping after a save; never affects the save itself.
  async prune() {
    try {
      if (typeof this.transport?.pruneSnapshots !== "function") return null;
      return await this.transport.pruneSnapshots({ protect: [this.payload?.vault?.object, this.head?.state?.reference?.object], signal: this.signal });
    } catch {
      return null;
    }
  }
  close() {
    this.entries = null;
    this.handle = null;
    this.head = null;
    this.payload = null;
  }
};

// src/local-peer.js
var LocalKeyPeer = class {
  constructor() {
    this.closed = false;
  }
  async call(action, { value } = {}) {
    if (this.closed) throw Error("Vault locked");
    if (action !== "encrypt" && action !== "decrypt") throw Error("Unsupported local key operation");
    let raw;
    try {
      raw = fromBase64(value, 60);
    } catch {
      throw Error("Refusing to store an unwrapped key");
    }
    const size = raw.length;
    raw.fill(0);
    if (size !== 60) throw Error("Refusing to store an unwrapped key");
    return action === "encrypt" ? { CiphertextBlob: value } : { Plaintext: value };
  }
  stop() {
    this.closed = true;
  }
};

// src/bls-peer.js
var enc2 = new TextEncoder();
var LABEL = "qvault-bls-wrap-v1";
var VERSION = 1;
var SALT = 32;
var NONCE = 12;
var INNER = 60;
var BLOB = 1 + SALT + NONCE + INNER + 16;
var NO_OPEN2 = "The QKMS key layer does not open this cloud snapshot.";
var BlsKeyPeer = class {
  // cache:false asks for a signature on every use; setup uses it to prove that a fresh signature opens what was written.
  // publicKey: the key's public key from the saved key share (see blsPublicKey). Every signature is checked against it before
  // it is used: a wrong signature would otherwise become a wrapping key that can never be made again, and the copy saved under it would be lost.
  constructor(inner, keyId, { cache = true, publicKey } = {}) {
    let size = 0;
    try {
      size = typeof publicKey === "string" ? fromBase64(publicKey, 48).length : 0;
    } catch {
    }
    if (size !== 48) throw Error("The BLS key layer needs the key's public key.");
    this.inner = inner;
    this.keyId = keyId;
    this.cache = cache;
    this.publicKey = publicKey;
    this.keys = /* @__PURE__ */ new Map();
    this.closed = false;
  }
  async wrapKey(salt) {
    const id = toBase64(salt);
    if (this.cache && this.keys.has(id)) return this.keys.get(id);
    const head = enc2.encode(LABEL + "\n" + this.keyId + "\n"), message = new Uint8Array(head.length + SALT);
    message.set(head);
    message.set(salt, head.length);
    const answer = await this.inner.call("bls-sign", { keyId: this.keyId, value: toBase64(message) }, 12e4);
    if (this.closed) throw Error("Vault locked");
    let signature;
    try {
      signature = fromBase64(answer?.Signature, 512);
    } catch {
      throw Error("QKMS returned no usable signature.");
    }
    try {
      if (signature.length !== 96) throw Error("QKMS returned no usable signature.");
      const checked = await this.inner.call("bls-verify", { publicKey: this.publicKey, message: toBase64(message), signature: toBase64(signature) }, 6e4);
      if (this.closed) throw Error("Vault locked");
      if (checked?.valid !== true) throw Error("QKMS returned a signature that does not belong to this vault's key. Nothing was opened or saved with it.");
      const material = await crypto.subtle.importKey("raw", signature, "HKDF", false, ["deriveKey"]);
      const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc2.encode(LABEL + "/" + this.keyId) }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      if (this.cache) {
        if (this.keys.size >= 8) this.keys.delete(this.keys.keys().next().value);
        this.keys.set(id, key);
      }
      return key;
    } finally {
      signature.fill(0);
    }
  }
  async call(action, args = {}, timeout) {
    if (this.closed) throw Error("Vault locked");
    if (action !== "encrypt" && action !== "decrypt") return this.inner.call(action, args, timeout);
    if (args.keyId !== this.keyId) throw Error("Only this vault's key is allowed");
    const aad3 = enc2.encode(LABEL + "|" + this.keyId);
    if (action === "encrypt") {
      let raw;
      try {
        raw = fromBase64(args.value, INNER);
      } catch {
        throw Error("Refusing to store an unwrapped key");
      }
      try {
        if (raw.length !== INNER) throw Error("Refusing to store an unwrapped key");
        const salt = crypto.getRandomValues(new Uint8Array(SALT)), nonce = crypto.getRandomValues(new Uint8Array(NONCE)), key2 = await this.wrapKey(salt);
        const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad3 }, key2, raw)), blob2 = new Uint8Array(BLOB);
        blob2[0] = VERSION;
        blob2.set(salt, 1);
        blob2.set(nonce, 1 + SALT);
        blob2.set(sealed, 1 + SALT + NONCE);
        return { CiphertextBlob: toBase64(blob2) };
      } finally {
        raw.fill(0);
      }
    }
    let blob;
    try {
      blob = fromBase64(args.value, BLOB);
    } catch {
      throw Error(NO_OPEN2);
    }
    if (blob.length !== BLOB) throw Error(NO_OPEN2);
    if (blob[0] !== VERSION) throw Error("Unsupported QKMS key layer version.");
    const key = await this.wrapKey(blob.subarray(1, 1 + SALT));
    let plain2;
    try {
      plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1 + SALT, 1 + SALT + NONCE), additionalData: aad3 }, key, blob.subarray(1 + SALT + NONCE)));
    } catch {
      throw Error(NO_OPEN2);
    }
    try {
      return { Plaintext: toBase64(plain2) };
    } finally {
      plain2.fill(0);
    }
  }
  stop() {
    this.closed = true;
    this.keys.clear();
    this.inner.stop();
  }
};

// src/totp.js
var ALPHABET2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
var HASHES = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };
var INVALID = "This is not a valid one-time code setup key.";
function secretOf(text) {
  const s = String(text).replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (s.length < 8 || s.length > 256 || [...s].some((c) => !ALPHABET2.includes(c))) throw Error(INVALID);
  return s;
}
function bytesOf(secret) {
  const out = new Uint8Array(Math.floor(secret.length * 5 / 8));
  let bits = 0, value = 0, i = 0;
  for (const c of secret) {
    value = value << 5 | ALPHABET2.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[i++] = value >>> bits & 255;
    }
  }
  return out;
}
function parseTotp(text) {
  if (typeof text !== "string" || !text.trim() || text.length > 512) throw Error(INVALID);
  text = text.trim();
  if (!/^otpauth:/i.test(text)) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) throw Error(INVALID);
    return { secret: secretOf(text), algorithm: "SHA1", digits: 6, period: 30 };
  }
  let u;
  try {
    u = new URL(text);
  } catch {
    throw Error(INVALID);
  }
  if (u.protocol !== "otpauth:" || u.hostname.toLowerCase() !== "totp") throw Error(INVALID);
  const q = u.searchParams, algorithm = (q.get("algorithm") || "SHA1").toUpperCase().replace("-", ""), digits = Number(q.get("digits") || 6), period = Number(q.get("period") || 30);
  if (!q.get("secret") || !HASHES[algorithm] || ![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 5 || period > 300) throw Error(INVALID);
  return { secret: secretOf(q.get("secret")), algorithm, digits, period };
}
var plain = (p) => p.algorithm === "SHA1" && p.digits === 6 && p.period === 30;
var query = (p) => "secret=" + p.secret + (plain(p) ? "" : "&algorithm=" + p.algorithm + "&digits=" + p.digits + "&period=" + p.period);
function normalizeTotp(text) {
  const p = parseTotp(text);
  return plain(p) ? p.secret : "otpauth://totp/?" + query(p);
}
function totpUri(saved, title = "", username = "") {
  const p = parseTotp(saved), label = [title, username].filter(Boolean).join(":");
  return "otpauth://totp/" + encodeURIComponent(label) + "?" + query(p);
}
async function totpCode(saved, now = Date.now()) {
  const p = parseTotp(saved), seconds = Math.floor(now / 1e3), counter = Math.floor(seconds / p.period), message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const raw = bytesOf(p.secret);
  let mac;
  try {
    const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: HASHES[p.algorithm] }, false, ["sign"]);
    mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  } finally {
    raw.fill(0);
  }
  const o = mac[mac.length - 1] & 15, number = ((mac[o] & 127) << 24 | mac[o + 1] << 16 | mac[o + 2] << 8 | mac[o + 3]) >>> 0;
  return { code: String(number % 10 ** p.digits).padStart(p.digits, "0"), period: p.period, remaining: p.period - seconds % p.period };
}

// src/password-health.js
var COMMON = /* @__PURE__ */ new Set(["password", "passwort", "jelszo", "123456", "1234567", "12345678", "123456789", "1234567890", "qwerty", "qwertz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1q2w3e4r", "1qaz2wsx", "abc123", "letmein", "welcome", "admin", "administrator", "login", "iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball", "master", "shadow", "superman", "batman", "trustno1", "starwars", "secret", "changeme", "default", "guest", "root", "test", "summer", "winter", "spring", "autumn", "hello", "freedom", "whatever", "computer", "internet", "michael", "jordan", "charlie", "passw0rd", "p@ssw0rd", "p@ssword", "pa55word"]);
var LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
var core = (p) => {
  const trimmed = p.toLowerCase().replace(/^[^a-z@$]+/, "").replace(/[^a-z]+$/, "");
  return [trimmed, [...trimmed].map((c) => LEET[c] ?? c).join("")];
};
var repeats = (p) => {
  for (let n = 1; n <= 4 && n * 2 <= p.length; n++) {
    const unit = p.slice(0, n);
    if (unit.repeat(Math.ceil(p.length / n)).slice(0, p.length) === p) return true;
  }
  return false;
};
var run = (p) => {
  if (p.length < 3) return false;
  const step = p.charCodeAt(1) - p.charCodeAt(0);
  if (Math.abs(step) !== 1) return false;
  for (let i = 2; i < p.length; i++) if (p.charCodeAt(i) - p.charCodeAt(i - 1) !== step) return false;
  return true;
};
var pool = (p) => (/[a-z]/.test(p) ? 26 : 0) + (/[A-Z]/.test(p) ? 26 : 0) + (/[0-9]/.test(p) ? 10 : 0) + (/[^a-zA-Z0-9\s]/.test(p) && /[\x21-\x7e]/.test(p.replace(/[a-zA-Z0-9]/g, "")) ? 33 : 0) + (/\s/.test(p) ? 1 : 0) + (/[^\x00-\x7f]/.test(p) ? 100 : 0);
function weakPassword(p) {
  if (typeof p !== "string" || !p) return false;
  if (p.length < 10) return true;
  if (COMMON.has(p.toLowerCase()) || core(p).some((w) => COMMON.has(w))) return true;
  if (new Set(p).size < 5 || repeats(p) || run(p)) return true;
  return p.length * Math.log2(Math.max(2, pool(p))) < 50;
}
function passwordHealth(entries) {
  const uses = /* @__PURE__ */ new Map();
  for (const e of entries) if (e.password) uses.set(e.password, (uses.get(e.password) || 0) + 1);
  const out = /* @__PURE__ */ new Map();
  for (const e of entries) {
    if (!e.password) continue;
    const flags = { ...weakPassword(e.password) ? { weak: true } : {}, ...uses.get(e.password) > 1 ? { reused: true } : {} };
    if (flags.weak || flags.reused) out.set(e.id, flags);
  }
  return out;
}

// src/lookalike.js
var SECOND = /* @__PURE__ */ new Set(["co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "gob", "nom"]);
function siteName(host) {
  const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const n = labels.length, two = labels[n - 1].length === 2 && SECOND.has(labels[n - 2]);
  return labels.slice(two ? -3 : -2).join(".");
}
function decodeLabel(label) {
  if (!label.startsWith("xn--")) return label;
  const input = label.slice(4), out = [], at = input.lastIndexOf("-");
  for (let i2 = 0; i2 < Math.max(at, 0); i2++) out.push(input.charCodeAt(i2));
  let n = 128, i = 0, bias = 72;
  const adapt = (delta, points, first) => {
    delta = first ? Math.floor(delta / 700) : delta >> 1;
    delta += Math.floor(delta / points);
    let k = 0;
    while (delta > 455) {
      delta = Math.floor(delta / 35);
      k += 36;
    }
    return k + Math.floor(36 * delta / (delta + 38));
  };
  for (let p = at > 0 ? at + 1 : 0; p < input.length; ) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      if (p >= input.length) return label;
      const c = input.charCodeAt(p++), digit = c - 48 < 10 ? c - 22 : c - 97 < 26 ? c - 97 : 36;
      if (digit >= 36) return label;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    bias = adapt(i - old, out.length + 1, old === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  try {
    return String.fromCodePoint(...out);
  } catch {
    return label;
  }
}
var SAME = { "0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "l", "\u0458": "j", "\u0455": "s", "\u04BB": "h", "\u0501": "d", "\u0261": "g", "\u0131": "l", "\u03B1": "a", "\u03BF": "o", "\u03C1": "p", "\u03BD": "v", "\u03C4": "t" };
var look = (text) => [...text.normalize("NFKD").replace(/[̀-ͯ]/g, "")].map((c) => SAME[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");
function oneOff(a, b) {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (a.length === b.length) return a.slice(i + 1) === b.slice(i + 1) || a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  const [long, short] = a.length > b.length ? [a, b] : [b, a];
  return long.slice(i + 1) === short.slice(i);
}
var parts = (origin) => {
  try {
    const u = new URL(origin);
    if (u.protocol !== "https:") return null;
    const host = u.hostname.toLowerCase(), name = siteName(host), shown = name.split(".").map(decodeLabel), label = shown[0];
    return { host, name, label, seen: look(label), ending: shown.slice(1).join(".") };
  } catch {
    return null;
  }
};
function lookalikeOf(origin, savedUrls) {
  const page = parts(origin);
  if (!page || !Array.isArray(savedUrls)) return null;
  const saved = /* @__PURE__ */ new Map();
  for (const url of savedUrls) {
    const s = typeof url === "string" ? parts(url) : null;
    if (s && !saved.has(s.name)) saved.set(s.name, s);
  }
  if (saved.has(page.name)) return null;
  const labels = page.host.split(".");
  for (const s of saved.values()) {
    if (s.name.includes(".") && ("." + page.host + ".").includes("." + s.name + ".")) return s.name;
    if (s.label.length < 4) continue;
    if (page.seen === s.seen && (page.label !== s.label || page.ending !== s.ending)) return s.name;
    if (s.seen.length >= 5 && oneOff(page.seen, s.seen)) return s.name;
    if (labels.some((l) => l.includes("-") && look(decodeLabel(l)).split("-").includes(s.seen))) return s.name;
  }
  return null;
}

// node_modules/@noble/hashes/esm/crypto.js
var crypto2 = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;

// node_modules/@noble/hashes/esm/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
function anumber(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error("positive integer expected, got " + n);
}
function abytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error("digestInto() expects output buffer of length at least " + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes2) {
  abytes(bytes2);
  if (hasHexBuiltin)
    return bytes2.toHex();
  let hex = "";
  for (let i = 0; i < bytes2.length; i++) {
    hex += hexes[bytes2[i]];
  }
  return hex;
}
var asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
function asciiToBase16(ch) {
  if (ch >= asciis._0 && ch <= asciis._9)
    return ch - asciis._0;
  if (ch >= asciis.A && ch <= asciis.F)
    return ch - (asciis.A - 10);
  if (ch >= asciis.a && ch <= asciis.f)
    return ch - (asciis.a - 10);
  return;
}
function hexToBytes(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  if (hasHexBuiltin)
    return Uint8Array.fromHex(hex);
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2)
    throw new Error("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex.charCodeAt(hi));
    const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex[hi] + hex[hi + 1];
      throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function utf8ToBytes(str) {
  if (typeof str !== "string")
    throw new Error("string expected");
  return new Uint8Array(new TextEncoder().encode(str));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes(data);
  abytes(data);
  return data;
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
var Hash = class {
};
function createHasher(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}
function randomBytes(bytesLength = 32) {
  if (crypto2 && typeof crypto2.getRandomValues === "function") {
    return crypto2.getRandomValues(new Uint8Array(bytesLength));
  }
  if (crypto2 && typeof crypto2.randomBytes === "function") {
    return Uint8Array.from(crypto2.randomBytes(bytesLength));
  }
  throw new Error("crypto.getRandomValues must be defined");
}

// node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE);
  const _32n2 = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n2 & _u32_max);
  const wl = Number(value & _u32_max);
  const h = isLE ? 4 : 0;
  const l = isLE ? 0 : 4;
  view.setUint32(byteOffset + h, wh, isLE);
  view.setUint32(byteOffset + l, wl, isLE);
}
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE) {
    super();
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    data = toBytes(data);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// node_modules/@noble/hashes/esm/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var shrSH = (h, _l, s) => h >>> s;
var shrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrSH = (h, l, s) => h >>> s | l << 32 - s;
var rotrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
var rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

// node_modules/@noble/hashes/esm/sha2.js
var K512 = /* @__PURE__ */ (() => split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
var SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA512 = class extends HashMD {
  constructor(outputLen = 64) {
    super(128, outputLen, 16, false);
    this.Ah = SHA512_IV[0] | 0;
    this.Al = SHA512_IV[1] | 0;
    this.Bh = SHA512_IV[2] | 0;
    this.Bl = SHA512_IV[3] | 0;
    this.Ch = SHA512_IV[4] | 0;
    this.Cl = SHA512_IV[5] | 0;
    this.Dh = SHA512_IV[6] | 0;
    this.Dl = SHA512_IV[7] | 0;
    this.Eh = SHA512_IV[8] | 0;
    this.El = SHA512_IV[9] | 0;
    this.Fh = SHA512_IV[10] | 0;
    this.Fl = SHA512_IV[11] | 0;
    this.Gh = SHA512_IV[12] | 0;
    this.Gl = SHA512_IV[13] | 0;
    this.Hh = SHA512_IV[14] | 0;
    this.Hl = SHA512_IV[15] | 0;
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
      const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
      const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
      const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
      const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
      const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = add3L(T1l, sigma0l, MAJl);
      Ah = add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    clean(this.buffer);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var sha512 = /* @__PURE__ */ createHasher(() => new SHA512());

// node_modules/@noble/curves/esm/utils.js
var _0n = /* @__PURE__ */ BigInt(0);
var _1n = /* @__PURE__ */ BigInt(1);
function _abool2(value, title = "") {
  if (typeof value !== "boolean") {
    const prefix = title && `"${title}"`;
    throw new Error(prefix + "expected boolean, got type=" + typeof value);
  }
  return value;
}
function _abytes2(value, length, title = "") {
  const bytes2 = isBytes(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes2 || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes2 ? `length=${len}` : `type=${typeof value}`;
    throw new Error(prefix + "expected Uint8Array" + ofLen + ", got " + got);
  }
  return value;
}
function hexToNumber(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  return hex === "" ? _0n : BigInt("0x" + hex);
}
function bytesToNumberBE(bytes2) {
  return hexToNumber(bytesToHex(bytes2));
}
function bytesToNumberLE(bytes2) {
  abytes(bytes2);
  return hexToNumber(bytesToHex(Uint8Array.from(bytes2).reverse()));
}
function numberToBytesBE(n, len) {
  return hexToBytes(n.toString(16).padStart(len * 2, "0"));
}
function numberToBytesLE(n, len) {
  return numberToBytesBE(n, len).reverse();
}
function ensureBytes(title, hex, expectedLength) {
  let res;
  if (typeof hex === "string") {
    try {
      res = hexToBytes(hex);
    } catch (e) {
      throw new Error(title + " must be hex string or Uint8Array, cause: " + e);
    }
  } else if (isBytes(hex)) {
    res = Uint8Array.from(hex);
  } else {
    throw new Error(title + " must be hex string or Uint8Array");
  }
  const len = res.length;
  if (typeof expectedLength === "number" && len !== expectedLength)
    throw new Error(title + " of length " + expectedLength + " expected, got " + len);
  return res;
}
function equalBytes(a, b) {
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes2) {
  return Uint8Array.from(bytes2);
}
var isPosBig = (n) => typeof n === "bigint" && _0n <= n;
function inRange(n, min, max) {
  return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
}
function aInRange(title, n, min, max) {
  if (!inRange(n, min, max))
    throw new Error("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
}
function bitLen(n) {
  let len;
  for (len = 0; n > _0n; n >>= _1n, len += 1)
    ;
  return len;
}
var bitMask = (n) => (_1n << BigInt(n)) - _1n;
function _validateObject(object, fields2, optFields = {}) {
  if (!object || typeof object !== "object")
    throw new Error("expected valid options object");
  function checkField(fieldName, expectedType, isOpt) {
    const val = object[fieldName];
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new Error(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
  }
  Object.entries(fields2).forEach(([k, v]) => checkField(k, v, false));
  Object.entries(optFields).forEach(([k, v]) => checkField(k, v, true));
}
var notImplemented = () => {
  throw new Error("not implemented");
};
function memoized(fn) {
  const map = /* @__PURE__ */ new WeakMap();
  return (arg, ...args) => {
    const val = map.get(arg);
    if (val !== void 0)
      return val;
    const computed = fn(arg, ...args);
    map.set(arg, computed);
    return computed;
  };
}

// node_modules/@noble/curves/esm/abstract/modular.js
var _0n2 = BigInt(0);
var _1n2 = BigInt(1);
var _2n = /* @__PURE__ */ BigInt(2);
var _3n = /* @__PURE__ */ BigInt(3);
var _4n = /* @__PURE__ */ BigInt(4);
var _5n = /* @__PURE__ */ BigInt(5);
var _7n = /* @__PURE__ */ BigInt(7);
var _8n = /* @__PURE__ */ BigInt(8);
var _9n = /* @__PURE__ */ BigInt(9);
var _16n = /* @__PURE__ */ BigInt(16);
function mod(a, b) {
  const result = a % b;
  return result >= _0n2 ? result : b + result;
}
function pow2(x, power, modulo) {
  let res = x;
  while (power-- > _0n2) {
    res *= res;
    res %= modulo;
  }
  return res;
}
function invert(number, modulo) {
  if (number === _0n2)
    throw new Error("invert: expected non-zero number");
  if (modulo <= _0n2)
    throw new Error("invert: expected positive modulus, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = _0n2, y = _1n2, u = _1n2, v = _0n2;
  while (a !== _0n2) {
    const q = b / a;
    const r = b % a;
    const m = x - u * q;
    const n = y - v * q;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  const gcd = b;
  if (gcd !== _1n2)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
}
function assertIsSquare(Fp2, root, n) {
  if (!Fp2.eql(Fp2.sqr(root), n))
    throw new Error("Cannot find square root");
}
function sqrt3mod4(Fp2, n) {
  const p1div4 = (Fp2.ORDER + _1n2) / _4n;
  const root = Fp2.pow(n, p1div4);
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt5mod8(Fp2, n) {
  const p5div8 = (Fp2.ORDER - _5n) / _8n;
  const n2 = Fp2.mul(n, _2n);
  const v = Fp2.pow(n2, p5div8);
  const nv = Fp2.mul(n, v);
  const i = Fp2.mul(Fp2.mul(nv, _2n), v);
  const root = Fp2.mul(nv, Fp2.sub(i, Fp2.ONE));
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt9mod16(P) {
  const Fp_ = Field(P);
  const tn = tonelliShanks(P);
  const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
  const c2 = tn(Fp_, c1);
  const c3 = tn(Fp_, Fp_.neg(c1));
  const c4 = (P + _7n) / _16n;
  return (Fp2, n) => {
    let tv1 = Fp2.pow(n, c4);
    let tv2 = Fp2.mul(tv1, c1);
    const tv3 = Fp2.mul(tv1, c2);
    const tv4 = Fp2.mul(tv1, c3);
    const e1 = Fp2.eql(Fp2.sqr(tv2), n);
    const e2 = Fp2.eql(Fp2.sqr(tv3), n);
    tv1 = Fp2.cmov(tv1, tv2, e1);
    tv2 = Fp2.cmov(tv4, tv3, e2);
    const e3 = Fp2.eql(Fp2.sqr(tv2), n);
    const root = Fp2.cmov(tv1, tv2, e3);
    assertIsSquare(Fp2, root, n);
    return root;
  };
}
function tonelliShanks(P) {
  if (P < _3n)
    throw new Error("sqrt is not defined for small field");
  let Q = P - _1n2;
  let S = 0;
  while (Q % _2n === _0n2) {
    Q /= _2n;
    S++;
  }
  let Z = _2n;
  const _Fp = Field(P);
  while (FpLegendre(_Fp, Z) === 1) {
    if (Z++ > 1e3)
      throw new Error("Cannot find square root: probably non-prime P");
  }
  if (S === 1)
    return sqrt3mod4;
  let cc = _Fp.pow(Z, Q);
  const Q1div2 = (Q + _1n2) / _2n;
  return function tonelliSlow(Fp2, n) {
    if (Fp2.is0(n))
      return n;
    if (FpLegendre(Fp2, n) !== 1)
      throw new Error("Cannot find square root");
    let M = S;
    let c = Fp2.mul(Fp2.ONE, cc);
    let t = Fp2.pow(n, Q);
    let R = Fp2.pow(n, Q1div2);
    while (!Fp2.eql(t, Fp2.ONE)) {
      if (Fp2.is0(t))
        return Fp2.ZERO;
      let i = 1;
      let t_tmp = Fp2.sqr(t);
      while (!Fp2.eql(t_tmp, Fp2.ONE)) {
        i++;
        t_tmp = Fp2.sqr(t_tmp);
        if (i === M)
          throw new Error("Cannot find square root");
      }
      const exponent = _1n2 << BigInt(M - i - 1);
      const b = Fp2.pow(c, exponent);
      M = i;
      c = Fp2.sqr(b);
      t = Fp2.mul(t, c);
      R = Fp2.mul(R, b);
    }
    return R;
  };
}
function FpSqrt(P) {
  if (P % _4n === _3n)
    return sqrt3mod4;
  if (P % _8n === _5n)
    return sqrt5mod8;
  if (P % _16n === _9n)
    return sqrt9mod16(P);
  return tonelliShanks(P);
}
var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
var FIELD_FIELDS = [
  "create",
  "isValid",
  "is0",
  "neg",
  "inv",
  "sqrt",
  "sqr",
  "eql",
  "add",
  "sub",
  "mul",
  "pow",
  "div",
  "addN",
  "subN",
  "mulN",
  "sqrN"
];
function validateField(field2) {
  const initial = {
    ORDER: "bigint",
    MASK: "bigint",
    BYTES: "number",
    BITS: "number"
  };
  const opts = FIELD_FIELDS.reduce((map, val) => {
    map[val] = "function";
    return map;
  }, initial);
  _validateObject(field2, opts);
  return field2;
}
function FpPow(Fp2, num, power) {
  if (power < _0n2)
    throw new Error("invalid exponent, negatives unsupported");
  if (power === _0n2)
    return Fp2.ONE;
  if (power === _1n2)
    return num;
  let p = Fp2.ONE;
  let d = num;
  while (power > _0n2) {
    if (power & _1n2)
      p = Fp2.mul(p, d);
    d = Fp2.sqr(d);
    power >>= _1n2;
  }
  return p;
}
function FpInvertBatch(Fp2, nums, passZero = false) {
  const inverted = new Array(nums.length).fill(passZero ? Fp2.ZERO : void 0);
  const multipliedAcc = nums.reduce((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = acc;
    return Fp2.mul(acc, num);
  }, Fp2.ONE);
  const invertedAcc = Fp2.inv(multipliedAcc);
  nums.reduceRight((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = Fp2.mul(acc, inverted[i]);
    return Fp2.mul(acc, num);
  }, invertedAcc);
  return inverted;
}
function FpLegendre(Fp2, n) {
  const p1mod2 = (Fp2.ORDER - _1n2) / _2n;
  const powered = Fp2.pow(n, p1mod2);
  const yes = Fp2.eql(powered, Fp2.ONE);
  const zero = Fp2.eql(powered, Fp2.ZERO);
  const no = Fp2.eql(powered, Fp2.neg(Fp2.ONE));
  if (!yes && !zero && !no)
    throw new Error("invalid Legendre symbol result");
  return yes ? 1 : zero ? 0 : -1;
}
function nLength(n, nBitLength) {
  if (nBitLength !== void 0)
    anumber(nBitLength);
  const _nBitLength = nBitLength !== void 0 ? nBitLength : n.toString(2).length;
  const nByteLength = Math.ceil(_nBitLength / 8);
  return { nBitLength: _nBitLength, nByteLength };
}
function Field(ORDER, bitLenOrOpts, isLE = false, opts = {}) {
  if (ORDER <= _0n2)
    throw new Error("invalid field: expected ORDER > 0, got " + ORDER);
  let _nbitLength = void 0;
  let _sqrt = void 0;
  let modFromBytes = false;
  let allowedLengths = void 0;
  if (typeof bitLenOrOpts === "object" && bitLenOrOpts != null) {
    if (opts.sqrt || isLE)
      throw new Error("cannot specify opts in two arguments");
    const _opts = bitLenOrOpts;
    if (_opts.BITS)
      _nbitLength = _opts.BITS;
    if (_opts.sqrt)
      _sqrt = _opts.sqrt;
    if (typeof _opts.isLE === "boolean")
      isLE = _opts.isLE;
    if (typeof _opts.modFromBytes === "boolean")
      modFromBytes = _opts.modFromBytes;
    allowedLengths = _opts.allowedLengths;
  } else {
    if (typeof bitLenOrOpts === "number")
      _nbitLength = bitLenOrOpts;
    if (opts.sqrt)
      _sqrt = opts.sqrt;
  }
  const { nBitLength: BITS, nByteLength: BYTES } = nLength(ORDER, _nbitLength);
  if (BYTES > 2048)
    throw new Error("invalid field: expected ORDER of <= 2048 bytes");
  let sqrtP;
  const f = Object.freeze({
    ORDER,
    isLE,
    BITS,
    BYTES,
    MASK: bitMask(BITS),
    ZERO: _0n2,
    ONE: _1n2,
    allowedLengths,
    create: (num) => mod(num, ORDER),
    isValid: (num) => {
      if (typeof num !== "bigint")
        throw new Error("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < ORDER;
    },
    is0: (num) => num === _0n2,
    // is valid and invertible
    isValidNot0: (num) => !f.is0(num) && f.isValid(num),
    isOdd: (num) => (num & _1n2) === _1n2,
    neg: (num) => mod(-num, ORDER),
    eql: (lhs, rhs) => lhs === rhs,
    sqr: (num) => mod(num * num, ORDER),
    add: (lhs, rhs) => mod(lhs + rhs, ORDER),
    sub: (lhs, rhs) => mod(lhs - rhs, ORDER),
    mul: (lhs, rhs) => mod(lhs * rhs, ORDER),
    pow: (num, power) => FpPow(f, num, power),
    div: (lhs, rhs) => mod(lhs * invert(rhs, ORDER), ORDER),
    // Same as above, but doesn't normalize
    sqrN: (num) => num * num,
    addN: (lhs, rhs) => lhs + rhs,
    subN: (lhs, rhs) => lhs - rhs,
    mulN: (lhs, rhs) => lhs * rhs,
    inv: (num) => invert(num, ORDER),
    sqrt: _sqrt || ((n) => {
      if (!sqrtP)
        sqrtP = FpSqrt(ORDER);
      return sqrtP(f, n);
    }),
    toBytes: (num) => isLE ? numberToBytesLE(num, BYTES) : numberToBytesBE(num, BYTES),
    fromBytes: (bytes2, skipValidation = true) => {
      if (allowedLengths) {
        if (!allowedLengths.includes(bytes2.length) || bytes2.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes2.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes2, isLE ? 0 : padded.length - bytes2.length);
        bytes2 = padded;
      }
      if (bytes2.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes2.length);
      let scalar = isLE ? bytesToNumberLE(bytes2) : bytesToNumberBE(bytes2);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!f.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    },
    // TODO: we don't need it here, move out to separate fn
    invertBatch: (lst) => FpInvertBatch(f, lst),
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov: (a, b, c) => c ? b : a
  });
  return Object.freeze(f);
}

// node_modules/@noble/curves/esm/abstract/curve.js
var _0n3 = BigInt(0);
var _1n3 = BigInt(1);
function negateCt(condition, item) {
  const neg = item.negate();
  return condition ? neg : item;
}
function normalizeZ(c, points) {
  const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
  return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
}
function validateW(W, bits) {
  if (!Number.isSafeInteger(W) || W <= 0 || W > bits)
    throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W);
}
function calcWOpts(W, scalarBits) {
  validateW(W, scalarBits);
  const windows = Math.ceil(scalarBits / W) + 1;
  const windowSize = 2 ** (W - 1);
  const maxNumber = 2 ** W;
  const mask = bitMask(W);
  const shiftBy = BigInt(W);
  return { windows, windowSize, mask, maxNumber, shiftBy };
}
function calcOffsets(n, window, wOpts) {
  const { windowSize, mask, maxNumber, shiftBy } = wOpts;
  let wbits = Number(n & mask);
  let nextN = n >> shiftBy;
  if (wbits > windowSize) {
    wbits -= maxNumber;
    nextN += _1n3;
  }
  const offsetStart = window * windowSize;
  const offset = offsetStart + Math.abs(wbits) - 1;
  const isZero = wbits === 0;
  const isNeg = wbits < 0;
  const isNegF = window % 2 !== 0;
  const offsetF = offsetStart;
  return { nextN, offset, isZero, isNeg, isNegF, offsetF };
}
function validateMSMPoints(points, c) {
  if (!Array.isArray(points))
    throw new Error("array expected");
  points.forEach((p, i) => {
    if (!(p instanceof c))
      throw new Error("invalid point at index " + i);
  });
}
function validateMSMScalars(scalars, field2) {
  if (!Array.isArray(scalars))
    throw new Error("array of scalars expected");
  scalars.forEach((s, i) => {
    if (!field2.isValid(s))
      throw new Error("invalid scalar at index " + i);
  });
}
var pointPrecomputes = /* @__PURE__ */ new WeakMap();
var pointWindowSizes = /* @__PURE__ */ new WeakMap();
function getW(P) {
  return pointWindowSizes.get(P) || 1;
}
function assert0(n) {
  if (n !== _0n3)
    throw new Error("invalid wNAF");
}
var wNAF = class {
  // Parametrized with a given Point class (not individual point)
  constructor(Point, bits) {
    this.BASE = Point.BASE;
    this.ZERO = Point.ZERO;
    this.Fn = Point.Fn;
    this.bits = bits;
  }
  // non-const time multiplication ladder
  _unsafeLadder(elm, n, p = this.ZERO) {
    let d = elm;
    while (n > _0n3) {
      if (n & _1n3)
        p = p.add(d);
      d = d.double();
      n >>= _1n3;
    }
    return p;
  }
  /**
   * Creates a wNAF precomputation window. Used for caching.
   * Default window size is set by `utils.precompute()` and is equal to 8.
   * Number of precomputed points depends on the curve size:
   * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
   * - 𝑊 is the window size
   * - 𝑛 is the bitlength of the curve order.
   * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
   * @param point Point instance
   * @param W window size
   * @returns precomputed point tables flattened to a single array
   */
  precomputeWindow(point, W) {
    const { windows, windowSize } = calcWOpts(W, this.bits);
    const points = [];
    let p = point;
    let base = p;
    for (let window = 0; window < windows; window++) {
      base = p;
      points.push(base);
      for (let i = 1; i < windowSize; i++) {
        base = base.add(p);
        points.push(base);
      }
      p = base.double();
    }
    return points;
  }
  /**
   * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
   * More compact implementation:
   * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
   * @returns real and fake (for const-time) points
   */
  wNAF(W, precomputes, n) {
    if (!this.Fn.isValid(n))
      throw new Error("invalid scalar");
    let p = this.ZERO;
    let f = this.BASE;
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      const { nextN, offset, isZero, isNeg, isNegF, offsetF } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        f = f.add(negateCt(isNegF, precomputes[offsetF]));
      } else {
        p = p.add(negateCt(isNeg, precomputes[offset]));
      }
    }
    assert0(n);
    return { p, f };
  }
  /**
   * Implements ec unsafe (non const-time) multiplication using precomputed tables and w-ary non-adjacent form.
   * @param acc accumulator point to add result of multiplication
   * @returns point
   */
  wNAFUnsafe(W, precomputes, n, acc = this.ZERO) {
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      if (n === _0n3)
        break;
      const { nextN, offset, isZero, isNeg } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        continue;
      } else {
        const item = precomputes[offset];
        acc = acc.add(isNeg ? item.negate() : item);
      }
    }
    assert0(n);
    return acc;
  }
  getPrecomputes(W, point, transform) {
    let comp = pointPrecomputes.get(point);
    if (!comp) {
      comp = this.precomputeWindow(point, W);
      if (W !== 1) {
        if (typeof transform === "function")
          comp = transform(comp);
        pointPrecomputes.set(point, comp);
      }
    }
    return comp;
  }
  cached(point, scalar, transform) {
    const W = getW(point);
    return this.wNAF(W, this.getPrecomputes(W, point, transform), scalar);
  }
  unsafe(point, scalar, transform, prev) {
    const W = getW(point);
    if (W === 1)
      return this._unsafeLadder(point, scalar, prev);
    return this.wNAFUnsafe(W, this.getPrecomputes(W, point, transform), scalar, prev);
  }
  // We calculate precomputes for elliptic curve point multiplication
  // using windowed method. This specifies window size and
  // stores precomputed values. Usually only base point would be precomputed.
  createCache(P, W) {
    validateW(W, this.bits);
    pointWindowSizes.set(P, W);
    pointPrecomputes.delete(P);
  }
  hasCache(elm) {
    return getW(elm) !== 1;
  }
};
function pippenger(c, fieldN, points, scalars) {
  validateMSMPoints(points, c);
  validateMSMScalars(scalars, fieldN);
  const plength = points.length;
  const slength = scalars.length;
  if (plength !== slength)
    throw new Error("arrays of points and scalars must have equal length");
  const zero = c.ZERO;
  const wbits = bitLen(BigInt(plength));
  let windowSize = 1;
  if (wbits > 12)
    windowSize = wbits - 3;
  else if (wbits > 4)
    windowSize = wbits - 2;
  else if (wbits > 0)
    windowSize = 2;
  const MASK = bitMask(windowSize);
  const buckets = new Array(Number(MASK) + 1).fill(zero);
  const lastBits = Math.floor((fieldN.BITS - 1) / windowSize) * windowSize;
  let sum = zero;
  for (let i = lastBits; i >= 0; i -= windowSize) {
    buckets.fill(zero);
    for (let j = 0; j < slength; j++) {
      const scalar = scalars[j];
      const wbits2 = Number(scalar >> BigInt(i) & MASK);
      buckets[wbits2] = buckets[wbits2].add(points[j]);
    }
    let resI = zero;
    for (let j = buckets.length - 1, sumI = zero; j > 0; j--) {
      sumI = sumI.add(buckets[j]);
      resI = resI.add(sumI);
    }
    sum = sum.add(resI);
    if (i !== 0)
      for (let j = 0; j < windowSize; j++)
        sum = sum.double();
  }
  return sum;
}
function createField(order, field2, isLE) {
  if (field2) {
    if (field2.ORDER !== order)
      throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
    validateField(field2);
    return field2;
  } else {
    return Field(order, { isLE });
  }
}
function _createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
  if (FpFnLE === void 0)
    FpFnLE = type === "edwards";
  if (!CURVE || typeof CURVE !== "object")
    throw new Error(`expected valid ${type} CURVE object`);
  for (const p of ["p", "n", "h"]) {
    const val = CURVE[p];
    if (!(typeof val === "bigint" && val > _0n3))
      throw new Error(`CURVE.${p} must be positive bigint`);
  }
  const Fp2 = createField(CURVE.p, curveOpts.Fp, FpFnLE);
  const Fn2 = createField(CURVE.n, curveOpts.Fn, FpFnLE);
  const _b = type === "weierstrass" ? "b" : "d";
  const params = ["Gx", "Gy", "a", _b];
  for (const p of params) {
    if (!Fp2.isValid(CURVE[p]))
      throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
  }
  CURVE = Object.freeze(Object.assign({}, CURVE));
  return { CURVE, Fp: Fp2, Fn: Fn2 };
}

// node_modules/@noble/curves/esm/abstract/edwards.js
var _0n4 = BigInt(0);
var _1n4 = BigInt(1);
var _2n2 = BigInt(2);
var _8n2 = BigInt(8);
function isEdValidXY(Fp2, CURVE, x, y) {
  const x2 = Fp2.sqr(x);
  const y2 = Fp2.sqr(y);
  const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
  const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
  return Fp2.eql(left, right);
}
function edwards(params, extraOpts = {}) {
  const validated = _createCurveFields("edwards", params, extraOpts, extraOpts.FpFnLE);
  const { Fp: Fp2, Fn: Fn2 } = validated;
  let CURVE = validated.CURVE;
  const { h: cofactor } = CURVE;
  _validateObject(extraOpts, {}, { uvRatio: "function" });
  const MASK = _2n2 << BigInt(Fn2.BYTES * 8) - _1n4;
  const modP = (n) => Fp2.create(n);
  const uvRatio2 = extraOpts.uvRatio || ((u, v) => {
    try {
      return { isValid: true, value: Fp2.sqrt(Fp2.div(u, v)) };
    } catch (e) {
      return { isValid: false, value: _0n4 };
    }
  });
  if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error("bad curve params: generator point");
  function acoord(title, n, banZero = false) {
    const min = banZero ? _1n4 : _0n4;
    aInRange("coordinate " + title, n, min, MASK);
    return n;
  }
  function aextpoint(other) {
    if (!(other instanceof Point))
      throw new Error("ExtendedPoint expected");
  }
  const toAffineMemo = memoized((p, iz) => {
    const { X, Y, Z } = p;
    const is0 = p.is0();
    if (iz == null)
      iz = is0 ? _8n2 : Fp2.inv(Z);
    const x = modP(X * iz);
    const y = modP(Y * iz);
    const zz = Fp2.mul(Z, iz);
    if (is0)
      return { x: _0n4, y: _1n4 };
    if (zz !== _1n4)
      throw new Error("invZ was invalid");
    return { x, y };
  });
  const assertValidMemo = memoized((p) => {
    const { a, d } = CURVE;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { X, Y, Z, T } = p;
    const X2 = modP(X * X);
    const Y2 = modP(Y * Y);
    const Z2 = modP(Z * Z);
    const Z4 = modP(Z2 * Z2);
    const aX2 = modP(X2 * a);
    const left = modP(Z2 * modP(aX2 + Y2));
    const right = modP(Z4 + modP(d * modP(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = modP(X * Y);
    const ZT = modP(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return true;
  });
  class Point {
    constructor(X, Y, Z, T) {
      this.X = acoord("x", X);
      this.Y = acoord("y", Y);
      this.Z = acoord("z", Z, true);
      this.T = acoord("t", T);
      Object.freeze(this);
    }
    static CURVE() {
      return CURVE;
    }
    static fromAffine(p) {
      if (p instanceof Point)
        throw new Error("extended point not allowed");
      const { x, y } = p || {};
      acoord("x", x);
      acoord("y", y);
      return new Point(x, y, _1n4, modP(x * y));
    }
    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes2, zip215 = false) {
      const len = Fp2.BYTES;
      const { a, d } = CURVE;
      bytes2 = copyBytes(_abytes2(bytes2, len, "point"));
      _abool2(zip215, "zip215");
      const normed = copyBytes(bytes2);
      const lastByte = bytes2[len - 1];
      normed[len - 1] = lastByte & ~128;
      const y = bytesToNumberLE(normed);
      const max = zip215 ? MASK : Fp2.ORDER;
      aInRange("point.y", y, _0n4, max);
      const y2 = modP(y * y);
      const u = modP(y2 - _1n4);
      const v = modP(d * y2 - a);
      let { isValid, value: x } = uvRatio2(u, v);
      if (!isValid)
        throw new Error("bad point: invalid y coordinate");
      const isXOdd = (x & _1n4) === _1n4;
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && x === _0n4 && isLastByteOdd)
        throw new Error("bad point: x=0 and x_0=1");
      if (isLastByteOdd !== isXOdd)
        x = modP(-x);
      return Point.fromAffine({ x, y });
    }
    static fromHex(bytes2, zip215 = false) {
      return Point.fromBytes(ensureBytes("point", bytes2), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(windowSize = 8, isLazy = true) {
      wnaf.createCache(this, windowSize);
      if (!isLazy)
        this.multiply(_2n2);
      return this;
    }
    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity() {
      assertValidMemo(this);
    }
    // Compare one point to another.
    equals(other) {
      aextpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = modP(X1 * Z2);
      const X2Z1 = modP(X2 * Z1);
      const Y1Z2 = modP(Y1 * Z2);
      const Y2Z1 = modP(Y2 * Z1);
      return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
    }
    is0() {
      return this.equals(Point.ZERO);
    }
    negate() {
      return new Point(modP(-this.X), this.Y, this.Z, modP(-this.T));
    }
    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double() {
      const { a } = CURVE;
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const A = modP(X1 * X1);
      const B = modP(Y1 * Y1);
      const C = modP(_2n2 * modP(Z1 * Z1));
      const D = modP(a * A);
      const x1y1 = X1 + Y1;
      const E = modP(modP(x1y1 * x1y1) - A - B);
      const G = D + B;
      const F = G - C;
      const H = D - B;
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point(X3, Y3, Z3, T3);
    }
    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 9M + 1*a + 1*d + 7add.
    add(other) {
      aextpoint(other);
      const { a, d } = CURVE;
      const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
      const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
      const A = modP(X1 * X2);
      const B = modP(Y1 * Y2);
      const C = modP(T1 * d * T2);
      const D = modP(Z1 * Z2);
      const E = modP((X1 + Y1) * (X2 + Y2) - A - B);
      const F = D - C;
      const G = D + C;
      const H = modP(B - a * A);
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point(X3, Y3, Z3, T3);
    }
    subtract(other) {
      return this.add(other.negate());
    }
    // Constant-time multiplication.
    multiply(scalar) {
      if (!Fn2.isValidNot0(scalar))
        throw new Error("invalid scalar: expected 1 <= sc < curve.n");
      const { p, f } = wnaf.cached(this, scalar, (p2) => normalizeZ(Point, p2));
      return normalizeZ(Point, [p, f])[0];
    }
    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Does NOT allow scalars higher than CURVE.n.
    // Accepts optional accumulator to merge with multiply (important for sparse scalars)
    multiplyUnsafe(scalar, acc = Point.ZERO) {
      if (!Fn2.isValid(scalar))
        throw new Error("invalid scalar: expected 0 <= sc < curve.n");
      if (scalar === _0n4)
        return Point.ZERO;
      if (this.is0() || scalar === _1n4)
        return this;
      return wnaf.unsafe(this, scalar, (p) => normalizeZ(Point, p), acc);
    }
    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Multiplies point by cofactor and checks if the result is 0.
    isSmallOrder() {
      return this.multiplyUnsafe(cofactor).is0();
    }
    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree() {
      return wnaf.unsafe(this, CURVE.n).is0();
    }
    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ) {
      return toAffineMemo(this, invertedZ);
    }
    clearCofactor() {
      if (cofactor === _1n4)
        return this;
      return this.multiplyUnsafe(cofactor);
    }
    toBytes() {
      const { x, y } = this.toAffine();
      const bytes2 = Fp2.toBytes(y);
      bytes2[bytes2.length - 1] |= x & _1n4 ? 128 : 0;
      return bytes2;
    }
    toHex() {
      return bytesToHex(this.toBytes());
    }
    toString() {
      return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
    }
    // TODO: remove
    get ex() {
      return this.X;
    }
    get ey() {
      return this.Y;
    }
    get ez() {
      return this.Z;
    }
    get et() {
      return this.T;
    }
    static normalizeZ(points) {
      return normalizeZ(Point, points);
    }
    static msm(points, scalars) {
      return pippenger(Point, Fn2, points, scalars);
    }
    _setWindowSize(windowSize) {
      this.precompute(windowSize);
    }
    toRawBytes() {
      return this.toBytes();
    }
  }
  Point.BASE = new Point(CURVE.Gx, CURVE.Gy, _1n4, modP(CURVE.Gx * CURVE.Gy));
  Point.ZERO = new Point(_0n4, _1n4, _1n4, _0n4);
  Point.Fp = Fp2;
  Point.Fn = Fn2;
  const wnaf = new wNAF(Point, Fn2.BITS);
  Point.BASE.precompute(8);
  return Point;
}
var PrimeEdwardsPoint = class {
  constructor(ep) {
    this.ep = ep;
  }
  // Static methods that must be implemented by subclasses
  static fromBytes(_bytes) {
    notImplemented();
  }
  static fromHex(_hex) {
    notImplemented();
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  // Common implementations
  clearCofactor() {
    return this;
  }
  assertValidity() {
    this.ep.assertValidity();
  }
  toAffine(invertedZ) {
    return this.ep.toAffine(invertedZ);
  }
  toHex() {
    return bytesToHex(this.toBytes());
  }
  toString() {
    return this.toHex();
  }
  isTorsionFree() {
    return true;
  }
  isSmallOrder() {
    return false;
  }
  add(other) {
    this.assertSame(other);
    return this.init(this.ep.add(other.ep));
  }
  subtract(other) {
    this.assertSame(other);
    return this.init(this.ep.subtract(other.ep));
  }
  multiply(scalar) {
    return this.init(this.ep.multiply(scalar));
  }
  multiplyUnsafe(scalar) {
    return this.init(this.ep.multiplyUnsafe(scalar));
  }
  double() {
    return this.init(this.ep.double());
  }
  negate() {
    return this.init(this.ep.negate());
  }
  precompute(windowSize, isLazy) {
    return this.init(this.ep.precompute(windowSize, isLazy));
  }
  /** @deprecated use `toBytes` */
  toRawBytes() {
    return this.toBytes();
  }
};
function eddsa(Point, cHash, eddsaOpts = {}) {
  if (typeof cHash !== "function")
    throw new Error('"hash" function param is required');
  _validateObject(eddsaOpts, {}, {
    adjustScalarBytes: "function",
    randomBytes: "function",
    domain: "function",
    prehash: "function",
    mapToCurve: "function"
  });
  const { prehash } = eddsaOpts;
  const { BASE, Fp: Fp2, Fn: Fn2 } = Point;
  const randomBytes2 = eddsaOpts.randomBytes || randomBytes;
  const adjustScalarBytes2 = eddsaOpts.adjustScalarBytes || ((bytes2) => bytes2);
  const domain = eddsaOpts.domain || ((data, ctx, phflag) => {
    _abool2(phflag, "phflag");
    if (ctx.length || phflag)
      throw new Error("Contexts/pre-hash are not supported");
    return data;
  });
  function modN_LE(hash2) {
    return Fn2.create(bytesToNumberLE(hash2));
  }
  function getPrivateScalar(key) {
    const len = lengths.secretKey;
    key = ensureBytes("private key", key, len);
    const hashed = ensureBytes("hashed private key", cHash(key), 2 * len);
    const head = adjustScalarBytes2(hashed.slice(0, len));
    const prefix = hashed.slice(len, 2 * len);
    const scalar = modN_LE(head);
    return { head, prefix, scalar };
  }
  function getExtendedPublicKey(secretKey) {
    const { head, prefix, scalar } = getPrivateScalar(secretKey);
    const point = BASE.multiply(scalar);
    const pointBytes = point.toBytes();
    return { head, prefix, scalar, point, pointBytes };
  }
  function getPublicKey(secretKey) {
    return getExtendedPublicKey(secretKey).pointBytes;
  }
  function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
    const msg = concatBytes(...msgs);
    return modN_LE(cHash(domain(msg, ensureBytes("context", context), !!prehash)));
  }
  function sign(msg, secretKey, options = {}) {
    msg = ensureBytes("message", msg);
    if (prehash)
      msg = prehash(msg);
    const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
    const r = hashDomainToScalar(options.context, prefix, msg);
    const R = BASE.multiply(r).toBytes();
    const k = hashDomainToScalar(options.context, R, pointBytes, msg);
    const s = Fn2.create(r + k * scalar);
    if (!Fn2.isValid(s))
      throw new Error("sign failed: invalid s");
    const rs = concatBytes(R, Fn2.toBytes(s));
    return _abytes2(rs, lengths.signature, "result");
  }
  const verifyOpts = { zip215: true };
  function verify(sig, msg, publicKey, options = verifyOpts) {
    const { context, zip215 } = options;
    const len = lengths.signature;
    sig = ensureBytes("signature", sig, len);
    msg = ensureBytes("message", msg);
    publicKey = ensureBytes("publicKey", publicKey, lengths.publicKey);
    if (zip215 !== void 0)
      _abool2(zip215, "zip215");
    if (prehash)
      msg = prehash(msg);
    const mid = len / 2;
    const r = sig.subarray(0, mid);
    const s = bytesToNumberLE(sig.subarray(mid, len));
    let A, R, SB;
    try {
      A = Point.fromBytes(publicKey, zip215);
      R = Point.fromBytes(r, zip215);
      SB = BASE.multiplyUnsafe(s);
    } catch (error) {
      return false;
    }
    if (!zip215 && A.isSmallOrder())
      return false;
    const k = hashDomainToScalar(context, R.toBytes(), A.toBytes(), msg);
    const RkA = R.add(A.multiplyUnsafe(k));
    return RkA.subtract(SB).clearCofactor().is0();
  }
  const _size = Fp2.BYTES;
  const lengths = {
    secretKey: _size,
    publicKey: _size,
    signature: 2 * _size,
    seed: _size
  };
  function randomSecretKey(seed = randomBytes2(lengths.seed)) {
    return _abytes2(seed, lengths.seed, "seed");
  }
  function keygen(seed) {
    const secretKey = utils.randomSecretKey(seed);
    return { secretKey, publicKey: getPublicKey(secretKey) };
  }
  function isValidSecretKey(key) {
    return isBytes(key) && key.length === Fn2.BYTES;
  }
  function isValidPublicKey(key, zip215) {
    try {
      return !!Point.fromBytes(key, zip215);
    } catch (error) {
      return false;
    }
  }
  const utils = {
    getExtendedPublicKey,
    randomSecretKey,
    isValidSecretKey,
    isValidPublicKey,
    /**
     * Converts ed public key to x public key. Uses formula:
     * - ed25519:
     *   - `(u, v) = ((1+y)/(1-y), sqrt(-486664)*u/x)`
     *   - `(x, y) = (sqrt(-486664)*u/v, (u-1)/(u+1))`
     * - ed448:
     *   - `(u, v) = ((y-1)/(y+1), sqrt(156324)*u/x)`
     *   - `(x, y) = (sqrt(156324)*u/v, (1+u)/(1-u))`
     */
    toMontgomery(publicKey) {
      const { y } = Point.fromBytes(publicKey);
      const size = lengths.publicKey;
      const is25519 = size === 32;
      if (!is25519 && size !== 57)
        throw new Error("only defined for 25519 and 448");
      const u = is25519 ? Fp2.div(_1n4 + y, _1n4 - y) : Fp2.div(y - _1n4, y + _1n4);
      return Fp2.toBytes(u);
    },
    toMontgomerySecret(secretKey) {
      const size = lengths.secretKey;
      _abytes2(secretKey, size);
      const hashed = cHash(secretKey.subarray(0, size));
      return adjustScalarBytes2(hashed).subarray(0, size);
    },
    /** @deprecated */
    randomPrivateKey: randomSecretKey,
    /** @deprecated */
    precompute(windowSize = 8, point = Point.BASE) {
      return point.precompute(windowSize, false);
    }
  };
  return Object.freeze({
    keygen,
    getPublicKey,
    sign,
    verify,
    utils,
    Point,
    lengths
  });
}
function _eddsa_legacy_opts_to_new(c) {
  const CURVE = {
    a: c.a,
    d: c.d,
    p: c.Fp.ORDER,
    n: c.n,
    h: c.h,
    Gx: c.Gx,
    Gy: c.Gy
  };
  const Fp2 = c.Fp;
  const Fn2 = Field(CURVE.n, c.nBitLength, true);
  const curveOpts = { Fp: Fp2, Fn: Fn2, uvRatio: c.uvRatio };
  const eddsaOpts = {
    randomBytes: c.randomBytes,
    adjustScalarBytes: c.adjustScalarBytes,
    domain: c.domain,
    prehash: c.prehash,
    mapToCurve: c.mapToCurve
  };
  return { CURVE, curveOpts, hash: c.hash, eddsaOpts };
}
function _eddsa_new_output_to_legacy(c, eddsa2) {
  const Point = eddsa2.Point;
  const legacy = Object.assign({}, eddsa2, {
    ExtendedPoint: Point,
    CURVE: c,
    nBitLength: Point.Fn.BITS,
    nByteLength: Point.Fn.BYTES
  });
  return legacy;
}
function twistedEdwards(c) {
  const { CURVE, curveOpts, hash: hash2, eddsaOpts } = _eddsa_legacy_opts_to_new(c);
  const Point = edwards(CURVE, curveOpts);
  const EDDSA = eddsa(Point, hash2, eddsaOpts);
  return _eddsa_new_output_to_legacy(c, EDDSA);
}

// node_modules/@noble/curves/esm/abstract/montgomery.js
var _0n5 = BigInt(0);
var _1n5 = BigInt(1);
var _2n3 = BigInt(2);
function validateOpts(curve) {
  _validateObject(curve, {
    adjustScalarBytes: "function",
    powPminus2: "function"
  });
  return Object.freeze({ ...curve });
}
function montgomery(curveDef) {
  const CURVE = validateOpts(curveDef);
  const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
  const is25519 = type === "x25519";
  if (!is25519 && type !== "x448")
    throw new Error("invalid type");
  const randomBytes_ = rand || randomBytes;
  const montgomeryBits = is25519 ? 255 : 448;
  const fieldLen = is25519 ? 32 : 56;
  const Gu = is25519 ? BigInt(9) : BigInt(5);
  const a24 = is25519 ? BigInt(121665) : BigInt(39081);
  const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
  const maxAdded = is25519 ? BigInt(8) * _2n3 ** BigInt(251) - _1n5 : BigInt(4) * _2n3 ** BigInt(445) - _1n5;
  const maxScalar = minScalar + maxAdded + _1n5;
  const modP = (n) => mod(n, P);
  const GuBytes = encodeU(Gu);
  function encodeU(u) {
    return numberToBytesLE(modP(u), fieldLen);
  }
  function decodeU(u) {
    const _u = ensureBytes("u coordinate", u, fieldLen);
    if (is25519)
      _u[31] &= 127;
    return modP(bytesToNumberLE(_u));
  }
  function decodeScalar(scalar) {
    return bytesToNumberLE(adjustScalarBytes2(ensureBytes("scalar", scalar, fieldLen)));
  }
  function scalarMult(scalar, u) {
    const pu = montgomeryLadder(decodeU(u), decodeScalar(scalar));
    if (pu === _0n5)
      throw new Error("invalid private or public key received");
    return encodeU(pu);
  }
  function scalarMultBase(scalar) {
    return scalarMult(scalar, GuBytes);
  }
  function cswap(swap, x_2, x_3) {
    const dummy = modP(swap * (x_2 - x_3));
    x_2 = modP(x_2 - dummy);
    x_3 = modP(x_3 + dummy);
    return { x_2, x_3 };
  }
  function montgomeryLadder(u, scalar) {
    aInRange("u", u, _0n5, P);
    aInRange("scalar", scalar, minScalar, maxScalar);
    const k = scalar;
    const x_1 = u;
    let x_2 = _1n5;
    let z_2 = _0n5;
    let x_3 = u;
    let z_3 = _1n5;
    let swap = _0n5;
    for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
      const k_t = k >> t & _1n5;
      swap ^= k_t;
      ({ x_2, x_3 } = cswap(swap, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
      swap = k_t;
      const A = x_2 + z_2;
      const AA = modP(A * A);
      const B = x_2 - z_2;
      const BB = modP(B * B);
      const E = AA - BB;
      const C = x_3 + z_3;
      const D = x_3 - z_3;
      const DA = modP(D * A);
      const CB = modP(C * B);
      const dacb = DA + CB;
      const da_cb = DA - CB;
      x_3 = modP(dacb * dacb);
      z_3 = modP(x_1 * modP(da_cb * da_cb));
      x_2 = modP(AA * BB);
      z_2 = modP(E * (AA + modP(a24 * E)));
    }
    ({ x_2, x_3 } = cswap(swap, x_2, x_3));
    ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
    const z2 = powPminus2(z_2);
    return modP(x_2 * z2);
  }
  const lengths = {
    secretKey: fieldLen,
    publicKey: fieldLen,
    seed: fieldLen
  };
  const randomSecretKey = (seed = randomBytes_(fieldLen)) => {
    abytes(seed, lengths.seed);
    return seed;
  };
  function keygen(seed) {
    const secretKey = randomSecretKey(seed);
    return { secretKey, publicKey: scalarMultBase(secretKey) };
  }
  const utils = {
    randomSecretKey,
    randomPrivateKey: randomSecretKey
  };
  return {
    keygen,
    getSharedSecret: (secretKey, publicKey) => scalarMult(secretKey, publicKey),
    getPublicKey: (secretKey) => scalarMultBase(secretKey),
    scalarMult,
    scalarMultBase,
    utils,
    GuBytes: GuBytes.slice(),
    lengths
  };
}

// node_modules/@noble/curves/esm/ed25519.js
var _0n6 = /* @__PURE__ */ BigInt(0);
var _1n6 = BigInt(1);
var _2n4 = BigInt(2);
var _3n2 = BigInt(3);
var _5n2 = BigInt(5);
var _8n3 = BigInt(8);
var ed25519_CURVE_p = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
var ed25519_CURVE = /* @__PURE__ */ (() => ({
  p: ed25519_CURVE_p,
  n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
  h: _8n3,
  a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
  d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
  Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
}))();
function ed25519_pow_2_252_3(x) {
  const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const P = ed25519_CURVE_p;
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, _2n4, P) * b2 % P;
  const b5 = pow2(b4, _1n6, P) * x % P;
  const b10 = pow2(b5, _5n2, P) * b5 % P;
  const b20 = pow2(b10, _10n, P) * b10 % P;
  const b40 = pow2(b20, _20n, P) * b20 % P;
  const b80 = pow2(b40, _40n, P) * b40 % P;
  const b160 = pow2(b80, _80n, P) * b80 % P;
  const b240 = pow2(b160, _80n, P) * b80 % P;
  const b250 = pow2(b240, _10n, P) * b10 % P;
  const pow_p_5_8 = pow2(b250, _2n4, P) * x % P;
  return { pow_p_5_8, b2 };
}
function adjustScalarBytes(bytes2) {
  bytes2[0] &= 248;
  bytes2[31] &= 127;
  bytes2[31] |= 64;
  return bytes2;
}
var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
function uvRatio(u, v) {
  const P = ed25519_CURVE_p;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if (isNegativeLE(x, P))
    x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}
var Fp = /* @__PURE__ */ (() => Field(ed25519_CURVE.p, { isLE: true }))();
var Fn = /* @__PURE__ */ (() => Field(ed25519_CURVE.n, { isLE: true }))();
var ed25519Defaults = /* @__PURE__ */ (() => ({
  ...ed25519_CURVE,
  Fp,
  hash: sha512,
  adjustScalarBytes,
  // dom2
  // Ratio of u to v. Allows us to combine inversion and square root. Uses algo from RFC8032 5.1.3.
  // Constant-time, u/√v
  uvRatio
}))();
var ed25519 = /* @__PURE__ */ (() => twistedEdwards(ed25519Defaults))();
var x25519 = /* @__PURE__ */ (() => {
  const P = Fp.ORDER;
  return montgomery({
    P,
    type: "x25519",
    powPminus2: (x) => {
      const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
      return mod(pow2(pow_p_5_8, _3n2, P) * b2, P);
    },
    adjustScalarBytes
  });
})();
var SQRT_M1 = ED25519_SQRT_M1;
var SQRT_AD_MINUS_ONE = /* @__PURE__ */ BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
var INVSQRT_A_MINUS_D = /* @__PURE__ */ BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
var ONE_MINUS_D_SQ = /* @__PURE__ */ BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
var D_MINUS_ONE_SQ = /* @__PURE__ */ BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
var invertSqrt = (number) => uvRatio(_1n6, number);
var MAX_255B = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var bytes255ToNumberLE = (bytes2) => ed25519.Point.Fp.create(bytesToNumberLE(bytes2) & MAX_255B);
function calcElligatorRistrettoMap(r0) {
  const { d } = ed25519_CURVE;
  const P = ed25519_CURVE_p;
  const mod2 = (n) => Fp.create(n);
  const r = mod2(SQRT_M1 * r0 * r0);
  const Ns = mod2((r + _1n6) * ONE_MINUS_D_SQ);
  let c = BigInt(-1);
  const D = mod2((c - d * r) * mod2(r + d));
  let { isValid: Ns_D_is_sq, value: s } = uvRatio(Ns, D);
  let s_ = mod2(s * r0);
  if (!isNegativeLE(s_, P))
    s_ = mod2(-s_);
  if (!Ns_D_is_sq)
    s = s_;
  if (!Ns_D_is_sq)
    c = r;
  const Nt = mod2(c * (r - _1n6) * D_MINUS_ONE_SQ - D);
  const s2 = s * s;
  const W0 = mod2((s + s) * D);
  const W1 = mod2(Nt * SQRT_AD_MINUS_ONE);
  const W2 = mod2(_1n6 - s2);
  const W3 = mod2(_1n6 + s2);
  return new ed25519.Point(mod2(W0 * W3), mod2(W2 * W1), mod2(W1 * W3), mod2(W0 * W2));
}
function ristretto255_map(bytes2) {
  abytes(bytes2, 64);
  const r1 = bytes255ToNumberLE(bytes2.subarray(0, 32));
  const R1 = calcElligatorRistrettoMap(r1);
  const r2 = bytes255ToNumberLE(bytes2.subarray(32, 64));
  const R2 = calcElligatorRistrettoMap(r2);
  return new _RistrettoPoint(R1.add(R2));
}
var _RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
  constructor(ep) {
    super(ep);
  }
  static fromAffine(ap) {
    return new __RistrettoPoint(ed25519.Point.fromAffine(ap));
  }
  assertSame(other) {
    if (!(other instanceof __RistrettoPoint))
      throw new Error("RistrettoPoint expected");
  }
  init(ep) {
    return new __RistrettoPoint(ep);
  }
  /** @deprecated use `import { ristretto255_hasher } from '@noble/curves/ed25519.js';` */
  static hashToCurve(hex) {
    return ristretto255_map(ensureBytes("ristrettoHash", hex, 64));
  }
  static fromBytes(bytes2) {
    abytes(bytes2, 32);
    const { a, d } = ed25519_CURVE;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const s = bytes255ToNumberLE(bytes2);
    if (!equalBytes(Fp.toBytes(s), bytes2) || isNegativeLE(s, P))
      throw new Error("invalid ristretto255 encoding 1");
    const s2 = mod2(s * s);
    const u1 = mod2(_1n6 + a * s2);
    const u2 = mod2(_1n6 - a * s2);
    const u1_2 = mod2(u1 * u1);
    const u2_2 = mod2(u2 * u2);
    const v = mod2(a * d * u1_2 - u2_2);
    const { isValid, value: I } = invertSqrt(mod2(v * u2_2));
    const Dx = mod2(I * u2);
    const Dy = mod2(I * Dx * v);
    let x = mod2((s + s) * Dx);
    if (isNegativeLE(x, P))
      x = mod2(-x);
    const y = mod2(u1 * Dy);
    const t = mod2(x * y);
    if (!isValid || isNegativeLE(t, P) || y === _0n6)
      throw new Error("invalid ristretto255 encoding 2");
    return new __RistrettoPoint(new ed25519.Point(x, y, _1n6, t));
  }
  /**
   * Converts ristretto-encoded string to ristretto point.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-decode).
   * @param hex Ristretto-encoded 32 bytes. Not every 32-byte string is valid ristretto encoding
   */
  static fromHex(hex) {
    return __RistrettoPoint.fromBytes(ensureBytes("ristrettoHex", hex, 32));
  }
  static msm(points, scalars) {
    return pippenger(__RistrettoPoint, ed25519.Point.Fn, points, scalars);
  }
  /**
   * Encodes ristretto point to Uint8Array.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-encode).
   */
  toBytes() {
    let { X, Y, Z, T } = this.ep;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const u1 = mod2(mod2(Z + Y) * mod2(Z - Y));
    const u2 = mod2(X * Y);
    const u2sq = mod2(u2 * u2);
    const { value: invsqrt } = invertSqrt(mod2(u1 * u2sq));
    const D1 = mod2(invsqrt * u1);
    const D2 = mod2(invsqrt * u2);
    const zInv = mod2(D1 * D2 * T);
    let D;
    if (isNegativeLE(T * zInv, P)) {
      let _x = mod2(Y * SQRT_M1);
      let _y = mod2(X * SQRT_M1);
      X = _x;
      Y = _y;
      D = mod2(D1 * INVSQRT_A_MINUS_D);
    } else {
      D = D2;
    }
    if (isNegativeLE(X * zInv, P))
      Y = mod2(-Y);
    let s = mod2((Z - Y) * D);
    if (isNegativeLE(s, P))
      s = mod2(-s);
    return Fp.toBytes(s);
  }
  /**
   * Compares two Ristretto points.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-equals).
   */
  equals(other) {
    this.assertSame(other);
    const { X: X1, Y: Y1 } = this.ep;
    const { X: X2, Y: Y2 } = other.ep;
    const mod2 = (n) => Fp.create(n);
    const one = mod2(X1 * Y2) === mod2(Y1 * X2);
    const two = mod2(Y1 * Y2) === mod2(X1 * X2);
    return one || two;
  }
  is0() {
    return this.equals(__RistrettoPoint.ZERO);
  }
};
_RistrettoPoint.BASE = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.BASE))();
_RistrettoPoint.ZERO = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.ZERO))();
_RistrettoPoint.Fp = /* @__PURE__ */ (() => Fp)();
_RistrettoPoint.Fn = /* @__PURE__ */ (() => Fn)();

// src/protected-entry.js
var enc3 = new TextEncoder();
var INFO = "qvault-protected-entry-v1";
var VERSION2 = 1;
var MAX3 = 4096;
var NO_OPEN3 = "This protected password could not be opened.";
async function hkdf(secret, salt, info, length = 32) {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc3.encode(info) }, material, length * 8));
}
async function protectedKeys(record, secret) {
  const raw = await profileKeyBytes(record, secret);
  try {
    const privateKey = await hkdf(raw, enc3.encode(record.profileId), INFO);
    return { publicKey: x25519.getPublicKey(privateKey), privateKey };
  } finally {
    raw.fill(0);
  }
}
var sealKey = async (shared, ephemeral, publicKey, usage) => {
  const salt = new Uint8Array(64);
  salt.set(ephemeral);
  salt.set(publicKey, 32);
  const bits = await hkdf(shared, salt, INFO + "/seal");
  try {
    return await crypto.subtle.importKey("raw", bits, "AES-GCM", false, [usage]);
  } finally {
    bits.fill(0);
    shared.fill(0);
  }
};
async function sealPassword(publicKey, password, entryId) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw Error("Protected entries are not available until the vault is unlocked again.");
  if (typeof password !== "string" || !password || password.length > MAX3) throw Error("A protected entry needs a password");
  const secret = x25519.utils.randomPrivateKey(), ephemeral = x25519.getPublicKey(secret), nonce = crypto.getRandomValues(new Uint8Array(12)), plain2 = enc3.encode(password);
  try {
    const key = await sealKey(x25519.getSharedSecret(secret, publicKey), ephemeral, publicKey, "encrypt"), sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc3.encode(INFO + "|" + entryId) }, key, plain2));
    const out = new Uint8Array(1 + 32 + 12 + sealed.length);
    out[0] = VERSION2;
    out.set(ephemeral, 1);
    out.set(nonce, 33);
    out.set(sealed, 45);
    return toBase64(out);
  } finally {
    secret.fill(0);
    plain2.fill(0);
  }
}
async function openPassword(keys, sealed, entryId) {
  let blob;
  try {
    blob = fromBase64(sealed, MAX3 * 4 + 64);
  } catch {
    throw Error(NO_OPEN3);
  }
  if (blob.length < 1 + 32 + 12 + 17 || blob[0] !== VERSION2) throw Error(NO_OPEN3);
  const ephemeral = blob.subarray(1, 33);
  let plain2;
  try {
    const key = await sealKey(x25519.getSharedSecret(keys.privateKey, ephemeral), ephemeral, keys.publicKey, "decrypt");
    plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(33, 45), additionalData: enc3.encode(INFO + "|" + entryId) }, key, blob.subarray(45)));
    return new TextDecoder().decode(plain2);
  } catch {
    throw Error(NO_OPEN3);
  } finally {
    plain2?.fill(0);
  }
}

// src/vault-runtime.js
var extras = (e) => ({ ...e?.note ? { note: e.note } : {}, ...e?.totp ? { totp: e.totp } : {} });
var BrowserParticipant = class {
  constructor() {
    this.worker = new Worker(new URL("./engine.js", import.meta.url), { type: "module" });
    this.pending = /* @__PURE__ */ new Map();
    this.next = 1;
    this.closed = false;
    this.worker.onmessage = ({ data: r }) => {
      if (r?.event) {
        try {
          this.onEvent?.(r);
        } catch {
        }
        return;
      }
      const p = this.pending.get(r.id);
      if (!p) return;
      this.pending.delete(r.id);
      clearTimeout(p.timer);
      r.error ? p.reject(Error(r.error)) : p.resolve(r.data);
    };
    this.worker.onerror = () => this.stop();
  }
  call(action, args = {}, timeout = 9e4) {
    return new Promise((resolve, reject) => {
      if (this.closed) return reject(Error("Vault locked"));
      const id = this.next++, timer = setTimeout(() => {
        this.pending.delete(id);
        reject(Error("Service request timed out"));
      }, timeout);
      this.pending.set(id, { resolve, reject, timer });
      this.worker.postMessage({ id, action, ...args });
    });
  }
  stop() {
    this.closed = true;
    this.worker.terminate();
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(Error("Vault locked"));
    }
    this.pending.clear();
  }
};
function sameOrigin(entry, origin) {
  try {
    return new URL(entry.url).origin === origin && new URL(origin).protocol === "https:";
  } catch {
    return false;
  }
}
var VaultRuntime = class {
  constructor({ store = new ProfileStore(), lease = acquireProfileLease, makePeer = () => new BrowserParticipant(), load = loadCloudVault, save = saveCloudVault, makeTransport = (o) => new SyncTransport(o), makeSync = (o) => new SyncSession(o), now = () => Date.now(), idleMs = 3e5, syncIntervalMs = 2e4, notifications = null, onChange = null, onState = null, onCopied = null } = {}) {
    Object.assign(this, { store, lease, makePeer, load, save, makeTransport, makeSync, now, idleMs, syncIntervalMs, notifications, onChange, onState, onCopied });
    this.reported = false;
    this.peers = [];
    this.entries = [];
    this.epoch = 0;
    this.busy = false;
    this.handle = null;
    this.release = null;
    this.abort = new AbortController();
    this.deadline = 0;
    this.syncState = "locked";
    this.lastSync = 0;
  }
  expire() {
    if (this.handle && this.now() >= this.deadline) this.lock();
  }
  touch() {
    this.deadline = this.now() + this.idleMs;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.expire(), this.idleMs);
  }
  lock() {
    this.epoch++;
    this.listening = false;
    this.channel = null;
    this.abort.abort();
    this.abort = new AbortController();
    for (const p of this.peers) p.stop();
    this.peers = [];
    this.apiPeer?.stop();
    this.apiPeer = null;
    this.sync?.close();
    this.sync = null;
    this.entries = [];
    this.sealKey = null;
    this.handle = null;
    this.payload = null;
    this.revision = null;
    this.busy = false;
    this.syncJob = null;
    this.syncState = "locked";
    clearInterval(this.poller);
    clearTimeout(this.timer);
    this.release?.();
    this.release = null;
    this.report(false);
    return { unlocked: false };
  }
  report(unlocked) {
    if (unlocked === this.reported) return;
    this.reported = unlocked;
    try {
      this.onState?.(unlocked);
    } catch {
    }
  }
  check(epoch) {
    if (epoch !== this.epoch) throw Error("Vault locked");
  }
  // Changing which profile this browser works with: the open vault is locked first, and the exclusive session keeps Setup, restore and an unlock elsewhere out while it happens.
  async withProfiles(fn) {
    this.lock();
    let release = null, refused = null;
    for (let attempt = 0; attempt < 20 && !release; attempt++) {
      try {
        release = await this.lease();
      } catch (e) {
        refused = e;
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    if (!release) throw refused;
    try {
      await fn();
    } finally {
      release();
    }
    return this.status();
  }
  async status() {
    const record = await this.store.read(), saved = !!record;
    this.expire();
    const listed = await this.store.listProfiles?.();
    return { unlocked: !!this.handle, saved, ...listed ? { profile: (({ id, name }) => ({ id, name }))(listed.profiles.find((p) => p.id === listed.active)), profiles: listed.profiles } : {}, confirmReveal: await this.store.readConfirmReveal?.() ?? true, clipboardClear: await this.store.readClipboardClear?.() ?? true, generator: await this.store.readGenerator?.() ?? { ...GENERATOR_DEFAULT }, lockMinutes: await this.store.readLockMinutes?.() ?? Math.round(this.idleMs / 6e4), auth: "passkey", busy: this.busy && !this.syncJob, syncing: !!this.syncJob, syncState: this.syncState, lastSync: this.lastSync, revision: this.sync?.head?.state.revision ?? this.sync?.payload?.vault?.object ?? null, pending: !!this.sync?.payload?.sync?.pending, conflicts: this.sync?.conflicts?.length || 0, mode: this.sync?.mode || "shared-sync" };
  }
  async mpc(payload, fn, signal, epoch) {
    if (payload.topology === "hosted" || payload.topology === "local") {
      this.check(epoch);
      return fn(this.apiPeer, AbortSignal.any([signal, this.abort.signal]));
    }
    const api = this.apiPeer;
    const active = [];
    try {
      const baseline = await api.call("pending-tasks", { sidecarIds: payload.participants.map((p) => p.sidecarId) }, 3e4);
      this.check(epoch);
      await Promise.all(payload.participants.map(async (state) => {
        const p = this.makePeer();
        this.peers.push(p);
        active.push(p);
        const r = await p.call("start", { credentials: payload.credentials, restore: state, syncSession: true, ignoreTaskIds: baseline.ids, preparationBackend: "rust" });
        this.check(epoch);
        if (r.sidecarId !== state.sidecarId) throw Error("Restored participant changed identity");
      }));
      this.check(epoch);
      return await fn(api, AbortSignal.any([signal, this.abort.signal]));
    } finally {
      for (const p of active) p.stop();
      this.peers = this.peers.filter((p) => !active.includes(p));
    }
  }
  async unlock(secret) {
    if (this.handle) {
      this.touch();
      return { unlocked: true };
    }
    const epoch = this.epoch;
    try {
      const release = await this.lease();
      if (epoch !== this.epoch) {
        release();
        throw Error("Vault locked");
      }
      this.release = release;
      const record = await this.store.read();
      this.check(epoch);
      if (!record) throw Error("No protected profile. Open setup to create and save one.");
      const opened = await openProfile(record, secret);
      this.check(epoch);
      const payload = validateProfilePayload(opened.payload);
      try {
        const pair = await protectedKeys(record, secret);
        pair.privateKey.fill(0);
        this.sealKey = pair.publicKey;
      } catch {
        this.sealKey = null;
      }
      this.check(epoch);
      if (payload.topology === "local") this.apiPeer = new LocalKeyPeer();
      else {
        this.apiPeer = this.makePeer();
        await this.apiPeer.call("observe-start", { credentials: payload.credentials, keyId: payload.keyId }, 15e3);
        this.check(epoch);
        const ready = await this.apiPeer.call("ready", { keyId: payload.keyId, sidecarId: payload.participants[0].sidecarId }, 3e4);
        this.check(epoch);
        if (!ready.ready) throw Error("Saved QKMS key is not ready");
      }
      if (payload.topology === "hosted") {
        const saved = payload.participants[0], baseline = await this.apiPeer.call("pending-tasks", { sidecarIds: [saved.sidecarId] }, 3e4);
        this.check(epoch);
        if (!Array.isArray(baseline?.ids)) throw Error("Could not list pending key tasks");
        const local = this.makePeer();
        this.peers.push(local);
        const started = await local.call("start", { credentials: payload.credentials, restore: saved, hosted: true, syncSession: true, ignoreTaskIds: baseline.ids, preparationBackend: "rust" });
        this.check(epoch);
        if (started.sidecarId !== saved.sidecarId) throw Error("Restored participant changed identity");
      }
      if (payload.topology === "hosted" && payload.participants[0]?.kind === "bls") this.apiPeer = new BlsKeyPeer(this.apiPeer, payload.keyId, { publicKey: blsPublicKey(payload.participants[0]) });
      const deviceId = await this.store.getDeviceId();
      this.check(epoch);
      const transport = this.makeTransport({ credentials: storageCredentialsFor(payload), profileId: opened.handle.profileId, keyId: payload.keyId, handle: opened.handle });
      let singleDevice = false;
      const storageInfo = storageCredentialsFor(payload), linked = !!(payload.sync?.generation || payload.sync?.pending);
      let known = null;
      try {
        known = await this.store.readCapability?.();
      } catch {
      }
      this.check(epoch);
      const age = known ? this.now() - known.checkedAt : -1, fresh = known && known.profileId === opened.handle.profileId && known.bucket === storageInfo.bucket && known.region === storageInfo.region && age >= 0 && age < (known.mode === "single" ? 864e5 : 36e5);
      if (fresh && known.mode === "shared") transport.verified = true;
      else if (fresh && known.mode === "single" && !linked) singleDevice = true;
      else {
        try {
          await transport.verify(this.abort.signal);
          this.check(epoch);
        } catch (e) {
          this.check(epoch);
          if (!(e instanceof SyncUnavailable)) throw e;
          if (linked) throw Error("Cloud sync is unavailable. This linked profile cannot safely switch to local snapshots. Your saved profile and pending changes are retained.");
          singleDevice = true;
        }
        try {
          await this.store.writeCapability?.({ profileId: opened.handle.profileId, bucket: storageInfo.bucket, region: storageInfo.region, mode: singleDevice ? "single" : "shared", checkedAt: this.now() });
        } catch {
        }
        this.check(epoch);
      }
      const cache = typeof this.store.readSnapshotCache === "function" ? { get: (object) => this.store.readSnapshotCache(object), put: (object, text) => this.store.writeSnapshotCache(object, text) } : void 0;
      this.sync = (singleDevice ? (o) => new SingleDeviceSession(o) : this.makeSync)({ transport, cache, store: this.store, recordRevision: record.revision, handle: opened.handle, payload, deviceId, peer: this.apiPeer, load: this.load, save: this.save, signal: this.abort.signal, check: () => this.check(epoch), onLost: () => {
        if (epoch === this.epoch) this.lock();
      }, withMpc: (fn, signal) => this.mpc(payload, fn, signal, epoch) });
      this.syncState = "checking";
      await this.sync.init();
      this.check(epoch);
      const minutes = await this.store.readLockMinutes?.();
      this.check(epoch);
      if (minutes) this.idleMs = minutes * 6e4;
      this.handle = opened.handle;
      this.adoptSync();
      this.touch();
      this.poller = setInterval(() => {
        if (!this.listening) this.background();
      }, this.syncIntervalMs);
      this.report(true);
      if (this.notifications) {
        this.channel = this.notifications({ cache: { read: () => this.store.value("notification-binding"), write: (value) => this.store.put("notification-binding", value) }, credentials: storageInfo, profileId: opened.handle.profileId, deviceId, signal: this.abort.signal });
        void this.channel.listen(async () => {
          this.check(epoch);
          if (this.syncJob) await this.syncJob;
          this.check(epoch);
          if (this.busy) throw Error("Vault operation in progress");
          const refresh2 = this.background();
          if (!refresh2) throw Error("Vault locked");
          await refresh2;
        }, (ready) => {
          if (epoch === this.epoch) this.listening = ready;
        });
      }
      return { unlocked: true };
    } catch (e) {
      if (epoch === this.epoch) this.lock();
      throw e;
    }
  }
  adoptSync() {
    this.entries = this.sync.entries;
    this.payload = this.sync.payload;
    this.revision = this.sync.recordRevision;
    this.lastSync = this.now();
    this.syncState = this.sync.mode === "single-device" ? "Single-computer mode \xB7 cloud snapshots saved \xB7 automatic sync unavailable" : this.sync.conflicts?.length ? "conflict-copies-preserved" : "synced";
  }
  async performSync() {
    const previous = this.sync.head?.state.revision ?? this.payload.vault?.object;
    this.syncState = "checking";
    await this.sync.sync();
    this.adoptSync();
    if (previous !== (this.sync.head?.state.revision ?? this.payload.vault?.object)) this.onChange?.();
  }
  background() {
    this.expire();
    if (!this.handle || this.busy) return;
    const epoch = this.epoch;
    this.busy = true;
    const refresh2 = this.performSync();
    const job = refresh2.catch((e) => {
      if (epoch === this.epoch) this.syncState = e.message;
    }).finally(() => {
      if (epoch === this.epoch) {
        this.busy = false;
        if (this.syncJob === job) this.syncJob = null;
      }
    });
    this.syncJob = job;
    return refresh2;
  }
  async commit(entries, base = this.entries) {
    try {
      await this.sync.commit(entries, base);
      this.adoptSync();
      this.touch();
      this.sync.prune?.();
      this.channel?.publish().catch(() => {
      });
      return { saved: true, conflicts: this.sync.conflicts.length, mode: this.sync.mode || "shared-sync" };
    } catch (e) {
      this.syncState = e.message;
      throw Error(e.message + (this.sync?.payload?.sync?.pending ? " Pending changes remain encrypted locally and will retry." : ""));
    }
  }
  // A replaced password is kept with its entry (one step back), so a change that the website refused is not lost.
  // Runs fn after the passkey or recovery key in the request has been proven against the saved profile. fn gets open(sealed,id),
  // which opens a protected password; the private key it needs exists only inside this call.
  async withSecret(m, fn) {
    let prf = null;
    try {
      if (typeof m.prf === "string") prf = fromBase64(m.prf, 64);
      const secret = prf ? { prf } : typeof m.recoveryKey === "string" && m.recoveryKey ? { recoveryKey: m.recoveryKey } : null;
      if (!secret) throw Error("Confirm with your passkey or recovery key");
      const record = await this.store.read();
      await openProfile(record, secret);
      let keys = null;
      const open = async (sealed, id) => {
        keys ??= await protectedKeys(record, secret);
        return openPassword(keys, sealed, id);
      };
      try {
        return await fn(open);
      } finally {
        keys?.privateKey.fill(0);
      }
    } finally {
      prf?.fill(0);
    }
  }
  seal(password, id) {
    return sealPassword(this.sealKey, password, id);
  }
  kept(before, password) {
    if (!before) return {};
    if (before.password && before.password !== password) return { previous: { password: before.password, at: new Date(this.now()).toISOString() } };
    return before.previous ? { previous: before.previous } : {};
  }
  async command(m) {
    this.expire();
    if (m.action === "lock") return this.lock();
    if (m.action === "status") return this.status();
    if (m.action === "set-lock-minutes") {
      await this.store.writeLockMinutes(m.minutes);
      this.idleMs = m.minutes * 6e4;
      if (this.handle) this.touch();
      return this.status();
    }
    if (m.action === "select-profile") return this.withProfiles(() => this.store.selectProfile(m.id));
    if (m.action === "add-profile") return this.withProfiles(() => this.store.addProfile(m.name));
    if (m.action === "rename-profile") return this.withProfiles(() => this.store.renameProfile(m.id, m.name));
    if (m.action === "remove-profile") return this.withProfiles(() => this.store.removeProfile(m.id));
    if (m.action === "copied") {
      const on = (await this.store.readClipboardClear?.() ?? true) && typeof this.onCopied === "function";
      return { clearAfter: on ? this.onCopied()?.clearAfter ?? 30 : 0 };
    }
    if (m.action === "set-clipboard-clear") {
      if (typeof m.value !== "boolean") throw Error("Invalid setting");
      await this.store.writeClipboardClear(m.value);
      return this.status();
    }
    if (m.action === "set-generator") {
      await this.store.writeGenerator(generatorOptions(m.options));
      return this.status();
    }
    if (m.action === "set-confirm-reveal") {
      if (typeof m.value !== "boolean") throw Error("Invalid setting");
      await this.store.writeConfirmReveal(m.value);
      if (!m.value) this.lock();
      return this.status();
    }
    if (this.syncJob) await this.syncJob;
    if (this.busy) throw Error("A vault operation is still running");
    this.busy = true;
    const epoch = this.epoch;
    try {
      if (m.action === "unlock") {
        let prf = null;
        try {
          if (typeof m.prf === "string") prf = fromBase64(m.prf, 64);
          return await this.unlock(prf ? { prf } : { recoveryKey: typeof m.recoveryKey === "string" ? m.recoveryKey : "" });
        } finally {
          prf?.fill(0);
        }
      }
      if (!this.handle) throw Error("Vault locked. Open QVault and unlock it.");
      if (!m.passive) this.touch();
      if (m.action === "sync") {
        await this.performSync();
        return this.status();
      }
      if (m.action === "generate") return { password: generatePassword(m.options !== void 0 ? generatorOptions(m.options) : await this.store.readGenerator?.() ?? void 0) };
      if (["list", "get", "all-entries"].includes(m.action) && !this.listening && this.now() - this.lastSync >= 15e3) await this.performSync();
      const health = ["list", "all-entries"].includes(m.action) ? passwordHealth(this.entries) : null;
      if (m.action === "all-entries") return Promise.all(this.entries.map(async (e) => ({ id: e.id, title: e.title, username: e.username, url: e.url, version: await entryVersion(e), ...e.totp ? { totp: true } : {}, ...e.sealed ? { protected: true } : {}, ...health.get(e.id) })));
      if (m.action === "import") {
        if (!Array.isArray(m.entries) || !m.entries.length) throw Error("Nothing to import");
        if (m.entries.length > 2e3) throw Error("Too many rows to import at once");
        const next = this.entries.map((e) => ({ ...e })), seen = new Set(next.map((e) => {
          try {
            return new URL(e.url).origin + "\n" + e.username;
          } catch {
            return "";
          }
        }));
        let added = 0, skipped = 0, rejected = 0;
        for (const row of m.entries) {
          let site = null;
          try {
            const u = new URL(row?.url);
            if (u.protocol === "https:") site = u.origin;
          } catch {
          }
          if (!site || typeof row.password !== "string" || !row.password || row.password.length > 4096 || typeof row.username !== "string" || row.username.length > 4096 || typeof row.title !== "string") {
            rejected++;
            continue;
          }
          const key = site + "\n" + row.username;
          if (seen.has(key)) {
            skipped++;
            continue;
          }
          seen.add(key);
          let totp;
          try {
            if (typeof row.totp === "string" && row.totp) totp = normalizeTotp(row.totp);
          } catch {
          }
          next.push({ id: crypto.randomUUID(), title: (row.title.trim() || new URL(site).hostname).slice(0, 4096), url: site, username: row.username, password: row.password, ...typeof row.note === "string" && row.note ? { note: row.note.slice(0, 4096) } : {}, ...totp ? { totp } : {} });
          added++;
        }
        if (next.length > 1e3) throw Error("A vault holds at most 1000 entries; this import would make " + next.length + ".");
        if (added) await this.commit(next);
        return { added, skipped, rejected };
      }
      if (m.action === "export") return this.withSecret(m, async (open) => ({ entries: await Promise.all(this.entries.map(async (e) => ({ title: e.title, url: e.url, username: e.username, password: e.sealed ? await open(e.sealed, e.id) : e.password, ...e.note ? { note: e.note } : {}, ...e.totp ? { totp: totpUri(e.totp, e.title, e.username) } : {} }))) }));
      const origin = new URL(m.origin);
      if (origin.protocol !== "https:" || origin.origin !== m.origin) throw Error("An exact HTTPS website is required");
      const find = () => {
        const entry = this.entries.find((e) => e.id === m.id && sameOrigin(e, m.origin));
        if (!entry) throw Error("Entry not found for this website");
        return entry;
      };
      if (m.action === "list") return Promise.all(this.entries.filter((e) => sameOrigin(e, m.origin)).slice(0, 100).map(async (e) => ({ id: e.id, title: e.title, username: e.username, version: await entryVersion(e), ...e.totp ? { totp: true } : {}, ...e.sealed ? { protected: true } : {}, ...health.get(e.id) })));
      if (m.action === "lookalike") return { similar: this.entries.some((e) => sameOrigin(e, m.origin)) ? null : lookalikeOf(m.origin, this.entries.map((e) => e.url)) };
      if (m.action === "get") {
        const { previous, totp, sealed, ...rest } = find(), entry = { ...rest, ...totp ? { hasTotp: true } : {}, ...sealed ? { protected: true } : {} };
        if (m.forEdit === true) return sealed || (await this.store.readConfirmReveal?.() ?? true) ? { ...entry, password: "", passwordHidden: true } : entry;
        if (!sealed) return entry;
        if (typeof m.prf !== "string" && !m.recoveryKey) return { ...entry, password: "", needsPasskey: true };
        return this.withSecret(m, async (open) => ({ ...entry, password: await open(sealed, rest.id) }));
      }
      if (m.action === "totp-code") {
        const entry = find();
        if (!entry.totp) throw Error("This entry has no one-time code");
        return totpCode(entry.totp, this.now());
      }
      if (m.action === "reveal") {
        const entry = find();
        return this.withSecret(m, async (open) => ({ title: entry.title, username: entry.username, password: entry.sealed ? await open(entry.sealed, entry.id) : entry.password, ...entry.previous ? { previous: { password: entry.previous.sealed ? await open(entry.previous.sealed, entry.id) : entry.previous.password, at: entry.previous.at } } : {} }));
      }
      if (m.action === "delete") {
        const entry = find();
        if (m.expectedVersion && m.expectedVersion !== await entryVersion(entry)) throw Error("This entry changed on another device. Refresh and review it before deleting.");
        return await this.commit(this.entries.filter((e) => e.id !== m.id));
      }
      if (m.action === "save-login" || m.action === "check-login") {
        if (typeof m.username !== "string" || typeof m.password !== "string" || !m.password) throw Error("A password is needed to save a login");
        const mine = this.entries.filter((e) => sameOrigin(e, m.origin)), match = m.username && mine.find((e) => e.username === m.username) || mine.find((e) => !e.sealed && e.password === m.password) || (!m.username && mine.length === 1 ? mine[0] : null);
        if (m.action === "check-login" && match?.sealed) return { state: "saved" };
        if (m.action === "check-login") return { state: !match ? "new" : match.password === m.password && (!m.username || match.username === m.username) ? "saved" : "changed" };
        if (match?.sealed) {
          const at = new Date(this.now()).toISOString(), next2 = { id: match.id, title: match.title, url: m.origin, username: m.username || match.username || "", password: "", sealed: await this.seal(m.password, match.id), ...extras(match), previous: { password: "", sealed: match.sealed, at } };
          return { ...await this.commit([...this.entries.filter((e) => e.id !== next2.id), next2]), updated: true };
        }
        const next = { id: match?.id || crypto.randomUUID(), title: match?.title || origin.hostname, url: m.origin, username: m.username || match?.username || "", password: m.password, ...extras(match), ...this.kept(match, m.password) };
        if (match && match.username === next.username && match.password === next.password) return { saved: true, unchanged: true, updated: false };
        return { ...await this.commit([...this.entries.filter((e) => e.id !== next.id), next]), updated: !!match };
      }
      if (m.action === "put") {
        const entry = m.entry;
        if (!entry || typeof entry.title !== "string" || !entry.title.trim() || typeof entry.username !== "string" || typeof entry.password !== "string") throw Error("Enter title, username and password");
        if (m.create && (!m.id || !/^[a-f0-9-]{36}$/.test(m.id))) throw Error("Invalid new entry ID");
        const before = m.id ? this.entries.find((e) => e.id === m.id) : null;
        if (before && !sameOrigin(before, m.origin)) throw Error("Entry belongs to another website");
        if (m.id && !m.create) find();
        let password = entry.password;
        if (m.hiddenPassword === true) {
          if (!before) throw Error("Entry not found for this website");
          if (password === "") password = before.password;
          if (m.base) m = { ...m, base: { ...m.base, password: before.password } };
        }
        let base = this.entries.map((e) => ({ ...e }));
        if (m.base) {
          if (m.base.id !== m.id || !sameOrigin(m.base, m.origin)) throw Error("Invalid edited entry baseline");
          base = base.filter((e) => e.id !== m.id);
          base.push({ id: m.base.id, ...Object.fromEntries(["title", "url", "username", "password"].map((k) => [k, m.base[k]])), ...extras({ note: typeof m.base.note === "string" ? m.base.note : "", totp: before?.totp }), ...before?.sealed ? { sealed: before.sealed } : {} });
        }
        if (entry.note !== void 0 && (typeof entry.note !== "string" || entry.note.length > 4096)) throw Error("The note is too long");
        const note2 = entry.note === void 0 ? before?.note : entry.note, totp = entry.totp === null ? void 0 : typeof entry.totp === "string" && entry.totp.trim() ? normalizeTotp(entry.totp) : before?.totp;
        const id = m.id || crypto.randomUUID(), was = !!before?.sealed, protect = entry.protect === void 0 ? was : entry.protect === true, typed = entry.password, at = new Date(this.now()).toISOString();
        let secured = {};
        if (entry.protect !== void 0 && typeof entry.protect !== "boolean") throw Error("Invalid entry");
        if (protect) {
          if (typed) secured = { sealed: await this.seal(typed, id), ...was ? { previous: { password: "", sealed: before.sealed, at } } : before?.password && before.password !== typed ? { previous: { password: "", sealed: await this.seal(before.password, id), at } } : {} };
          else if (was) secured = { sealed: before.sealed, ...before.previous ? { previous: before.previous } : {} };
          else {
            if (!before?.password) throw Error("A protected entry needs a password");
            secured = { sealed: await this.seal(before.password, id), ...before.previous?.password ? { previous: { password: "", sealed: await this.seal(before.previous.password, id), at: before.previous.at } } : {} };
          }
          password = "";
        } else if (was) {
          if (!typed) throw Error("To remove the protection, type the password again. Use Show to see it first.");
          password = typed;
        }
        const next = { id, title: entry.title.trim(), url: m.origin, username: entry.username, password, ...extras({ note: note2, totp }), ...protect ? secured : was ? {} : this.kept(before, password) };
        if (m.create) base = base.filter((e) => e.id !== next.id);
        return await this.commit([...this.entries.filter((e) => e.id !== next.id), next], base);
      }
      throw Error("Unsupported vault request");
    } finally {
      if (epoch === this.epoch) this.busy = false;
    }
  }
};

// src/bucket-help.js
var BucketSetupError = class extends Error {
  constructor(code, message, status) {
    super(message);
    this.name = "BucketSetupError";
    this.code = code;
    this.status = status;
  }
};

// src/bucket-setup.js
function validateBucketName(bucket) {
  if (typeof bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) || /\.\.|\.-|-\./.test(bucket) || /^\d+\.\d+\.\d+\.\d+$/.test(bucket)) throw new BucketSetupError("invalid-name", "Enter a bucket name, 3\u201363 lowercase letters/numbers, dots or hyphens. Do not enter a URL or path.");
  return bucket;
}
async function errorCode(response) {
  const text = await response.text();
  if (text.length > 8192) return "";
  const xml = text.match(/<Code>\s*([A-Za-z0-9]{1,80})\s*<\/Code>/);
  if (xml) return xml[1];
  try {
    const json = JSON.parse(text);
    const value = json.Code || json.code;
    return typeof value === "string" && /^[A-Za-z0-9]{1,80}$/.test(value) ? value : "";
  } catch {
    return "";
  }
}
async function ensurePrivateBucket({ credentials, bucket, signal, onProgress = () => {
}, client: client2 }) {
  validateBucketName(bucket);
  if (!credentials?.accessKey || !credentials.secretKey || !/^[-a-z0-9]{1,64}$/.test(credentials.region || "")) throw new BucketSetupError("credentials", "Enter your access key, secret key and region");
  const api = client2 || new AwsClient({ accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey, service: "s3", region: credentials.region, retries: 0 });
  const url = "https://qstorage.quilibrium.com/" + bucket;
  const request = (method, options = {}) => api.fetch(url, { method, redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(2e4)]) : AbortSignal.timeout(2e4), ...options });
  const accessError = (status) => new BucketSetupError("inspect-denied", "QStorage access denied (HTTP " + status + "). Check the access key and bucket permissions. No bucket was created.", status);
  onProgress("checking");
  let head = await request("HEAD");
  if (head.status === 200) {
    onProgress("existing");
    return { bucket, created: false, ready: true };
  }
  if ([401, 403].includes(head.status)) throw accessError(head.status);
  if (head.status !== 404) throw new BucketSetupError("check-failed", "Could not check QStorage bucket (HTTP " + head.status + "). No bucket was created.", head.status);
  onProgress("creating");
  let response;
  try {
    response = await request("PUT", { headers: { "Content-Type": "application/xml", "x-amz-acl": "private" }, body: '<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></CreateBucketConfiguration>' });
  } catch (e) {
    if (signal?.aborted) throw e;
    try {
      head = await request("HEAD");
      if (head.status === 200) {
        onProgress("available");
        return { bucket, created: false, ready: true, creationOutcome: "unconfirmed" };
      }
    } catch {
    }
    throw new BucketSetupError("unconfirmed", "The bucket creation response was lost or timed out. Creation is not confirmed. Check the same bucket again; no automatic creation retry was made.");
  }
  let created = response.ok;
  if (!created) {
    const code = await errorCode(response);
    if (response.status === 401 || ["SignatureDoesNotMatch", "InvalidAccessKeyId", "InvalidToken", "ExpiredToken", "AuthorizationHeaderMalformed"].includes(code)) throw new BucketSetupError("authentication", "QStorage could not authenticate the access key.", response.status);
    if (code === "RequestTimeTooSkewed") throw new BucketSetupError("clock", "Device clock check failed.", response.status);
    if (response.status === 403) throw new BucketSetupError("create-denied", "QStorage denied bucket creation. The access key needs bucket creation permission.", response.status);
    if (code === "TooManyBuckets") throw new BucketSetupError("quota", "Account bucket limit reached.", response.status);
    if (response.status === 409 && code === "BucketAlreadyOwnedByYou") {
      created = false;
    } else if (response.status === 409 && code === "BucketAlreadyExists") throw new BucketSetupError("name-taken", "This bucket name is already taken. Choose another name; the existing bucket was not changed.");
    else throw new BucketSetupError("create-failed", "Could not create QStorage bucket (HTTP " + response.status + "). No existing bucket settings were changed.", response.status);
  }
  onProgress("verifying");
  head = await request("HEAD");
  if (head.status !== 200) throw new BucketSetupError("verify-denied", "Bucket creation was accepted, but access could not be verified (HTTP " + head.status + "). Check the same bucket again.", head.status);
  onProgress(created ? "created" : "existing");
  return { bucket, created, ready: true };
}

// src/setup-passkey.js
var SetupPasskeyError = class extends Error {
};
function serviceCredentials(value, storage) {
  if (!value?.accessKey || !value?.secretKey) throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
  try {
    return validateStorageCredentials({ accessKey: value.accessKey, secretKey: value.secretKey, region: storage.region, bucket: storage.bucket });
  } catch {
    throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
  }
}
async function reopenWithRuntime({ record, secret, deviceId, signal }) {
  let candidate = record;
  const memory = { read: async () => candidate, getDeviceId: async () => deviceId, save: async (next, expected) => {
    if (candidate.revision !== expected) throw Error("Verification profile changed");
    candidate = next;
  } };
  const runtime = new VaultRuntime({ store: memory, lease: async () => () => {
  } }), cancel = () => runtime.lock();
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase64(secret.prf) });
    return await memory.read();
  } finally {
    signal?.removeEventListener("abort", cancel);
    runtime.lock();
  }
}
var quietRuntime = (memory) => new VaultRuntime({ store: memory, lease: async () => () => {
}, syncIntervalMs: 2 ** 30 });
var memoryStore = (record, deviceId) => {
  let candidate = record;
  return { read: async () => candidate, getDeviceId: async () => deviceId, save: async (next, expected) => {
    if (candidate.revision !== expected) throw Error("Verification profile changed");
    candidate = next;
  } };
};
var sameEntries2 = (a, b) => {
  const text = (list) => JSON.stringify([...list].sort((x, y) => x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
  return text(a) === text(b);
};
async function readWithRuntime({ record, secret, deviceId, signal }) {
  const runtime = quietRuntime(memoryStore(record, deviceId)), cancel = () => runtime.lock();
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase64(secret.prf) });
    return structuredClone(runtime.entries);
  } finally {
    signal?.removeEventListener("abort", cancel);
    runtime.lock();
  }
}
async function writeWithRuntime({ record, secret, entries, deviceId, signal }) {
  const memory = memoryStore(record, deviceId);
  let runtime = quietRuntime(memory);
  const cancel = () => runtime.lock();
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase64(secret.prf) });
    if (runtime.entries.length) throw Error("The new profile is not empty");
    if (entries.length) await runtime.commit(structuredClone(entries));
    runtime.lock();
    signal?.throwIfAborted();
    runtime = quietRuntime(memory);
    await runtime.command({ action: "unlock", prf: toBase64(secret.prf) });
    if (!sameEntries2(runtime.entries, entries)) throw Error("The rewritten vault does not match");
    return await memory.read();
  } finally {
    signal?.removeEventListener("abort", cancel);
    runtime.lock();
  }
}
var SetupPasskeyVault = class {
  // hostedKey (optional): creates a QKMS key shared with the hosted service and returns {keyId,participant}; see createHostedKey.
  constructor({ store, lease, ensure = ensurePrivateBucket, passkey = createPasskey, hostedKey = null, secret = (slots) => passkeySecret({ slots }), verify = reopenWithRuntime, read = readWithRuntime, write = writeWithRuntime }) {
    Object.assign(this, { store, lease, ensure, passkey, hostedKey, secret, verify, read, write });
  }
  async create({ credentials, bucket, signal, qkms = false, keyType = "rsa", qkmsCredentials = null, onProgress = () => {
  }, onLog = () => {
  } }) {
    const release = await this.lease();
    let made = null;
    try {
      signal?.throwIfAborted();
      if (await this.store.read()) throw new SetupPasskeyError("A vault profile already exists on this device. It was not changed.");
      if (qkms && typeof this.hostedKey !== "function") throw new SetupPasskeyError("The QKMS key layer is not available here. Turn it off to continue.");
      let storage;
      try {
        storage = validateStorageCredentials({ accessKey: credentials?.accessKey, secretKey: credentials?.secretKey, region: credentials?.region, bucket });
      } catch {
        throw new SetupPasskeyError("Enter the bucket name, region, access key and secret.");
      }
      const service = qkms && (qkmsCredentials?.accessKey || qkmsCredentials?.secretKey) ? serviceCredentials(qkmsCredentials, storage) : storage;
      onProgress("checking");
      await this.ensure({ credentials: storage, bucket, signal, onProgress });
      signal?.throwIfAborted();
      onProgress("passkey");
      made = await this.passkey();
      signal?.throwIfAborted();
      let hosted = null;
      if (qkms) {
        try {
          hosted = await this.hostedKey({ credentials: service, signal, onProgress, onLog, keyType });
        } catch (e) {
          throw new SetupPasskeyError((e?.message || "The QKMS key could not be created.") + " The passkey created for this attempt is unused; you can delete \u201CQVault vault\u201D in your password manager.");
        }
      }
      onProgress("saving");
      const { handle, recoveryKey } = await createPasskeyProfile(made);
      const localBytes = crypto.getRandomValues(new Uint8Array(32)), localKey = toBase64(localBytes);
      localBytes.fill(0);
      const topology = hosted ? "hosted" : "local";
      const payload = validateProfilePayload({ version: 1, topology, keyId: hosted ? hosted.keyId : "local", credentials: service, ...service !== storage ? { storageCredentials: storage } : {}, participants: hosted ? [hosted.participant] : [], localKey, vault: null });
      const record = await sealProfile(payload, handle);
      for (const secret of [{ prf: made.prf }, { recoveryKey }]) {
        const check = validateProfilePayload((await openProfile(record, secret)).payload);
        if (check.localKey !== localKey || check.topology !== topology) throw Error("Encrypted profile verification failed.");
      }
      signal?.throwIfAborted();
      await this.store.save(record, null);
      onProgress("vault-created");
      return { recoveryKey, profileId: record.profileId };
    } finally {
      made?.prf?.fill(0);
      release();
    }
  }
  // Replace the cloud access details of a passkey vault. The passkey is asked first; the vault is reopened with the
  // new details before the saved profile is replaced. Blank access key and secret, bucket or region keep the saved value.
  async updateStorage({ credentials, bucket, signal, onProgress = () => {
  } }) {
    const release = await this.lease();
    let secret = null;
    try {
      signal?.throwIfAborted();
      const record = await this.store.read();
      if (!record || !isPasskeyProfile(record)) throw new SetupPasskeyError("There is no passkey vault on this device.");
      onProgress("passkey-confirm");
      secret = await this.secret(record.slots);
      signal?.throwIfAborted();
      let opened;
      try {
        opened = await openProfile(record, { prf: secret.prf });
      } catch {
        throw new SetupPasskeyError("This passkey does not open the saved vault. Nothing was changed.");
      }
      const payload = validateProfilePayload(opened.payload);
      if (payload.sync?.pending) throw new SetupPasskeyError("Finish pending vault changes before updating storage settings.");
      const old = storageCredentialsFor(payload);
      if (!!credentials?.accessKey !== !!credentials?.secretKey) throw new SetupPasskeyError("Enter both the new access key and secret, or leave both blank to keep the saved pair.");
      let next;
      try {
        next = validateStorageCredentials({ accessKey: credentials.accessKey || old.accessKey, secretKey: credentials.secretKey || old.secretKey, region: credentials.region || old.region, bucket: bucket || old.bucket });
      } catch {
        throw new SetupPasskeyError("Enter a valid bucket name and region.");
      }
      if ((payload.vault || payload.sync?.generation) && (next.bucket !== old.bucket || next.region !== old.region)) throw new SetupPasskeyError("This vault already has cloud data. Keep its existing bucket and region; changing them requires a separate data migration.");
      onProgress("checking");
      await this.ensure({ credentials: next, bucket: next.bucket, signal, onProgress });
      signal?.throwIfAborted();
      const updated = payload.storageCredentials ? { ...payload, credentials: { ...payload.credentials, region: next.region, bucket: next.bucket }, storageCredentials: next } : { ...payload, credentials: next };
      let candidate = await sealProfile(validateProfilePayload(updated), opened.handle);
      onProgress("reopening");
      try {
        candidate = await this.verify({ record: candidate, secret, deviceId: await this.store.getDeviceId(), signal });
      } catch {
        throw new SetupPasskeyError("The vault could not be reopened with these storage details. Your saved profile was not replaced. Check the access key and bucket, then try again.");
      }
      const check = validateProfilePayload((await openProfile(candidate, { prf: secret.prf })).payload);
      if (candidate.profileId !== record.profileId || check.keyId !== payload.keyId || check.localKey !== payload.localKey) throw Error("Verification changed the vault identity");
      signal?.throwIfAborted();
      onProgress("saving");
      await this.store.save(candidate, record.revision);
      onProgress("profile-saved");
      return { profileSaved: true };
    } finally {
      secret?.prf?.fill(0);
      release();
    }
  }
  // After a computer was lost or stolen. That computer knows the access key, the local vault key and the profile key, so all
  // three are replaced: a new profile (new id, new profile key, new recovery key, new local vault key) is created with a new
  // access key and filled with the current entries. Only the passkey that confirms here stays. A QKMS key layer is kept: without
  // a valid access key the lost computer cannot reach QKMS. Deleting the old access key at the provider is the user's step.
  // Other computers keep the old profile; they are set up again from a new backup file and the new recovery key.
  //
  // The same move also changes the second lock (secondLock 'bls' or 'rsa'): a new QKMS key is created and the vault is saved
  // again under it. That adds a second lock to a vault without one, or switches an RSA key to a BLS key. For this alone no new
  // access key is needed. qkmsCredentials gives QKMS its own access key; a vault that has one needs both replaced after a loss.
  async replaceKeys({ credentials, qkmsCredentials = null, secondLock, signal, onProgress = () => {
  }, onLog = () => {
  } }) {
    const release = await this.lease();
    let secret = null;
    try {
      signal?.throwIfAborted();
      const record = await this.store.read();
      if (!record || !isPasskeyProfile(record)) throw new SetupPasskeyError("There is no passkey vault on this device.");
      const changing = secondLock !== void 0 && secondLock !== "keep";
      if (changing && !["bls", "rsa"].includes(secondLock)) throw new SetupPasskeyError("Unknown key type");
      if (changing && typeof this.hostedKey !== "function") throw new SetupPasskeyError("The QKMS key layer is not available here.");
      const newStorage = !!(credentials?.accessKey || credentials?.secretKey), newService = !!(qkmsCredentials?.accessKey || qkmsCredentials?.secretKey);
      if (newStorage ? !credentials.accessKey || !credentials.secretKey : !changing) throw new SetupPasskeyError("Enter the new access key and its secret.");
      if (newService && (!qkmsCredentials.accessKey || !qkmsCredentials.secretKey)) throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
      onProgress("passkey-confirm");
      secret = await this.secret(record.slots);
      signal?.throwIfAborted();
      let opened;
      try {
        opened = await openProfile(record, { prf: secret.prf });
      } catch {
        throw new SetupPasskeyError("This passkey does not open the saved vault. Nothing was changed.");
      }
      const payload = validateProfilePayload(opened.payload);
      if (payload.sync?.pending) throw new SetupPasskeyError("Finish pending vault changes first. Nothing was changed.");
      const old = storageCredentialsFor(payload), split2 = !!payload.storageCredentials;
      if (newStorage && credentials.accessKey === old.accessKey) throw new SetupPasskeyError("This is the access key the vault already uses. Create a new access key first, then enter it here.");
      if (newService && split2 && qkmsCredentials.accessKey === payload.credentials.accessKey) throw new SetupPasskeyError("This is the QKMS access key the vault already uses. Create a new one first, then enter it here.");
      if (newStorage && split2 && !newService) throw new SetupPasskeyError("This vault uses a separate access key for QKMS, and a lost computer knows that one too. Create a new one for QKMS as well and enter both. Nothing was changed.");
      let next = old;
      if (newStorage) {
        try {
          next = validateStorageCredentials({ accessKey: credentials.accessKey, secretKey: credentials.secretKey, region: old.region, bucket: old.bucket });
        } catch {
          throw new SetupPasskeyError("Enter the new access key and its secret.");
        }
      }
      const service = newService ? serviceCredentials(qkmsCredentials, next) : split2 ? { ...payload.credentials, region: next.region, bucket: next.bucket } : next;
      const place = (base, separate2) => {
        const out = { ...base, credentials: separate2 ? service : next };
        if (separate2) out.storageCredentials = next;
        else delete out.storageCredentials;
        return out;
      };
      const topology = changing ? "hosted" : payload.topology, separate = newService || split2;
      const passkeys = record.slots.filter((s) => s.type === "passkey"), slot = passkeys.find((s) => s.credentialId === secret.credentialId) || (passkeys.length === 1 ? passkeys[0] : null);
      if (!slot) throw new SetupPasskeyError("Could not tell which passkey confirmed. Nothing was changed.");
      onProgress("checking");
      await this.ensure({ credentials: next, bucket: next.bucket, signal, onProgress });
      signal?.throwIfAborted();
      const deviceId = await this.store.getDeviceId();
      onProgress("reading");
      let entries;
      try {
        entries = await this.read({ record: await sealProfile(validateProfilePayload(place(payload, separate && payload.topology !== "local")), opened.handle), secret, deviceId, signal });
      } catch {
        signal?.throwIfAborted();
        throw new SetupPasskeyError("The vault could not be read with the new access key. Nothing was changed. Check the new access key and try again.");
      }
      let hosted = null;
      if (changing) {
        try {
          hosted = await this.hostedKey({ credentials: service, signal, onProgress, onLog, keyType: secondLock });
        } catch (e) {
          signal?.throwIfAborted();
          throw new SetupPasskeyError((e?.message || "The new QKMS key could not be created.") + " Nothing was changed.");
        }
      }
      const unused = hosted ? " The new QKMS key (" + hosted.keyId + ") is unused and can be deleted in QConsole." : "", keyId = hosted ? hosted.keyId : payload.keyId;
      const { handle, recoveryKey } = await createPasskeyProfile({ prf: secret.prf, credentialId: slot.credentialId, prfSalt: slot.prfSalt });
      const localBytes = crypto.getRandomValues(new Uint8Array(32)), localKey = toBase64(localBytes);
      localBytes.fill(0);
      let fresh;
      try {
        fresh = validateProfilePayload(place({ version: 1, ...topology ? { topology } : {}, keyId, participants: hosted ? [hosted.participant] : payload.participants, localKey, vault: null }, separate && topology !== "local"));
      } catch {
        throw new SetupPasskeyError("The new QKMS key cannot be used. Nothing was changed." + unused);
      }
      let candidate = await sealProfile(fresh, handle);
      if (entries.some((e) => e.sealed || e.previous?.sealed)) {
        let from = null, to = null;
        try {
          from = await protectedKeys(record, { prf: secret.prf });
          to = await protectedKeys(candidate, { prf: secret.prf });
          const move = async (sealed, id) => sealPassword(to.publicKey, await openPassword(from, sealed, id), id);
          entries = await Promise.all(entries.map(async (e) => ({ ...e, ...e.sealed ? { sealed: await move(e.sealed, e.id) } : {}, ...e.previous?.sealed ? { previous: { ...e.previous, sealed: await move(e.previous.sealed, e.id) } } : {} })));
        } catch {
          throw new SetupPasskeyError("A protected entry could not be moved to the new keys. Nothing was changed." + unused);
        } finally {
          from?.privateKey.fill(0);
          to?.privateKey.fill(0);
        }
      }
      onProgress("rewriting");
      try {
        candidate = await this.write({ record: candidate, secret, entries, deviceId, signal });
      } catch {
        signal?.throwIfAborted();
        throw new SetupPasskeyError("The vault could not be saved under the new keys. Nothing was changed on this computer." + unused);
      }
      for (const way of [{ prf: secret.prf }, { recoveryKey }]) {
        let check;
        try {
          check = validateProfilePayload((await openProfile(candidate, way)).payload);
        } catch {
          throw Error("New profile verification failed.");
        }
        const stored = storageCredentialsFor(check);
        if (candidate.profileId !== handle.profileId || check.localKey !== localKey || check.keyId !== keyId || stored.accessKey !== next.accessKey || stored.secretKey !== next.secretKey || stored.bucket !== old.bucket || check.credentials.accessKey !== fresh.credentials.accessKey) throw Error("New profile verification failed.");
      }
      signal?.throwIfAborted();
      onProgress("saving");
      await this.store.save(candidate, record.revision);
      onProgress("keys-replaced");
      return { recoveryKey, entries: entries.length, profileId: candidate.profileId, ...newStorage ? { oldAccessKeyEnd: old.accessKey.slice(-4) } : {}, ...newService && split2 ? { oldQkmsAccessKeyEnd: payload.credentials.accessKey.slice(-4) } : {}, ...changing ? { secondLock } : {}, ...changing && payload.keyId !== "local" ? { oldKeyId: payload.keyId } : {} };
    } finally {
      secret?.prf?.fill(0);
      release();
    }
  }
};

// src/prepare.js
async function prepareThenCreate({ peers, create, onProgress = () => {
}, isCancelled = () => false, timeoutMs = 12e5 }) {
  if (!peers.length) throw Error("No browser participant connected.");
  await Promise.all(peers.map(async (p, index) => {
    const r = await p.call("prepare", {}, timeoutMs);
    if (isCancelled()) throw Error("Session stopped.");
    if (r.ready !== true || r.keySize !== 2048) throw Error("Participant preparation did not succeed.");
    onProgress(index + 1);
  }));
  if (isCancelled()) throw Error("Session stopped.");
  const checks = await Promise.all(peers.map((p) => p.call("prepared", {}, 15e3)));
  if (isCancelled()) throw Error("Session stopped.");
  if (checks.some((r) => r.ready !== true || r.keySize !== 2048)) throw Error("Local preparation expired or is unavailable. No remote key was created.");
  return create();
}

// src/monitor.js
async function monitorKey({ probe, onProgress = () => {
}, isCancelled = () => false, signal, timeoutMs = 18e4, intervalMs = 2e3 }) {
  if (signal?.aborted) return null;
  let stopped = false, timer, heartbeat, sleepTimer, onAbort;
  const start = Date.now();
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => {
      stopped = true;
      reject(Error("Key did not become ready within the monitoring deadline. Participant/finalization status is NOT VERIFIED. No automatic retry or new key was created."));
    }, timeoutMs);
  });
  heartbeat = setInterval(() => {
    if (!stopped && !isCancelled()) onProgress({ waiting: true, elapsedSeconds: Math.floor((Date.now() - start) / 1e3) });
  }, 1e4);
  const cancelled = new Promise((resolve) => {
    onAbort = () => {
      stopped = true;
      resolve(null);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
  const run2 = (async () => {
    while (!stopped && !isCancelled()) {
      const result = await probe();
      if (stopped || isCancelled()) return null;
      onProgress(result);
      if (result.ready) return result;
      if (["TIMED_OUT", "FAILED", "CANCELLED"].includes(result.task?.status)) throw Error("QKMS task ended: " + result.task.status + " at round " + result.task.round + "/" + result.task.totalRounds + ". No usable key is confirmed.");
      await new Promise((resolve) => sleepTimer = setTimeout(resolve, intervalMs));
    }
    return null;
  })();
  try {
    return await Promise.race([run2, expired, cancelled]);
  } finally {
    stopped = true;
    clearTimeout(timer);
    clearInterval(heartbeat);
    clearTimeout(sleepTimer);
    signal?.removeEventListener("abort", onAbort);
  }
}

// src/setup-vault.js
var SetupVaultError = class extends Error {
};
var clean2 = (t) => String(t ?? "").replace(/[^\w .,:;()\/#-]/g, "").slice(0, 120);
var REMOTE_NOTE = " A QKMS key may have been created for this attempt; it was not deleted, and no vault profile was saved.";
var CHECK_FAILED = "The new key did not pass its encryption check.";
async function createHostedKey({ credentials, makePeer, signal, onProgress = () => {
}, onLog = () => {
}, readyTimeoutMs = 6e5, pollMs = 2e3, keyType = "rsa" }) {
  if (keyType !== "rsa" && keyType !== "bls") throw Error("Unknown key type");
  const bls = keyType === "bls", kind = bls ? { bls: true } : {};
  const self = { makePeer, readyTimeoutMs, pollMs };
  let open = true, requested = false, logged = /* @__PURE__ */ new Set();
  const log = (text) => {
    if (open) try {
      onLog(String(text).slice(0, 200));
    } catch {
    }
  };
  const once = (line) => {
    if (logged.has(line)) return;
    if (logged.size < 2e3) logged.add(line);
    log(line);
  };
  const event = (e) => {
    if (!e || typeof e !== "object") return;
    const who = "Local participant", round = Number.isFinite(e.task?.round) && Number.isFinite(e.task?.totalRounds) ? ", round " + e.task.round + "/" + e.task.totalRounds : "";
    if (e.event === "party-id" && Number.isInteger(e.partyId)) once("This browser is party " + e.partyId + " of " + (Number.isInteger(e.totalParties) ? e.totalParties : 2) + ". Party 1 generates the primes of this key and knows all of it while it is being created.");
    else if (e.event === "crypto-progress") once(who + ": " + clean2(e.stage));
    else if (e.event === "participant-progress") once(who + ": " + clean2(e.stage) + round);
    else if (e.event === "participant-error") once(who + " reported: " + clean2(e.error) + round);
  };
  const cancelled = () => new SetupVaultError("Vault creation was cancelled." + (requested ? REMOTE_NOTE : " No vault profile was saved."));
  const peers = [], stopAll = () => {
    for (const p of peers) try {
      p?.stop();
    } catch {
    }
  }, live = () => {
    if (signal?.aborted) throw cancelled();
  };
  live();
  signal?.addEventListener("abort", stopAll, { once: true });
  try {
    onProgress("vault-starting");
    log("Starting the local participant.");
    const first = self.makePeer(event);
    peers.push(first);
    const started = await first.call("start", { credentials, hosted: true, exportPrivateShareForTest: false, preparationBackend: "rust", ...kind }, 6e4);
    live();
    const sidecarId = started?.sidecarId;
    if (typeof sidecarId !== "string" || !/^[a-f0-9]{32}$/.test(sidecarId)) throw Error("The local participant did not start.");
    log("Local participant started (" + sidecarId.slice(0, 8) + "\u2026). The second participant is the hosted QKMS service.");
    let made;
    if (bls) {
      onProgress("vault-creating");
      log("Asking QKMS to create a BLS12-381 key. It is created by both parties together; this browser keeps its own share to itself.");
      requested = true;
      made = await first.call("create", { participants: ["service", sidecarId], vault: true, keyType: "bls" }, 9e4);
    } else {
      onProgress("vault-preparing");
      log("Preparing key material on this device. No key has been requested yet.");
      made = await prepareThenCreate({ peers: [first], isCancelled: () => !!signal?.aborted, onProgress: () => log("Local preparation finished."), create: () => {
        live();
        onProgress("vault-creating");
        log("Asking QKMS to create the key with the hosted service and this browser.");
        requested = true;
        return first.call("create", { participants: ["service", sidecarId], vault: true }, 9e4);
      } });
    }
    live();
    const keyId = made?.keyId;
    if (typeof keyId !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId)) throw Error("QKMS returned no usable key identifier.");
    onProgress("vault-waiting");
    log("Key requested: " + keyId + ". Waiting for it to become ready.");
    const observer = self.makePeer();
    peers.push(observer);
    let previous = "", task = null, seconds = 0, lastWaitLog = 0;
    await observer.call("observe-start", { credentials, keyId }, 15e3);
    live();
    const ready = await monitorKey({ signal, timeoutMs: self.readyTimeoutMs, intervalMs: self.pollMs, isCancelled: () => !!signal?.aborted, probe: () => observer.call("ready", { keyId, sidecarId }, 3e4), onProgress: (s) => {
      if (s.waiting) {
        seconds = s.elapsedSeconds;
        if (seconds - lastWaitLog >= 60) {
          lastWaitLog = seconds;
          log("Still waiting for the key (" + seconds + "s).");
        }
        onProgress("vault-waiting", seconds, task);
        return;
      }
      const t = s.task, valid = t && Number.isFinite(t.round) && Number.isFinite(t.totalRounds);
      const line = valid ? "QKMS task: " + clean2(t.operation) + " " + clean2(t.status) + ", round " + t.round + "/" + t.totalRounds : s.taskError ? "QKMS task: " + clean2(s.taskError) : "";
      if (line && line !== previous) {
        previous = line;
        log(line);
      }
      if (valid) {
        task = { round: t.round, totalRounds: t.totalRounds };
        onProgress("vault-waiting", seconds, task);
      }
    } });
    live();
    if (ready?.ready !== true) throw Error("The new key did not become ready.");
    onProgress("vault-verifying");
    log("Key is ready. Checking that it can encrypt and decrypt.");
    const keyPeer = bls ? new BlsKeyPeer(observer, keyId, { cache: false, publicKey: blsPublicKey(await first.call("export-state", { keyId }, 15e3)) }) : observer, size = bls ? 60 : 32;
    const sample = crypto.getRandomValues(new Uint8Array(size));
    let participant;
    const decrypts = async (ciphertext, failure2) => {
      let unwrapped;
      try {
        unwrapped = await keyPeer.call("decrypt", { keyId, value: ciphertext }, 12e4);
      } catch (e) {
        live();
        throw Error(failure2 + " (" + clean2(e.message) + ")");
      }
      live();
      let recovered;
      try {
        recovered = fromBase64(unwrapped?.Plaintext, size);
      } catch {
        throw Error(failure2);
      }
      try {
        if (recovered.length !== size || !sample.every((b, i) => b === recovered[i])) throw Error(failure2);
      } finally {
        recovered.fill(0);
      }
    };
    try {
      const wrapped = await keyPeer.call("encrypt", { keyId, value: toBase64(sample) }, bls ? 12e4 : 6e4);
      live();
      if (typeof wrapped?.CiphertextBlob !== "string" || !wrapped.CiphertextBlob) throw Error(CHECK_FAILED);
      await decrypts(wrapped.CiphertextBlob, CHECK_FAILED);
      log("Encryption check passed.");
      participant = await first.call("export-state", { keyId }, 15e3);
      live();
      if (participant?.sidecarId !== sidecarId) throw Error("The local participant changed identity.");
      onProgress("vault-reopening");
      log("Restarting the local participant to check that the vault can be reopened later.");
      first.stop();
      logged = /* @__PURE__ */ new Set();
      const baseline = await observer.call("pending-tasks", { sidecarIds: [sidecarId] }, 3e4);
      live();
      if (!Array.isArray(baseline?.ids)) throw Error("Could not list pending key tasks.");
      const second = self.makePeer(event);
      peers.push(second);
      const again = await second.call("start", { credentials, hosted: true, restore: participant, syncSession: true, ignoreTaskIds: baseline.ids, exportPrivateShareForTest: false, preparationBackend: "rust" }, 6e4);
      live();
      if (again?.sidecarId !== sidecarId) throw Error("The restarted local participant changed identity.");
      await decrypts(wrapped.CiphertextBlob, "The hosted service did not complete a decrypt after the local participant was restarted, so this vault could not be reopened later.");
      log("Restart check passed.");
    } finally {
      sample.fill(0);
    }
    return { keyId, participant };
  } catch (e) {
    if (signal?.aborted) throw cancelled();
    if (requested && !(e instanceof SetupVaultError)) throw new SetupVaultError((e.message || "Vault creation failed.") + REMOTE_NOTE);
    throw e;
  } finally {
    open = false;
    signal?.removeEventListener("abort", stopAll);
    stopAll();
  }
}

// src/recovery.js
var $ = (id) => document.getElementById(id);
var profile = new SetupProfile();
var busy = false;
var resetRevision = null;
function note(message) {
  $("profile-message").textContent = message;
}
function clearReset() {
  resetRevision = null;
  $("reset-form").hidden = true;
  for (const id of ["reset-password", "reset-confirm"]) $(id).value = "";
  $("reset-ack").checked = false;
  $("reset-message").textContent = "";
}
async function refresh() {
  const record = await profile.read(), target = record;
  $("reset-open").disabled = !target || busy;
  $("reset-secret-label").textContent = "Recovery key (leave empty to confirm with your passkey instead)";
  $("reset-password").required = false;
  if (!target) clearReset();
  $("profile-title").textContent = record ? "Your vault profile is saved" : "Set up QVault on this device";
  $("profile-description").textContent = record ? "Unlock QVault from the toolbar to use your saved accounts. Keep an encrypted backup before moving to another device." : "Restore a backup file to open your existing vault on this computer.";
  $("profile-state").textContent = record ? "PROFILE SAVED" : "NO PROFILE YET";
  $("backup").disabled = !record;
  $("restore-profile").disabled = !!record;
  $("restore-help").textContent = record ? "A profile already exists. Restore cannot overwrite it." : "Choose your QVault backup file. Unlock it afterwards with the same passkey or recovery key as before. QVault then loads your latest saved entries from the cloud.";
  return record;
}
async function work(fn) {
  if (busy) return;
  busy = true;
  for (const id of ["reset-open", "reset-submit", "reset-cancel", "reset-password", "reset-confirm", "reset-ack"]) $(id).disabled = true;
  $("backup").disabled = true;
  $("restore-profile").disabled = true;
  try {
    await fn();
  } catch (e) {
    note(e instanceof SyntaxError ? "This file is not a valid encrypted QVault backup." : e.message);
  } finally {
    busy = false;
    for (const id of ["reset-submit", "reset-cancel", "reset-password", "reset-confirm", "reset-ack"]) $(id).disabled = false;
    try {
      await refresh();
    } catch (e) {
      note(e.message);
    }
  }
}
$("backup").onclick = () => work(async () => {
  const text = await profile.backup(), url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = "qvault-encrypted-profile-" + JSON.parse(text).profileId + ".json";
    a.click();
    note(backupMessage(JSON.parse(text)));
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1e3);
  }
});
$("restore-profile").onchange = () => {
  const file = $("restore-profile").files?.[0];
  if (!file) return;
  work(async () => {
    await profile.restore(file);
    note(restoredMessage(await profile.read()));
    $("restore-profile").value = "";
  });
};
refresh().catch((e) => note(e.message));
showProfile(new ProfileStore(), $("profile-current"));
$("reset-open").onclick = () => work(async () => {
  const record = await profile.resetTarget();
  if (!record) throw Error("No local profile to reset");
  clearReset();
  resetRevision = record.revision;
  $("reset-form").hidden = false;
});
$("reset-cancel").onclick = () => {
  if (!busy) clearReset();
};
$("reset-form").onsubmit = (e) => {
  e.preventDefault();
  if (busy) return;
  const request = { revision: resetRevision, recoveryKey: $("reset-password").value, confirmation: $("reset-confirm").value, acknowledged: $("reset-ack").checked };
  $("reset-password").value = "";
  work(async () => {
    let secret = null;
    try {
      const target = await profile.resetTarget();
      if (target && !request.recoveryKey) {
        $("reset-message").textContent = "Confirm with your passkey\u2026";
        secret = await passkeySecret({ slots: target.slots });
        request.secret = { prf: secret.prf };
      }
      let which = null;
      try {
        which = await new ProfileStore().currentProfile();
      } catch {
      }
      await profile.reset(request);
      clearReset();
      $("reset-details").open = false;
      note("Local profile removed. Open QVault to see the setup screen. QKMS keys and cloud backups were not deleted. " + passkeyLeft(which));
    } catch (e2) {
      $("reset-message").textContent = e2.message;
      throw e2;
    } finally {
      secret?.prf?.fill(0);
    }
  });
};
var REPLACE_STEPS = { "passkey-confirm": "Confirm with your passkey\u2026", checking: "Checking the new access key\u2026", reading: "Reading the vault with the new access key\u2026", rewriting: "Saving the vault under new keys\u2026", saving: "Saving the new profile on this computer\u2026" };
var replaceKey = "";
$("replace-copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(replaceKey);
    $("replace-next").textContent = "Copied. Paste it somewhere safe, then clear your clipboard.";
  } catch {
    $("replace-next").textContent = "Could not copy. Select the key and copy it yourself.";
  }
};
$("replace-form").onsubmit = (e) => {
  e.preventDefault();
  if (busy) return;
  if (!$("replace-ack").checked) {
    $("replace-message").textContent = "Tick the box to confirm first.";
    return;
  }
  const credentials = { accessKey: $("replace-access").value.trim(), secretKey: $("replace-secret").value.trim() }, qkms = { accessKey: $("replace-qkms-access").value.trim(), secretKey: $("replace-qkms-secret").value.trim() };
  $("replace-access").value = "";
  $("replace-secret").value = "";
  $("replace-qkms-access").value = "";
  $("replace-qkms-secret").value = "";
  $("replace-submit").disabled = true;
  work(async () => {
    try {
      const vault = new SetupPasskeyVault({ store: new ProfileStore(), lease: acquireProfileLease });
      const result = await vault.replaceKeys({ credentials, qkmsCredentials: qkms.accessKey || qkms.secretKey ? qkms : null, onProgress: (step) => {
        if (REPLACE_STEPS[step]) $("replace-message").textContent = REPLACE_STEPS[step];
      } });
      replaceKey = result.recoveryKey;
      $("replace-key").textContent = replaceKey;
      $("replace-form").hidden = true;
      $("replace-result").hidden = false;
      $("replace-ack").checked = false;
      $("replace-next").textContent = "Keys replaced; " + result.entries + (result.entries === 1 ? " entry was" : " entries were") + " carried over. Now delete the old access key (ending in " + result.oldAccessKeyEnd + ")" + (result.oldQkmsAccessKeyEnd ? " and the old QKMS access key (ending in " + result.oldQkmsAccessKeyEnd + ")" : "") + " at your storage provider, download a new backup above, and restore your other computers from it.";
      note("This vault now uses new keys. Old backup files and the old recovery key no longer open it.");
    } catch (e2) {
      $("replace-message").textContent = /already unlocked/i.test(e2?.message || "") ? "Lock QVault first, then try again." : e2.message;
      throw e2;
    } finally {
      credentials.accessKey = "";
      credentials.secretKey = "";
      qkms.accessKey = "";
      qkms.secretKey = "";
      $("replace-submit").disabled = false;
    }
  });
};
globalThis.addEventListener?.("pagehide", () => {
  replaceKey = "";
  $("replace-key").textContent = "";
});
var LOCK_STEPS = { "passkey-confirm": "Confirm with your passkey\u2026", checking: "Checking cloud storage\u2026", reading: "Reading the vault\u2026", "vault-starting": "Creating the QKMS key: starting the local participant\u2026", "vault-preparing": "Creating the QKMS key: preparing key material on this device. Keep this page open.", "vault-creating": "Creating the QKMS key: asking the service\u2026", "vault-waiting": "Creating the QKMS key: waiting for it to become ready\u2026", "vault-verifying": "Checking that the new key works\u2026", "vault-reopening": "Checking that the key still works after a restart\u2026", rewriting: "Saving the vault under the new key\u2026", saving: "Saving the new profile on this computer\u2026" };
var lockKey = "";
var hostedVault = () => new SetupPasskeyVault({ store: new ProfileStore(), lease: acquireProfileLease, hostedKey: (options) => createHostedKey({ ...options, makePeer: (onEvent) => {
  const peer = new BrowserParticipant();
  peer.onEvent = onEvent;
  return peer;
} }) });
$("lock-copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(lockKey);
    $("lock-next").textContent = "Copied. Paste it somewhere safe, then clear your clipboard.";
  } catch {
    $("lock-next").textContent = "Could not copy. Select the key and copy it yourself.";
  }
};
$("lock-form").onsubmit = (e) => {
  e.preventDefault();
  if (busy) return;
  if (!$("lock-ack").checked) {
    $("lock-message").textContent = "Tick the box to confirm first.";
    return;
  }
  const type = $("lock-type").value === "rsa" ? "rsa" : "bls", qkms = { accessKey: $("lock-qkms-access").value.trim(), secretKey: $("lock-qkms-secret").value.trim() };
  $("lock-qkms-access").value = "";
  $("lock-qkms-secret").value = "";
  $("lock-submit").disabled = true;
  $("lock-log").replaceChildren();
  const line = (text) => {
    const item = document.createElement("li");
    item.textContent = text;
    $("lock-log").append(item);
  };
  let last = "";
  work(async () => {
    try {
      const result = await hostedVault().replaceKeys({ secondLock: type, qkmsCredentials: qkms.accessKey || qkms.secretKey ? qkms : null, onLog: line, onProgress: (step, seconds) => {
        const text = LOCK_STEPS[step];
        if (!text) return;
        $("lock-message").textContent = text + (seconds ? " (" + seconds + "s)" : "");
        if (step !== last) {
          last = step;
          line(text);
        }
      } });
      lockKey = result.recoveryKey;
      $("lock-key").textContent = lockKey;
      $("lock-form").hidden = true;
      $("lock-result").hidden = false;
      $("lock-ack").checked = false;
      $("lock-next").textContent = "The vault now uses a new " + (type === "rsa" ? "RSA-2048" : "BLS12-381") + " key in QKMS; " + result.entries + (result.entries === 1 ? " entry was" : " entries were") + " carried over. Download a new backup above and restore your other computers from it with the new recovery key." + (result.oldKeyId ? " When they are restored, the old QKMS key (" + result.oldKeyId + ") can be deleted in QConsole." : "");
      $("lock-message").textContent = "";
    } catch (e2) {
      $("lock-message").textContent = /already unlocked/i.test(e2?.message || "") ? "Lock QVault first, then try again." : e2.message;
      throw e2;
    } finally {
      qkms.accessKey = "";
      qkms.secretKey = "";
      $("lock-submit").disabled = false;
    }
  });
};
globalThis.addEventListener?.("pagehide", () => {
  lockKey = "";
  $("lock-key").textContent = "";
});
async function ask(message) {
  const answer = await extensionApi().runtime.sendMessage(message);
  if (!answer) throw Error("QVault is unavailable. Reload this page.");
  if (answer.error) throw Error(answer.error);
  return answer.data;
}
var NEED_UNLOCK = "Unlock QVault first (toolbar icon), then try again.";
$("import-file").onchange = async () => {
  const file = $("import-file").files?.[0];
  if (!file) return;
  const say = (t) => {
    $("import-status").textContent = t;
  };
  try {
    if (file.size > 5 * 1024 * 1024) throw Error("This file is too large to be a password export.");
    if ((await ask({ action: "status" })).unlocked !== true) throw Error(NEED_UNLOCK);
    say("Reading the file\u2026");
    const read = readPasswordCsv(await file.text());
    if (!read.entries.length) throw Error("No row of this file can be imported: " + read.rejected.length + " without an https website or without a password.");
    say("Importing " + read.entries.length + " entries\u2026");
    const result = await ask({ action: "import", entries: read.entries });
    const left = read.rejected.length + result.rejected;
    say(result.added + " imported" + (result.skipped ? ", " + result.skipped + " already in the vault and left as they are" : "") + (left ? ", " + left + " not taken (" + [...new Set(read.rejected.map((r) => r.reason))].join(", ") + (read.rejected.length ? ": " + read.rejected.slice(0, 5).map((r) => r.title).join(", ") + (read.rejected.length > 5 ? ", \u2026" : "") : "") + ")" : "") + ". Now delete the CSV file and empty the trash.");
  } catch (e) {
    say(/Vault locked/.test(e?.message || "") ? NEED_UNLOCK : e?.message || "The import failed.");
  } finally {
    $("import-file").value = "";
  }
};
$("export-csv").onclick = async () => {
  const say = (t) => {
    $("export-status").textContent = t;
  };
  $("export-csv").disabled = true;
  let secret = null;
  try {
    if ((await ask({ action: "status" })).unlocked !== true) throw Error(NEED_UNLOCK);
    const record = await profile.read();
    if (!record) throw Error("There is no vault on this profile.");
    say("Confirm with your passkey\u2026");
    secret = await passkeySecret({ slots: record.slots });
    const out = await ask({ action: "export", prf: toBase64(secret.prf) }), url = URL.createObjectURL(new Blob([passwordCsv(out.entries)], { type: "text/csv" }));
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = "qvault-passwords.csv";
      a.click();
    } finally {
      setTimeout(() => URL.revokeObjectURL(url), 1e3);
    }
    say(out.entries.length + " entries saved as qvault-passwords.csv. The file is not encrypted: import it into the other password manager, then delete it and empty the trash.");
  } catch (e) {
    say(/Vault locked/.test(e?.message || "") ? NEED_UNLOCK : e?.message || "The export failed.");
  } finally {
    secret?.prf?.fill(0);
    $("export-csv").disabled = false;
  }
};
/*! Bundled license information:

aws4fetch/dist/aws4fetch.esm.mjs:
  (**
   * @license MIT <https://opensource.org/licenses/MIT>
   * @copyright Michael Hart 2024
   *)

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/curves/esm/utils.js:
@noble/curves/esm/abstract/modular.js:
@noble/curves/esm/abstract/curve.js:
@noble/curves/esm/abstract/edwards.js:
@noble/curves/esm/abstract/montgomery.js:
@noble/curves/esm/ed25519.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
//# sourceMappingURL=recovery.js.map
