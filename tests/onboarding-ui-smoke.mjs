var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};

// dist/setup.js
var setup_exports = {};
function fromBase642(s, max = MAX2) {
  if (typeof s !== "string" || s.length > max * 2 || !s.length || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw Error("Invalid encrypted profile");
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (b.length > max) throw Error("Oversized encrypted profile");
  return b;
}
function validateSlot2(slot) {
  if (!slot || !["passkey", "recovery"].includes(slot.type) || !sized2(slot.salt, 16) || !sized2(slot.nonce, 12) || !sized2(slot.wrapped, 48)) throw Error("Invalid encrypted profile");
  if (slot.type === "passkey") {
    let id;
    try {
      id = fromBase642(slot.credentialId, 1024);
    } catch {
      throw Error("Invalid encrypted profile");
    }
    if (!id.length || !sized2(slot.prfSalt, 32)) throw Error("Invalid encrypted profile");
  }
}
function validateEnvelope2(record) {
  if (isPasskeyProfile2(record)) {
    if (!/^[a-f0-9-]{36}$/.test(record.profileId) || !/^[a-f0-9-]{36}$/.test(record.revision) || !Array.isArray(record.slots) || record.slots.length < 1 || record.slots.length > 8) throw Error("Unsupported encrypted profile");
    for (const slot of record.slots) validateSlot2(slot);
    if (!record.slots.some((s) => s.type === "recovery")) throw Error("Invalid encrypted profile");
    if (fromBase642(record.nonce, 12).length !== 12 || fromBase642(record.ciphertext).length < 16) throw Error("Invalid encrypted profile");
    return record;
  }
  throw Error("Unsupported encrypted profile");
}
function generateRecoveryKey() {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  let bits = 0, value = 0, out = "";
  for (const b of raw) {
    value = value << 8 | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET2[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits) out += ALPHABET2[value << 5 - bits & 31];
  raw.fill(0);
  return out.match(/.{4}/g).join("-");
}
function parseRecoveryKey2(text) {
  if (typeof text !== "string") throw Error("Invalid recovery key");
  const clean3 = text.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[A-Z2-7]{52}$/.test(clean3)) throw Error("Invalid recovery key");
  const out = new Uint8Array(32);
  let bits = 0, value = 0, index = 0;
  for (const c of clean3) {
    value = value << 5 | ALPHABET2.indexOf(c);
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
async function slotKey2(secret2, salt, type, usage) {
  const material = await crypto.subtle.importKey("raw", secret2, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: encoder2.encode("qvault-profile-key/" + type) }, material, { name: "AES-GCM", length: 256 }, false, [usage]);
}
async function wrapSlot(slot, secret2, raw, profileId) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), nonce = crypto.getRandomValues(new Uint8Array(12)), key = await slotKey2(secret2, salt, slot.type, "encrypt");
  return { ...slot, salt: toBase642(salt), nonce: toBase642(nonce), wrapped: toBase642(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: slotAad2(profileId, slot) }, key, raw))) };
}
async function unwrapSlot2(slot, secret2, profileId) {
  const key = await slotKey2(secret2, fromBase642(slot.salt, 16), slot.type, "decrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase642(slot.nonce, 12), additionalData: slotAad2(profileId, slot) }, key, fromBase642(slot.wrapped, 48)));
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
  const raw = crypto.getRandomValues(new Uint8Array(32)), recoveryKey2 = generateRecoveryKey(), recoveryBytes = parseRecoveryKey2(recoveryKey2);
  try {
    const slots = [await wrapSlot({ type: "passkey", credentialId, prfSalt }, prf, raw, profileId), await wrapSlot({ type: "recovery" }, recoveryBytes, raw, profileId)];
    for (const slot of slots) validateSlot2(slot);
    return { handle: { format: FORMAT22, key: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]), profileId, slots }, recoveryKey: recoveryKey2 };
  } finally {
    raw.fill(0);
    recoveryBytes.fill(0);
  }
}
async function profileKeyBytes(record, secret2) {
  let bytes2, type;
  if (secret2?.prf instanceof Uint8Array && secret2.prf.length >= 32) {
    bytes2 = secret2.prf;
    type = "passkey";
  } else if (typeof secret2?.recoveryKey === "string") {
    try {
      bytes2 = parseRecoveryKey2(secret2.recoveryKey);
    } catch {
      throw Error(NO_OPEN2);
    }
    type = "recovery";
  } else throw Error(NO_OPEN2);
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        const key = await slotKey2(bytes2, fromBase642(slot.salt, 16), slot.type, "decrypt");
        const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase642(slot.nonce, 12), additionalData: slotAad2(record.profileId, slot) }, key, fromBase642(slot.wrapped, 48)));
        if (raw.length === 32) return raw;
        raw.fill(0);
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes2.fill(0);
  }
  throw Error(NO_OPEN2);
}
async function sealPasskeyProfile(payload, handle) {
  const record = { format: FORMAT22, profileId: handle.profileId, revision: crypto.randomUUID(), slots: handle.slots, nonce: toBase642(crypto.getRandomValues(new Uint8Array(12))) };
  const bytes2 = encoder2.encode(JSON.stringify(payload));
  if (bytes2.length > MAX2 - 16) {
    bytes2.fill(0);
    throw Error("Profile is too large");
  }
  try {
    record.ciphertext = toBase642(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: fromBase642(record.nonce), additionalData: aad22(record) }, handle.key, bytes2)));
    return record;
  } finally {
    bytes2.fill(0);
  }
}
async function openPasskeyProfile2(record, secret2) {
  let bytes2 = null, type;
  if (secret2?.prf instanceof Uint8Array && secret2.prf.length >= 32) {
    bytes2 = secret2.prf;
    type = "passkey";
  } else if (typeof secret2?.recoveryKey === "string") {
    try {
      bytes2 = parseRecoveryKey2(secret2.recoveryKey);
    } catch {
      throw Error(NO_OPEN2);
    }
    type = "recovery";
  } else throw Error(NO_OPEN2);
  let key = null;
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        key = await unwrapSlot2(slot, bytes2, record.profileId);
        break;
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes2.fill(0);
  }
  if (!key) throw Error(NO_OPEN2);
  let plain3;
  try {
    plain3 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase642(record.nonce), additionalData: aad22(record) }, key, fromBase642(record.ciphertext)));
    return { payload: JSON.parse(decoder2.decode(plain3)), handle: { format: FORMAT22, key, profileId: record.profileId, slots: record.slots } };
  } catch {
    throw Error(NO_OPEN2);
  } finally {
    plain3?.fill(0);
  }
}
async function sealProfile(payload, handle) {
  if (handle?.format !== FORMAT22) throw Error("Unsupported profile key");
  return sealPasskeyProfile(payload, handle);
}
async function openProfile2(record, secret2) {
  validateEnvelope2(record);
  return openPasskeyProfile2(record, secret2);
}
function generatorOptions2(value) {
  if (value === void 0) return { ...GENERATOR_DEFAULT2 };
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid password options");
  const out = { length: value.length ?? GENERATOR_DEFAULT2.length };
  if (!Number.isInteger(out.length) || out.length < GENERATOR_MIN2 || out.length > GENERATOR_MAX2) throw Error("Invalid password options");
  for (const name of NAMES2) {
    const v = value[name] ?? GENERATOR_DEFAULT2[name];
    if (typeof v !== "boolean") throw Error("Invalid password options");
    out[name] = v;
  }
  if (!NAMES2.some((name) => out[name])) throw Error("Invalid password options");
  return out;
}
function generatePassword(options) {
  const o = typeof options === "number" ? (() => {
    if (!Number.isInteger(options) || options < 16 || options > 128) throw Error("Invalid password length");
    return { ...GENERATOR_DEFAULT2, length: options };
  })() : generatorOptions2(options);
  const alphabet = alphabetOf(o), limit = 256 - 256 % alphabet.length, chosen = NAMES2.filter((name) => o[name]);
  for (; ; ) {
    let password = "";
    while (password.length < o.length) {
      const bytes2 = crypto.getRandomValues(new Uint8Array(64));
      for (const b of bytes2) if (b < limit && password.length < o.length) password += alphabet[b % alphabet.length];
      bytes2.fill(0);
    }
    if (chosen.every((name) => [...password].some((c) => KINDS2[name].includes(c)))) return password;
  }
}
function profileName2(value) {
  const name = typeof value === "string" ? value.trim() : "";
  if (!name || name.length > 32 || !/^[\p{L}\p{N} ._-]+$/u.test(name)) throw Error("Enter a profile name: up to 32 letters, digits, spaces, dots, dashes or underscores.");
  return name;
}
function validIndex2(v) {
  if (!v || typeof v.active !== "string" || !Array.isArray(v.profiles) || v.profiles.length < 1 || v.profiles.length > MAX_PROFILES2) return null;
  const seen = /* @__PURE__ */ new Set();
  for (const p of v.profiles) {
    if (!p || typeof p.id !== "string" || !(p.id === DEFAULT_ID2 || /^[a-f0-9-]{36}$/.test(p.id)) || seen.has(p.id)) return null;
    try {
      profileName2(p.name);
    } catch {
      return null;
    }
    seen.add(p.id);
  }
  return seen.has(v.active) ? { active: v.active, profiles: v.profiles.map((p) => ({ id: p.id, name: p.name })) } : null;
}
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
async function showProfile(store22, element) {
  try {
    const list = await store22.listProfiles();
    const current = list.profiles.find((p) => p.id === list.active);
    element.textContent = "Profile: " + current.name;
    element.hidden = list.profiles.length < 2;
  } catch {
    if (element) element.hidden = true;
  }
}
async function passkeyLabel(store22) {
  try {
    return passkeyLabelOf(await store22.currentProfile());
  } catch {
    return "QVault vault";
  }
}
function profilesPanel({ store: store22, lease, $: $2, document: doc = globalThis.document, onChange = () => {
} }) {
  const say = (text) => {
    $2("profiles-message").textContent = text;
  };
  async function change(fn, done) {
    let release;
    try {
      release = await lease();
    } catch {
      say("Lock QVault first, then try again.");
      return;
    }
    try {
      const text = await fn();
      say(text || done);
      await refresh2();
      try {
        onChange();
      } catch {
      }
    } catch (e) {
      say(e?.message || "That did not work.");
      try {
        await refresh2();
      } catch {
      }
    } finally {
      release();
    }
  }
  function line(profile, active, count) {
    const row = doc.createElement("li"), name = doc.createElement("strong"), state = doc.createElement("span"), actions = doc.createElement("span");
    row.className = "profile-item";
    actions.className = "profile-item-actions";
    name.textContent = profile.name;
    state.textContent = (profile.id === active ? "current \xB7 " : "") + (profile.saved ? "has a vault" : "no vault yet");
    const button = (label, run2) => {
      const b = doc.createElement("button");
      b.type = "button";
      b.textContent = label;
      b.dataset.profile = profile.id;
      b.dataset.action = label.toLowerCase();
      b.onclick = run2;
      actions.append(b);
    };
    if (profile.id !== active) button("Use", () => change(() => store22.selectProfile(profile.id), "Now working with \u201C" + profile.name + "\u201D."));
    button("Rename", () => {
      const typed = $2("profile-new-name").value.trim();
      if (!typed) {
        say("Type the new name in the field below, then press Rename.");
        return;
      }
      return change(async () => {
        await store22.renameProfile(profile.id, typed);
        $2("profile-new-name").value = "";
      }, "Renamed to \u201C" + typed + "\u201D.");
    });
    if (!profile.saved && count > 1) button("Remove", () => change(() => store22.removeProfile(profile.id), "\u201C" + profile.name + "\u201D was removed. " + passkeyLeft(profile)));
    row.append(name, state, actions);
    return row;
  }
  async function refresh2() {
    const list = await store22.listProfiles();
    $2("profiles-list").replaceChildren(...list.profiles.map((p) => line(p, list.active, list.profiles.length)));
  }
  $2("profile-form").onsubmit = (event) => {
    event.preventDefault();
    const typed = $2("profile-new-name").value;
    return change(async () => {
      const made = await store22.addProfile(typed);
      $2("profile-new-name").value = "";
      return "\u201C" + made.name + "\u201D was added and is now the current profile. Set up its vault below, or restore one.";
    });
  };
  return { refresh: refresh2 };
}
function passkeyRpId() {
  return globalThis.location?.protocol === "moz-extension:" ? "qvault.invalid" : void 0;
}
async function passkeySecret({ container = globalThis.navigator?.credentials, slots, signal }) {
  usable(container);
  const usableSlots = (slots || []).filter((s) => s?.type === "passkey");
  if (!usableSlots.length) throw new PasskeyError("no-passkey", "This vault has no passkey. Use the recovery key.");
  let assertion;
  try {
    assertion = await container.get({ ...signal ? { signal } : {}, publicKey: { ...passkeyRpId() ? { rpId: passkeyRpId() } : {}, challenge: bytes(32), allowCredentials: usableSlots.map((s) => ({ type: "public-key", id: fromBase642(s.credentialId, 1024) })), userVerification: "required", timeout: 12e4, extensions: { prf: { evalByCredential: Object.fromEntries(usableSlots.map((s) => [base64url(s.credentialId), { first: fromBase642(s.prfSalt, 32) }])) } } } });
  } catch (e) {
    throw failure(e);
  }
  const prf = copy(assertion?.getClientExtensionResults?.().prf?.results?.first);
  if (!prf || prf.length < 32) throw new PasskeyError("no-secret", NO_SECRET);
  return { prf, credentialId: assertion.rawId ? toBase642(new Uint8Array(assertion.rawId)) : null };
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
  const credentialId = toBase642(new Uint8Array(created.rawId)), prfSalt = toBase642(salt), results = created.getClientExtensionResults?.().prf;
  let prf = copy(results?.results?.first);
  if (prf && prf.length < 32) prf = null;
  if (!prf) {
    if (!results) throw new PasskeyError("no-secret", NO_SECRET);
    prf = (await passkeySecret({ container, slots: [{ type: "passkey", credentialId, prfSalt }] })).prf;
  }
  return { credentialId, prfSalt, prf };
}
function closeSelf(api = globalThis.chrome, fallback = () => globalThis.close?.()) {
  try {
    if (typeof api?.tabs?.getCurrent !== "function") return fallback();
    api.tabs.getCurrent((tab) => {
      try {
        if (!tab || !Number.isInteger(tab.id)) return fallback();
        if (!Number.isInteger(tab.windowId) || typeof api.windows?.get !== "function") return api.tabs.remove(tab.id, () => {
          void api.runtime?.lastError;
        });
        api.windows.get(tab.windowId, { populate: true }, (win) => {
          try {
            if (api.runtime?.lastError || !win) return fallback();
            if ((win.tabs || []).length <= 1) api.windows.remove(win.id, () => {
              void api.runtime?.lastError;
            });
            else api.tabs.remove(tab.id, () => {
              void api.runtime?.lastError;
            });
          } catch {
            fallback();
          }
        });
      } catch {
        fallback();
      }
    });
  } catch {
    fallback();
  }
}
function bucketHelp(error) {
  const known = error instanceof BucketSetupError ? help[error.code] : null;
  if (known) return { ...known, reference: error.status ? "Service response: HTTP " + error.status : "" };
  return { title: /Abort|Timeout/.test(error?.name || "") ? "QStorage did not respond in time" : "Cloud storage could not be prepared", steps: ["Check your connection and try again.", "If creation had already started, check the same bucket in QConsole first; its outcome may be unknown."], reference: "" };
}
function validateStorageCredentials2(value) {
  if (!value || typeof value.accessKey !== "string" || !value.accessKey || typeof value.secretKey !== "string" || !value.secretKey || typeof value.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(value.region) || typeof value.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value.bucket)) throw Error("Invalid saved cloud storage settings");
  return value;
}
function validateParticipantState2(state, keyId) {
  const bls = state?.kind === "bls", shareName = (bls ? "blskeyshare/" : "keyshare/") + keyId;
  if (!state || state.kind !== void 0 && !bls || state.version !== 1 || state.keyId !== keyId || typeof keyId !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId) || !/^[a-f0-9]{32}$/.test(state.sidecarId) || !Array.isArray(state.entries) || state.entries.length !== 2) throw Error("Invalid saved participant");
  const map = /* @__PURE__ */ new Map();
  for (const pair of state.entries) {
    if (!Array.isArray(pair) || pair.length !== 2 || !["identity", shareName].includes(pair[0]) || map.has(pair[0])) throw Error("Invalid saved participant entries");
    map.set(pair[0], fromBase642(pair[1], 65536));
  }
  const identity = JSON.parse(new TextDecoder().decode(map.get("identity"))), share = JSON.parse(new TextDecoder().decode(map.get(shareName)));
  if (identity.sidecarId !== state.sidecarId) throw Error("Saved participant identity mismatch");
  for (const field2 of ["identityPrivateX448", "identityPublicX448", "signedPreKeyPrivateX448", "signedPreKeyPublicX448", "signingPrivateEd448", "signingPublicEd448", "preKeySignature"]) if (typeof identity[field2] !== "string" || !/^([a-f0-9]{2}){32,128}$/.test(identity[field2])) throw Error("Incomplete saved participant identity");
  if (bls) {
    let ok = false;
    try {
      ok = share.curve === "BLS12-381" && Number.isInteger(share.partyId) && share.partyId >= 1 && share.partyId <= 16 && fromBase642(share.skShareB64, 32).length === 32 && fromBase642(share.verificationKeyB64, 48).length === 48;
    } catch {
    }
    if (!ok) throw Error("Invalid saved BLS share");
    return map;
  }
  if (fromBase642(share.n, 512).length !== 256 || fromBase642(share.e, 8).length === 0 || fromBase642(share.dShare, 2048).length === 0) throw Error("Invalid saved RSA share");
  return map;
}
function blsPublicKey(state) {
  try {
    if (state?.kind !== "bls" || !Array.isArray(state.entries)) return null;
    const entry = state.entries.find((e) => e?.[0] === "blskeyshare/" + state.keyId);
    if (!entry) return null;
    const raw = fromBase642(entry[1], 65536), key = JSON.parse(new TextDecoder().decode(raw)).verificationKeyB64;
    return typeof key === "string" && fromBase642(key, 48).length === 48 ? key : null;
  } catch {
    return null;
  }
}
function validateProfilePayload2(payload) {
  if (!payload || payload.version !== 1 || typeof payload.credentials?.accessKey !== "string" || !payload.credentials.accessKey || typeof payload.credentials?.secretKey !== "string" || !payload.credentials.secretKey || typeof payload.credentials.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(payload.credentials.region) || typeof payload.credentials.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(payload.credentials.bucket) || !Array.isArray(payload.participants)) throw Error("Invalid protected profile payload");
  if (payload.topology !== void 0 && !["hosted", "local"].includes(payload.topology) || payload.participants.length !== ({ hosted: 1, local: 0 }[payload.topology] ?? 2)) throw Error("Invalid protected profile payload");
  if (payload.topology === "local" && (payload.keyId !== "local" || payload.localKey === void 0)) throw Error("Invalid protected profile payload");
  for (const p of payload.participants) validateParticipantState2(p, payload.keyId);
  if (new Set(payload.participants.map((p) => p.sidecarId)).size !== payload.participants.length) throw Error("Duplicate participant identity");
  if (payload.storageCredentials) validateStorageCredentials2(payload.storageCredentials);
  if (payload.localKey !== void 0) {
    let raw;
    try {
      raw = fromBase642(payload.localKey, 32);
    } catch {
      throw Error("Invalid protected profile payload");
    }
    const size = raw.length;
    raw.fill(0);
    if (size !== 32) throw Error("Invalid protected profile payload");
  }
  return payload;
}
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
async function hmac(key, string) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder22.encode(key) : key,
    { name: "HMAC", hash: { name: "SHA-256" } },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", cryptoKey, encoder22.encode(string));
}
async function hash(content) {
  return crypto.subtle.digest("SHA-256", typeof content === "string" ? encoder22.encode(content) : content);
}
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
function location(credentials2, profileId, object) {
  if (!/^[a-f0-9-]{36}$/.test(profileId) || typeof object !== "string" || !object.startsWith("qvault/" + profileId + "/") || !/^[a-zA-Z0-9/._-]+$/.test(object) || object.split("/").some((s) => s === "" || s === "." || s === "..")) throw Error("Invalid cloud vault reference");
  return "https://qstorage.quilibrium.com/" + credentials2.bucket + "/" + object;
}
function client(c) {
  return new AwsClient({ accessKeyId: c.accessKey, secretAccessKey: c.secretKey, service: "s3", region: c.region, retries: 0 });
}
function aad(profileId, keyId, object, format = FORMAT3) {
  return enc.encode(JSON.stringify({ format, profileId, keyId, object }));
}
async function importLocalKey(localKey, usage) {
  let raw;
  try {
    raw = fromBase642(localKey, 32);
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
async function saveCloudVault({ credentials: credentials2, profileId, keyId, entries, peer, signal, localKey, cache, check = () => {
} }) {
  validateEntries(entries);
  const object = "qvault/" + profileId + "/" + crypto.randomUUID() + ".json";
  const bytes2 = enc.encode(JSON.stringify({ version: 1, entries }));
  if (bytes2.length > MAX22) throw Error("Password collection is too large");
  const keyBytes = crypto.getRandomValues(new Uint8Array(32)), nonce = crypto.getRandomValues(new Uint8Array(12));
  const format = localKey === void 0 ? FORMAT3 : FORMAT222;
  let inner = null;
  try {
    check();
    if (format === FORMAT222) {
      const local = await importLocalKey(localKey, "encrypt"), wrapNonce = crypto.getRandomValues(new Uint8Array(12));
      inner = new Uint8Array(60);
      inner.set(wrapNonce);
      inner.set(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: wrapAad(profileId, keyId, object) }, local, keyBytes)), 12);
      check();
    }
    const wrapped = await peer.call("encrypt", { keyId, value: toBase642(inner || keyBytes) });
    check();
    if (typeof wrapped.CiphertextBlob !== "string") throw Error("QKMS returned no wrapped key");
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, object, format) }, key, bytes2));
    check();
    const body = JSON.stringify({ format, profileId, keyId, wrappedKey: wrapped.CiphertextBlob, nonce: toBase642(nonce), ciphertext: toBase642(cipher) });
    const response = await client(credentials2).fetch(location(credentials2, profileId, object), { method: "PUT", body, headers: { "Content-Type": "application/json", "If-None-Match": "*" }, redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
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
async function loadCloudVault({ credentials: credentials2, profileId, keyId, reference, peer, signal, localKey, cache, check = () => {
} }) {
  if (!reference) return [];
  check();
  location(credentials2, profileId, reference.object);
  const download = async () => {
    const response = await client(credentials2).fetch(location(credentials2, profileId, reference.object), { method: "GET", redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
    check();
    if (!response.ok) throw Error("QStorage read HTTP " + response.status);
    const text2 = await response.text();
    check();
    if (text2.length > MAX22 * 2) throw Error("Cloud vault is too large");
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
  const v2 = record.format === FORMAT222;
  if (localKey !== void 0 && record.format === FORMAT3) throw Error("This cloud snapshot is not protected by the local vault key. It was rejected.");
  if (v2 && localKey === void 0) throw Error("This cloud snapshot needs the local vault key from its profile.");
  if (!v2 && record.format !== FORMAT3 || record.profileId !== profileId || record.keyId !== keyId || typeof record.wrappedKey !== "string" || record.wrappedKey.length > 16384) throw Error("Unexpected cloud vault");
  const nonce = fromBase642(record.nonce, 12);
  if (nonce.length !== 12) throw Error("Invalid cloud vault nonce");
  const local = v2 ? await importLocalKey(localKey, "decrypt") : null;
  const unwrapped = await peer.call("decrypt", { keyId, value: record.wrappedKey });
  check();
  let keyBytes;
  if (v2) {
    const blob = fromBase642(unwrapped.Plaintext, 60);
    try {
      if (blob.length !== 60) throw Error();
      keyBytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: wrapAad(profileId, keyId, reference.object) }, local, blob.subarray(12)));
    } catch {
      throw Error("The local vault key does not open this cloud snapshot.");
    } finally {
      blob.fill(0);
    }
  } else keyBytes = fromBase642(unwrapped.Plaintext, 32);
  if (keyBytes.length !== 32) throw Error("Invalid recovered vault key");
  let bytes2;
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    bytes2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, reference.object, record.format) }, key, fromBase642(record.ciphertext, MAX22 + 16)));
    check();
    const payload = JSON.parse(new TextDecoder().decode(bytes2));
    if (payload.version !== 1) throw Error("Unsupported password collection");
    return validateEntries(payload.entries);
  } finally {
    keyBytes.fill(0);
    bytes2?.fill(0);
  }
}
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
function secretOf(text) {
  const s = String(text).replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (s.length < 8 || s.length > 256 || [...s].some((c) => !ALPHABET22.includes(c))) throw Error(INVALID);
  return s;
}
function bytesOf(secret2) {
  const out = new Uint8Array(Math.floor(secret2.length * 5 / 8));
  let bits = 0, value = 0, i = 0;
  for (const c of secret2) {
    value = value << 5 | ALPHABET22.indexOf(c);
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
function oneOff(a, b) {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (a.length === b.length) return a.slice(i + 1) === b.slice(i + 1) || a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  const [long, short] = a.length > b.length ? [a, b] : [b, a];
  return long.slice(i + 1) === short.slice(i);
}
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
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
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
function getW(P) {
  return pointWindowSizes.get(P) || 1;
}
function assert0(n) {
  if (n !== _0n3)
    throw new Error("invalid wNAF");
}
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
async function hkdf(secret2, salt, info, length = 32) {
  const material = await crypto.subtle.importKey("raw", secret2, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc3.encode(info) }, material, length * 8));
}
async function protectedKeys(record, secret2) {
  const raw = await profileKeyBytes(record, secret2);
  try {
    const privateKey = await hkdf(raw, enc3.encode(record.profileId), INFO);
    return { publicKey: x25519.getPublicKey(privateKey), privateKey };
  } finally {
    raw.fill(0);
  }
}
async function sealPassword(publicKey, password, entryId) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw Error("Protected entries are not available until the vault is unlocked again.");
  if (typeof password !== "string" || !password || password.length > MAX3) throw Error("A protected entry needs a password");
  const secret2 = x25519.utils.randomPrivateKey(), ephemeral = x25519.getPublicKey(secret2), nonce = crypto.getRandomValues(new Uint8Array(12)), plain3 = enc3.encode(password);
  try {
    const key = await sealKey(x25519.getSharedSecret(secret2, publicKey), ephemeral, publicKey, "encrypt"), sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc3.encode(INFO + "|" + entryId) }, key, plain3));
    const out = new Uint8Array(1 + 32 + 12 + sealed.length);
    out[0] = VERSION2;
    out.set(ephemeral, 1);
    out.set(nonce, 33);
    out.set(sealed, 45);
    return toBase642(out);
  } finally {
    secret2.fill(0);
    plain3.fill(0);
  }
}
async function openPassword(keys, sealed, entryId) {
  let blob;
  try {
    blob = fromBase642(sealed, MAX3 * 4 + 64);
  } catch {
    throw Error(NO_OPEN3);
  }
  if (blob.length < 1 + 32 + 12 + 17 || blob[0] !== VERSION2) throw Error(NO_OPEN3);
  const ephemeral = blob.subarray(1, 33);
  let plain3;
  try {
    const key = await sealKey(x25519.getSharedSecret(keys.privateKey, ephemeral), ephemeral, keys.publicKey, "decrypt");
    plain3 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(33, 45), additionalData: enc3.encode(INFO + "|" + entryId) }, key, blob.subarray(45)));
    return new TextDecoder().decode(plain3);
  } catch {
    throw Error(NO_OPEN3);
  } finally {
    plain3?.fill(0);
  }
}
function sameOrigin(entry, origin) {
  try {
    return new URL(entry.url).origin === origin && new URL(origin).protocol === "https:";
  } catch {
    return false;
  }
}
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
async function ensurePrivateBucket({ credentials: credentials2, bucket, signal, onProgress = () => {
}, client: client2 }) {
  validateBucketName(bucket);
  if (!credentials2?.accessKey || !credentials2.secretKey || !/^[-a-z0-9]{1,64}$/.test(credentials2.region || "")) throw new BucketSetupError("credentials", "Enter your access key, secret key and region");
  const api = client2 || new AwsClient({ accessKeyId: credentials2.accessKey, secretAccessKey: credentials2.secretKey, service: "s3", region: credentials2.region, retries: 0 });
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
function serviceCredentials(value, storage) {
  if (!value?.accessKey || !value?.secretKey) throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
  try {
    return validateStorageCredentials2({ accessKey: value.accessKey, secretKey: value.secretKey, region: storage.region, bucket: storage.bucket });
  } catch {
    throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
  }
}
async function reopenWithRuntime({ record, secret: secret2, deviceId, signal }) {
  let candidate = record;
  const memory = { read: async () => candidate, getDeviceId: async () => deviceId, save: async (next, expected) => {
    if (candidate.revision !== expected) throw Error("Verification profile changed");
    candidate = next;
  } };
  const runtime = new VaultRuntime({ store: memory, lease: async () => () => {
  } }), cancel2 = () => runtime.lock();
  signal?.addEventListener("abort", cancel2, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase642(secret2.prf) });
    return await memory.read();
  } finally {
    signal?.removeEventListener("abort", cancel2);
    runtime.lock();
  }
}
async function readWithRuntime({ record, secret: secret2, deviceId, signal }) {
  const runtime = quietRuntime(memoryStore(record, deviceId)), cancel2 = () => runtime.lock();
  signal?.addEventListener("abort", cancel2, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase642(secret2.prf) });
    return structuredClone(runtime.entries);
  } finally {
    signal?.removeEventListener("abort", cancel2);
    runtime.lock();
  }
}
async function writeWithRuntime({ record, secret: secret2, entries, deviceId, signal }) {
  const memory = memoryStore(record, deviceId);
  let runtime = quietRuntime(memory);
  const cancel2 = () => runtime.lock();
  signal?.addEventListener("abort", cancel2, { once: true });
  try {
    signal?.throwIfAborted();
    await runtime.command({ action: "unlock", prf: toBase642(secret2.prf) });
    if (runtime.entries.length) throw Error("The new profile is not empty");
    if (entries.length) await runtime.commit(structuredClone(entries));
    runtime.lock();
    signal?.throwIfAborted();
    runtime = quietRuntime(memory);
    await runtime.command({ action: "unlock", prf: toBase642(secret2.prf) });
    if (!sameEntries2(runtime.entries, entries)) throw Error("The rewritten vault does not match");
    return await memory.read();
  } finally {
    signal?.removeEventListener("abort", cancel2);
    runtime.lock();
  }
}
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
async function monitorKey({ probe, onProgress = () => {
}, isCancelled = () => false, signal, timeoutMs = 18e4, intervalMs = 2e3 }) {
  if (signal?.aborted) return null;
  let stopped2 = false, timer, heartbeat, sleepTimer, onAbort;
  const start = Date.now();
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => {
      stopped2 = true;
      reject(Error("Key did not become ready within the monitoring deadline. Participant/finalization status is NOT VERIFIED. No automatic retry or new key was created."));
    }, timeoutMs);
  });
  heartbeat = setInterval(() => {
    if (!stopped2 && !isCancelled()) onProgress({ waiting: true, elapsedSeconds: Math.floor((Date.now() - start) / 1e3) });
  }, 1e4);
  const cancelled = new Promise((resolve) => {
    onAbort = () => {
      stopped2 = true;
      resolve(null);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
  const run2 = (async () => {
    while (!stopped2 && !isCancelled()) {
      const result = await probe();
      if (stopped2 || isCancelled()) return null;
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
    stopped2 = true;
    clearTimeout(timer);
    clearInterval(heartbeat);
    clearTimeout(sleepTimer);
    signal?.removeEventListener("abort", onAbort);
  }
}
async function createHostedKey({ credentials: credentials2, makePeer, signal, onProgress = () => {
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
    const started = await first.call("start", { credentials: credentials2, hosted: true, exportPrivateShareForTest: false, preparationBackend: "rust", ...kind }, 6e4);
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
    await observer.call("observe-start", { credentials: credentials2, keyId }, 15e3);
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
        recovered = fromBase642(unwrapped?.Plaintext, size);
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
      const wrapped = await keyPeer.call("encrypt", { keyId, value: toBase642(sample) }, bls ? 12e4 : 6e4);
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
      const again = await second.call("start", { credentials: credentials2, hosted: true, restore: participant, syncSession: true, ignoreTaskIds: baseline.ids, exportPrivateShareForTest: false, preparationBackend: "rust" }, 6e4);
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
function steps(active, { qkms = true, error = false } = {}) {
  currentStep = active;
  for (let n = 1; n <= 4; n++) $("step-" + n).className = "step" + (n === 3 && !qkms ? " skipped" : n < active ? " done" : n === active ? error ? " error" : " active" : "");
}
async function refresh() {
  const record = await store.read();
  mode = record ? "passkey" : "new";
  const state = states[mode], old = !!record && !isPasskeyProfile2(record);
  $("profile-state").textContent = state.badge;
  $("profile-title").textContent = state.title;
  $("profile-description").textContent = state.description;
  $("storage-heading").textContent = state.heading;
  $("storage-intro").textContent = state.intro;
  $("storage-submit-label").textContent = state.action;
  $("storage-saved").textContent = old ? "This vault was made by an older version without passkeys, which is no longer supported. Reset this device on the Backup & restore page, then set up a new vault." : state.saved;
  $("storage-saved").hidden = !(old || state.saved);
  const keep = mode !== "new";
  $("storage-form").hidden = old;
  $("storage-bucket").required = !keep;
  $("storage-access").required = !keep;
  $("storage-secret").required = !keep;
  $("storage-bucket").placeholder = keep ? "Leave blank to keep saved bucket" : "qvault-yourname";
  $("storage-access").placeholder = keep ? "Leave blank to keep saved access key" : "Access key ID";
  $("storage-secret").placeholder = keep ? "Leave blank to keep saved secret" : "Secret access key";
  showFinish();
  $("recovery-panel").hidden = !recoveryKey;
  $("storage-qkms-label").hidden = mode !== "new";
  $("storage-qkms-type-label").hidden = mode !== "new" || $("storage-qkms").checked !== true;
  $("storage-qkms-key").hidden = mode !== "new" || $("storage-qkms").checked !== true;
  $("setup-steps").hidden = mode !== "new" && !stepping;
  if (mode === "new" && !busy && !stepping) steps(0, { qkms: $("storage-qkms").checked === true });
  return record;
}
function logLine(text) {
  const li = document.createElement("li"), time = document.createElement("time"), span = document.createElement("span");
  time.textContent = (/* @__PURE__ */ new Date()).toLocaleTimeString();
  span.textContent = text;
  li.append(time, span);
  const list = $("storage-log");
  list.append(li);
  if (list.children.length > 300) list.firstElementChild?.remove?.();
  $("storage-activity").hidden = false;
}
function lockForm(value) {
  for (const id of ["storage-submit", "storage-access", "storage-secret", "storage-bucket", "storage-region", "storage-qkms", "storage-qkms-type", "storage-qkms-access", "storage-qkms-secret"]) $(id).disabled = value;
}
function plain2(text) {
  $("storage-status").className = "storage-error";
  $("storage-status").textContent = text;
  logLine("Stopped: " + text);
}
function errorMessage(error) {
  if (error instanceof SetupPasskeyError || error instanceof PasskeyError) {
    plain2(error.message + (error instanceof PasskeyError ? " Nothing was saved; you can try again." : ""));
    return;
  }
  if (!(error instanceof BucketSetupError) && mode === "new" && !/fetch|network/i.test(error?.message || "")) {
    plain2("Setup failed: " + (error?.message || "unexpected error") + " Nothing was saved.");
    return;
  }
  $("storage-status").className = "storage-error";
  const help2 = bucketHelp(error);
  $("storage-status").textContent = help2.title;
  for (const step of help2.steps) {
    const li = document.createElement("li");
    li.textContent = step;
    $("storage-next-steps").append(li);
  }
  $("storage-error-reference").textContent = help2.reference;
  $("storage-help").hidden = false;
}
function clearError() {
  $("storage-help").hidden = true;
  $("storage-next-steps").replaceChildren();
  $("storage-status").className = "";
}
function showRecovery(key) {
  recoveryKey = key;
  $("recovery-key-text").textContent = key;
  $("recovery-ack").checked = false;
  $("recovery-note").textContent = "";
  $("recovery-panel").hidden = false;
}
function clearRecovery() {
  recoveryKey = "";
  $("recovery-key-text").textContent = "";
  $("recovery-panel").hidden = true;
}
function showFinish() {
  $("finish-panel").hidden = !finished;
  for (const id of ["storage-form", "storage-heading", "storage-intro"]) $(id).hidden = finished;
  if (finished) $("storage-saved").hidden = true;
}
var FORMAT22, MAX2, encoder2, decoder2, toBase642, isPasskeyProfile2, sized2, ALPHABET2, NO_OPEN2, slotAad2, aad22, KINDS2, NAMES2, GENERATOR_DEFAULT2, GENERATOR_MIN2, GENERATOR_MAX2, alphabetOf, DB2, STORE2, KEY2, LOCK_MINUTES2, INDEX2, DEFAULT_ID2, DEFAULT_NAME2, MAX_PROFILES2, SLOT_KEYS2, prefixOf2, ProfileStore2, passkeyLabelOf, passkeyLeft, PasskeyError, bytes, failure, copy, base64url, usable, NO_SECRET, help, BucketSetupError, storageCredentialsFor, encoder22, HOST_SERVICES, UNSIGNABLE_HEADERS, AwsClient, AwsV4Signer, HEX_CHARS, FORMAT, SyncUnavailable, SyncConflict, sleep, SyncTransport, FORMAT3, FORMAT222, MAX22, enc, wrapAad, cached, remember, SingleDeviceSession, fields, optional, canonical, SyncSession, LocalKeyPeer, enc2, LABEL, VERSION, SALT, NONCE, INNER, BLOB, NO_OPEN22, BlsKeyPeer, ALPHABET22, HASHES, INVALID, plain, query, COMMON, LEET, core, repeats, run, pool, SECOND, SAME, look, parts, crypto2, hasHexBuiltin, hexes, asciis, Hash, HashMD, SHA512_IV, U32_MASK64, _32n, shrSH, shrSL, rotrSH, rotrSL, rotrBH, rotrBL, add3L, add3H, add4L, add4H, add5L, add5H, K512, SHA512_Kh, SHA512_Kl, SHA512_W_H, SHA512_W_L, SHA512, sha512, _0n, _1n, isPosBig, bitMask, notImplemented, _0n2, _1n2, _2n, _3n, _4n, _5n, _7n, _8n, _9n, _16n, isNegativeLE, FIELD_FIELDS, _0n3, _1n3, pointPrecomputes, pointWindowSizes, wNAF, _0n4, _1n4, _2n2, _8n2, PrimeEdwardsPoint, _0n5, _1n5, _2n3, _0n6, _1n6, _2n4, _3n2, _5n2, _8n3, ed25519_CURVE_p, ed25519_CURVE, ED25519_SQRT_M1, Fp, Fn, ed25519Defaults, ed25519, x25519, SQRT_M1, SQRT_AD_MINUS_ONE, INVSQRT_A_MINUS_D, ONE_MINUS_D_SQ, D_MINUS_ONE_SQ, invertSqrt, MAX_255B, bytes255ToNumberLE, _RistrettoPoint, enc3, INFO, VERSION2, MAX3, NO_OPEN3, sealKey, extras, BrowserParticipant, VaultRuntime, SetupPasskeyError, quietRuntime, memoryStore, sameEntries2, SetupPasskeyVault, SetupVaultError, clean2, REMOTE_NOTE, CHECK_FAILED, $, store, passkeyVault, busy, mode, recoveryKey, sessionAbort, texts, states, STEP, stepping, currentStep, finished, lastQkms;
var init_setup = __esm({
  "dist/setup.js"() {
    FORMAT22 = "qvault-profile-v2";
    MAX2 = 4 * 1024 * 1024;
    encoder2 = new TextEncoder();
    decoder2 = new TextDecoder();
    toBase642 = (b) => {
      let s = "";
      for (const n of b) s += String.fromCharCode(n);
      return btoa(s);
    };
    isPasskeyProfile2 = (record) => record?.format === FORMAT22;
    sized2 = (value, size) => {
      try {
        return fromBase642(value, size).length === size;
      } catch {
        return false;
      }
    };
    ALPHABET2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    NO_OPEN2 = "This passkey or recovery key does not open the saved vault";
    slotAad2 = (profileId, slot) => encoder2.encode(JSON.stringify({ format: FORMAT22, purpose: "profile-key", profileId, type: slot.type, credentialId: slot.credentialId ?? null, prfSalt: slot.prfSalt ?? null }));
    aad22 = (record) => encoder2.encode(JSON.stringify({ format: FORMAT22, profileId: record.profileId, revision: record.revision }));
    KINDS2 = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!@#$%*-_" };
    NAMES2 = Object.keys(KINDS2);
    GENERATOR_DEFAULT2 = Object.freeze({ length: 24, lower: true, upper: true, digits: true, symbols: true });
    GENERATOR_MIN2 = 8;
    GENERATOR_MAX2 = 64;
    alphabetOf = (o) => NAMES2.filter((name) => o[name]).map((name) => KINDS2[name]).join("");
    DB2 = "qvault-protected";
    STORE2 = "profiles";
    KEY2 = "active";
    LOCK_MINUTES2 = [1, 5, 15, 30];
    INDEX2 = "profiles-index";
    DEFAULT_ID2 = "default";
    DEFAULT_NAME2 = "Main";
    MAX_PROFILES2 = 8;
    SLOT_KEYS2 = [KEY2, "device-id", "setup-storage", "snapshot-cache", "sync-capability", "notification-binding"];
    prefixOf2 = (id) => id === DEFAULT_ID2 ? "" : "p:" + id + ":";
    ProfileStore2 = class {
      constructor(idb2 = globalThis.indexedDB) {
        this.idb = idb2;
      }
      async db() {
        if (!this.idb) throw Error("Protected browser storage is unavailable");
        return new Promise((resolve, reject) => {
          const r = this.idb.open(DB2, 1);
          r.onupgradeneeded = () => r.result.createObjectStore(STORE2);
          r.onerror = () => reject(Error("Could not open protected browser storage"));
          r.onblocked = () => reject(Error("Close other QVault tabs before opening storage"));
          r.onsuccess = () => resolve(r.result);
        });
      }
      // ---- profiles
      async index() {
        return validIndex2(await this.value(INDEX2)) || { active: DEFAULT_ID2, profiles: [{ id: DEFAULT_ID2, name: DEFAULT_NAME2 }] };
      }
      async prefix() {
        return prefixOf2((await this.index()).active);
      }
      async currentProfile() {
        const i = await this.index(), p = i.profiles.find((p2) => p2.id === i.active);
        return { id: p.id, name: p.name };
      }
      async listProfiles() {
        const i = await this.index(), db = await this.db();
        try {
          const saved = await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readonly"), store22 = tx.objectStore(STORE2), out = /* @__PURE__ */ new Map();
            for (const p of i.profiles) {
              const r = store22.get(prefixOf2(p.id) + KEY2);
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
        const clean3 = profileName2(name), i = await this.index();
        if (i.profiles.length >= MAX_PROFILES2) throw Error("This browser holds at most " + MAX_PROFILES2 + " profiles.");
        if (i.profiles.some((p) => p.name.toLowerCase() === clean3.toLowerCase())) throw Error("There is already a profile with this name.");
        const profile = { id: crypto.randomUUID(), name: clean3 };
        await this.put(INDEX2, { active: profile.id, profiles: [...i.profiles, profile] });
        return profile;
      }
      async selectProfile(id) {
        const i = await this.index();
        if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
        await this.put(INDEX2, { ...i, active: id });
      }
      async renameProfile(id, name) {
        const clean3 = profileName2(name), i = await this.index();
        if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
        if (i.profiles.some((p) => p.id !== id && p.name.toLowerCase() === clean3.toLowerCase())) throw Error("There is already a profile with this name.");
        await this.put(INDEX2, { ...i, profiles: i.profiles.map((p) => p.id === id ? { id, name: clean3 } : p) });
      }
      // Only a profile without a vault can be removed (reset it first), and one profile always stays.
      async removeProfile(id) {
        const i = await this.index();
        if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
        if (i.profiles.length < 2) throw Error("This is the only profile; it cannot be removed.");
        const db = await this.db();
        try {
          await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readwrite"), store22 = tx.objectStore(STORE2), r = store22.get(prefixOf2(id) + KEY2);
            let held2 = false;
            r.onsuccess = () => {
              if (r.result) {
                held2 = true;
                tx.abort();
                return;
              }
              for (const k of SLOT_KEYS2) store22.delete(prefixOf2(id) + k);
              const profiles = i.profiles.filter((p) => p.id !== id);
              store22.put({ active: i.active === id ? profiles[0].id : i.active, profiles }, INDEX2);
            };
            tx.oncomplete = resolve;
            tx.onabort = () => reject(Error(held2 ? "This profile still has a vault. Reset it on the Backup & restore page first." : "Profile removal aborted"));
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
            const tx = db.transaction(STORE2, "readwrite"), store22 = tx.objectStore(STORE2), r = store22.get(P + "device-id");
            let value;
            r.onsuccess = () => {
              value = r.result;
              if (!value) {
                value = crypto.randomUUID();
                store22.put(value, P + "device-id");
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
            const tx = db.transaction(STORE2, "readonly"), r = tx.objectStore(STORE2).get(P + KEY2);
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
        validateEnvelope2(record);
        const P = await this.prefix(), db = await this.db();
        try {
          await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readwrite"), store22 = tx.objectStore(STORE2), r = store22.get(P + KEY2);
            let conflict = false;
            r.onsuccess = () => {
              const current = r.result;
              if ((current?.revision ?? null) !== expectedRevision) {
                conflict = true;
                tx.abort();
                return;
              }
              store22.put(record, P + KEY2);
              store22.delete(P + "setup-storage");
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
        if (SLOT_KEYS2.includes(key)) key = await this.prefix() + key;
        const db = await this.db();
        try {
          return await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readonly"), r = tx.objectStore(STORE2).get(key);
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
        if (SLOT_KEYS2.includes(key)) key = await this.prefix() + key;
        const db = await this.db();
        try {
          await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readwrite");
            tx.objectStore(STORE2).put(value, key);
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
          return v ? generatorOptions2(v) : null;
        } catch {
          return null;
        }
      }
      async writeGenerator(v) {
        await this.put("generator", generatorOptions2(v));
      }
      async readLockMinutes() {
        const v = await this.value("lock-minutes");
        return LOCK_MINUTES2.includes(v) ? v : null;
      }
      async writeLockMinutes(v) {
        if (!LOCK_MINUTES2.includes(v)) throw Error("Invalid lock time");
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
      async writeCapability({ profileId, bucket, region, mode: mode2, checkedAt }) {
        if (typeof profileId !== "string" || typeof bucket !== "string" || typeof region !== "string" || !["shared", "single"].includes(mode2) || !Number.isFinite(checkedAt)) throw Error("Invalid capability record");
        await this.put("sync-capability", { profileId, bucket, region, mode: mode2, checkedAt });
      }
      async reset(expectedRevision, kind = "profile") {
        if (typeof expectedRevision !== "string" || !/^[a-f0-9-]{36}$/.test(expectedRevision)) throw Error("Refresh Setup before resetting this device");
        const P = await this.prefix(), db = await this.db();
        try {
          await new Promise((resolve, reject) => {
            const tx = db.transaction(STORE2, "readwrite"), store22 = tx.objectStore(STORE2), r = store22.get(P + (kind === "settings" ? "setup-storage" : KEY2));
            let conflict = false;
            r.onsuccess = () => {
              if (r.result?.revision !== expectedRevision) {
                conflict = true;
                tx.abort();
                return;
              }
              const active = store22.get(P + KEY2);
              active.onsuccess = () => {
                if (kind === "settings" && active.result) {
                  conflict = true;
                  tx.abort();
                  return;
                }
                for (const k of SLOT_KEYS2) store22.delete(P + k);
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
    passkeyLabelOf = (profile) => profile?.id === "default" || !profile ? "QVault vault" : "QVault vault \xB7 " + profile.name;
    passkeyLeft = (profile) => "A passkey made for it (\u201C" + passkeyLabelOf(profile) + "\u201D, or an earlier name of the profile) stays in your password manager; delete it there if you no longer need it.";
    PasskeyError = class extends Error {
      constructor(code, message) {
        super(message);
        this.code = code;
      }
    };
    bytes = (n) => crypto.getRandomValues(new Uint8Array(n));
    failure = (e) => e instanceof PasskeyError ? e : e?.name === "AbortError" ? new PasskeyError("withdrawn", "The passkey request was withdrawn.") : e?.name === "NotAllowedError" ? new PasskeyError("cancelled", "The passkey request was cancelled or timed out.") : new PasskeyError("failed", "The passkey request failed (" + (typeof e?.name === "string" && /^[A-Za-z]{1,40}$/.test(e.name) ? e.name : "Error") + ").");
    copy = (value) => value ? new Uint8Array(value.buffer ? value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) : value.slice(0)) : null;
    base64url = (b64) => b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    usable = (container) => {
      if (typeof container?.create !== "function" || typeof container?.get !== "function") throw new PasskeyError("unavailable", "This browser does not offer passkeys to the extension.");
    };
    NO_SECRET = "This passkey provider does not return the secret QVault needs. Choose a different provider, such as iCloud Keychain or the browser profile.";
    help = {
      "create-denied": { title: "Bucket creation is not allowed", steps: ["Give this access key permission to create buckets in QConsole, then try again.", "Alternatively, create a private bucket manually in QConsole \u2192 Services \u2192 QStorage \u2192 Create Bucket. Enter the same bucket name here afterwards."] },
      "inspect-denied": { title: "QVault cannot check this bucket", steps: ["Check the access key and secret, and make sure they belong to the intended QConsole account.", "Allow this key to inspect the bucket. No creation request was sent. You can also check the bucket manually in QConsole."] },
      "authentication": { title: "QStorage could not verify your access details", steps: ["Check that the access key ID and secret key were copied correctly and are still active.", "Use a QConsole access key and its secret, not a browser Client API Key. Changing bucket permissions will not fix incorrect credentials."] },
      "clock": { title: "The device time could not be verified", steps: ["Enable automatic date and time on this device, then try again."] },
      "name-taken": { title: "This bucket name is already taken", steps: ["Choose a different, unique name, for example a name beginning with your own project name.", "No existing bucket or its settings were changed."] },
      "unconfirmed": { title: "Bucket creation could not be confirmed", steps: ["Check the same bucket in QConsole before starting again. It may already have been created.", "No automatic creation retry was made. Check your connection, then try the same name again."] },
      "verify-denied": { title: "The bucket was accepted, but access is not confirmed", steps: ["Check the same bucket in QConsole. Do not create another name just to retry.", "Allow this access key to inspect the bucket, then check it again here."] },
      "invalid-name": { title: "Check the bucket name", steps: ["Enter only the name: 3\u201363 lowercase letters, numbers, dots or hyphens. Do not enter a URL or folder path.", "The name must not look like an IP address or contain consecutive dots."] },
      "credentials": { title: "Access details are missing", steps: ["Enter the access key, secret key and region from QConsole."] },
      "quota": { title: "The account cannot create more buckets", steps: ["Check the account\u2019s bucket limit in QConsole, or ask the account administrator. An existing private bucket can be used instead."] },
      "check-failed": { title: "QStorage could not be checked", steps: ["Check your connection and the region setting, then try again.", "No bucket creation request was sent. If the service is unavailable, try later."] },
      "create-failed": { title: "The bucket could not be created", steps: ["Check the bucket name, region and access permissions in QConsole.", "You can create a private bucket manually in QConsole and then check it here."] }
    };
    BucketSetupError = class extends Error {
      constructor(code, message, status) {
        super(message);
        this.name = "BucketSetupError";
        this.code = code;
        this.status = status;
      }
    };
    storageCredentialsFor = (payload) => validateStorageCredentials2(payload.storageCredentials || payload.credentials);
    encoder22 = new TextEncoder();
    HOST_SERVICES = {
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
    UNSIGNABLE_HEADERS = /* @__PURE__ */ new Set([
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
    AwsClient = class {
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
    AwsV4Signer = class {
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
    HEX_CHARS = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"];
    FORMAT = "qvault-sync-head-v1";
    SyncUnavailable = class extends Error {
      constructor(message) {
        super(message);
        this.name = "SyncUnavailable";
        this.code = "SYNC_UNAVAILABLE";
      }
    };
    SyncConflict = class extends Error {
      constructor() {
        super("Cloud state changed. Retrying the merge.");
        this.name = "SyncConflict";
      }
    };
    sleep = (ms, signal) => new Promise((resolve, reject) => {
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
    SyncTransport = class {
      constructor({ credentials: credentials2, profileId, keyId, handle, fetcher, now = () => Date.now(), leaseWaitMs = 6e4, leaseTtlMs = 3e5, operationMs = 12e4 }) {
        if (!/^[a-f0-9-]{36}$/.test(profileId)) throw Error("Invalid sync profile");
        Object.assign(this, { credentials: credentials2, profileId, keyId, handle, now, leaseWaitMs, leaseTtlMs, operationMs });
        this.prefix = "qvault/" + profileId + "/sync/v1/";
        this.fetcher = fetcher || new AwsClient({ accessKeyId: credentials2.accessKey, secretAccessKey: credentials2.secretKey, service: "s3", region: credentials2.region, retries: 0 });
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
          return { format: FORMAT, profileId: this.profileId, keyId: this.keyId, nonce: toBase642(nonce), ciphertext: toBase642(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: this.aad() }, this.handle.key, bytes2))) };
        } finally {
          bytes2.fill(0);
        }
      }
      async decode(record) {
        if (record.format !== FORMAT || record.profileId !== this.profileId || record.keyId !== this.keyId || fromBase642(record.nonce, 12).length !== 12) throw Error("Unexpected cloud sync head");
        let bytes2;
        try {
          bytes2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase642(record.nonce), additionalData: this.aad() }, this.handle.key, fromBase642(record.ciphertext, 65536)));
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
    FORMAT3 = "qvault-passwords-v1";
    FORMAT222 = "qvault-passwords-v2";
    MAX22 = 1024 * 1024;
    enc = new TextEncoder();
    wrapAad = (profileId, keyId, object) => enc.encode(JSON.stringify({ format: FORMAT222, purpose: "key-wrap", profileId, keyId, object }));
    cached = async (cache, object) => {
      try {
        const text = await cache?.get?.(object);
        return typeof text === "string" && text.length <= MAX22 * 2 ? text : null;
      } catch {
        return null;
      }
    };
    remember = async (cache, object, text) => {
      try {
        await cache?.put?.(object, text);
      } catch {
      }
    };
    SingleDeviceSession = class {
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
    fields = ["title", "url", "username", "password", "note", "totp", "sealed"];
    optional = /* @__PURE__ */ new Set(["note", "totp", "sealed"]);
    canonical = (e) => e ? JSON.stringify([e.id, ...fields.map((k) => e[k] ?? "")]) : "null";
    SyncSession = class {
      constructor({ transport, cache, store: store22, recordRevision, handle, payload, deviceId, peer, withMpc, check = () => {
      }, signal, onLost = () => {
      }, load = loadCloudVault, save = saveCloudVault }) {
        Object.assign(this, { transport, cache, store: store22, recordRevision, handle, payload, deviceId, peer, withMpc, check, signal, onLost, load, save });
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
    LocalKeyPeer = class {
      constructor() {
        this.closed = false;
      }
      async call(action, { value } = {}) {
        if (this.closed) throw Error("Vault locked");
        if (action !== "encrypt" && action !== "decrypt") throw Error("Unsupported local key operation");
        let raw;
        try {
          raw = fromBase642(value, 60);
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
    enc2 = new TextEncoder();
    LABEL = "qvault-bls-wrap-v1";
    VERSION = 1;
    SALT = 32;
    NONCE = 12;
    INNER = 60;
    BLOB = 1 + SALT + NONCE + INNER + 16;
    NO_OPEN22 = "The QKMS key layer does not open this cloud snapshot.";
    BlsKeyPeer = class {
      // cache:false asks for a signature on every use; setup uses it to prove that a fresh signature opens what was written.
      // publicKey: the key's public key from the saved key share (see blsPublicKey). Every signature is checked against it before
      // it is used: a wrong signature would otherwise become a wrapping key that can never be made again, and the copy saved under it would be lost.
      constructor(inner, keyId, { cache = true, publicKey } = {}) {
        let size = 0;
        try {
          size = typeof publicKey === "string" ? fromBase642(publicKey, 48).length : 0;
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
        const id = toBase642(salt);
        if (this.cache && this.keys.has(id)) return this.keys.get(id);
        const head = enc2.encode(LABEL + "\n" + this.keyId + "\n"), message = new Uint8Array(head.length + SALT);
        message.set(head);
        message.set(salt, head.length);
        const answer = await this.inner.call("bls-sign", { keyId: this.keyId, value: toBase642(message) }, 12e4);
        if (this.closed) throw Error("Vault locked");
        let signature;
        try {
          signature = fromBase642(answer?.Signature, 512);
        } catch {
          throw Error("QKMS returned no usable signature.");
        }
        try {
          if (signature.length !== 96) throw Error("QKMS returned no usable signature.");
          const checked = await this.inner.call("bls-verify", { publicKey: this.publicKey, message: toBase642(message), signature: toBase642(signature) }, 6e4);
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
            raw = fromBase642(args.value, INNER);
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
            return { CiphertextBlob: toBase642(blob2) };
          } finally {
            raw.fill(0);
          }
        }
        let blob;
        try {
          blob = fromBase642(args.value, BLOB);
        } catch {
          throw Error(NO_OPEN22);
        }
        if (blob.length !== BLOB) throw Error(NO_OPEN22);
        if (blob[0] !== VERSION) throw Error("Unsupported QKMS key layer version.");
        const key = await this.wrapKey(blob.subarray(1, 1 + SALT));
        let plain3;
        try {
          plain3 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1 + SALT, 1 + SALT + NONCE), additionalData: aad3 }, key, blob.subarray(1 + SALT + NONCE)));
        } catch {
          throw Error(NO_OPEN22);
        }
        try {
          return { Plaintext: toBase642(plain3) };
        } finally {
          plain3.fill(0);
        }
      }
      stop() {
        this.closed = true;
        this.keys.clear();
        this.inner.stop();
      }
    };
    ALPHABET22 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    HASHES = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };
    INVALID = "This is not a valid one-time code setup key.";
    plain = (p) => p.algorithm === "SHA1" && p.digits === 6 && p.period === 30;
    query = (p) => "secret=" + p.secret + (plain(p) ? "" : "&algorithm=" + p.algorithm + "&digits=" + p.digits + "&period=" + p.period);
    COMMON = /* @__PURE__ */ new Set(["password", "passwort", "jelszo", "123456", "1234567", "12345678", "123456789", "1234567890", "qwerty", "qwertz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1q2w3e4r", "1qaz2wsx", "abc123", "letmein", "welcome", "admin", "administrator", "login", "iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball", "master", "shadow", "superman", "batman", "trustno1", "starwars", "secret", "changeme", "default", "guest", "root", "test", "summer", "winter", "spring", "autumn", "hello", "freedom", "whatever", "computer", "internet", "michael", "jordan", "charlie", "passw0rd", "p@ssw0rd", "p@ssword", "pa55word"]);
    LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
    core = (p) => {
      const trimmed = p.toLowerCase().replace(/^[^a-z@$]+/, "").replace(/[^a-z]+$/, "");
      return [trimmed, [...trimmed].map((c) => LEET[c] ?? c).join("")];
    };
    repeats = (p) => {
      for (let n = 1; n <= 4 && n * 2 <= p.length; n++) {
        const unit = p.slice(0, n);
        if (unit.repeat(Math.ceil(p.length / n)).slice(0, p.length) === p) return true;
      }
      return false;
    };
    run = (p) => {
      if (p.length < 3) return false;
      const step = p.charCodeAt(1) - p.charCodeAt(0);
      if (Math.abs(step) !== 1) return false;
      for (let i = 2; i < p.length; i++) if (p.charCodeAt(i) - p.charCodeAt(i - 1) !== step) return false;
      return true;
    };
    pool = (p) => (/[a-z]/.test(p) ? 26 : 0) + (/[A-Z]/.test(p) ? 26 : 0) + (/[0-9]/.test(p) ? 10 : 0) + (/[^a-zA-Z0-9\s]/.test(p) && /[\x21-\x7e]/.test(p.replace(/[a-zA-Z0-9]/g, "")) ? 33 : 0) + (/\s/.test(p) ? 1 : 0) + (/[^\x00-\x7f]/.test(p) ? 100 : 0);
    SECOND = /* @__PURE__ */ new Set(["co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "gob", "nom"]);
    SAME = { "0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "l", "\u0458": "j", "\u0455": "s", "\u04BB": "h", "\u0501": "d", "\u0261": "g", "\u0131": "l", "\u03B1": "a", "\u03BF": "o", "\u03C1": "p", "\u03BD": "v", "\u03C4": "t" };
    look = (text) => [...text.normalize("NFKD").replace(/[̀-ͯ]/g, "")].map((c) => SAME[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");
    parts = (origin) => {
      try {
        const u = new URL(origin);
        if (u.protocol !== "https:") return null;
        const host = u.hostname.toLowerCase(), name = siteName(host), shown = name.split(".").map(decodeLabel), label = shown[0];
        return { host, name, label, seen: look(label), ending: shown.slice(1).join(".") };
      } catch {
        return null;
      }
    };
    crypto2 = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;
    hasHexBuiltin = /* @__PURE__ */ (() => (
      // @ts-ignore
      typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
    ))();
    hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
    asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
    Hash = class {
    };
    HashMD = class extends Hash {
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
        const { blockLen, buffer, length, finished: finished2, destroyed, pos } = this;
        to.destroyed = destroyed;
        to.finished = finished2;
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
    SHA512_IV = /* @__PURE__ */ Uint32Array.from([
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
    U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
    _32n = /* @__PURE__ */ BigInt(32);
    shrSH = (h, _l, s) => h >>> s;
    shrSL = (h, l, s) => h << 32 - s | l >>> s;
    rotrSH = (h, l, s) => h >>> s | l << 32 - s;
    rotrSL = (h, l, s) => h << 32 - s | l >>> s;
    rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
    rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
    add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
    add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
    add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
    add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
    add5L = (Al, Bl, Cl, Dl, El2) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El2 >>> 0);
    add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;
    K512 = /* @__PURE__ */ (() => split([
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
    SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
    SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
    SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
    SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
    SHA512 = class extends HashMD {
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
        const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El: El2, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El2, Fh, Fl, Gh, Gl, Hh, Hl];
      }
      // prettier-ignore
      set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El2, Fh, Fl, Gh, Gl, Hh, Hl) {
        this.Ah = Ah | 0;
        this.Al = Al | 0;
        this.Bh = Bh | 0;
        this.Bl = Bl | 0;
        this.Ch = Ch | 0;
        this.Cl = Cl | 0;
        this.Dh = Dh | 0;
        this.Dl = Dl | 0;
        this.Eh = Eh | 0;
        this.El = El2 | 0;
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
        let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El: El2, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        for (let i = 0; i < 80; i++) {
          const sigma1h = rotrSH(Eh, El2, 14) ^ rotrSH(Eh, El2, 18) ^ rotrBH(Eh, El2, 41);
          const sigma1l = rotrSL(Eh, El2, 14) ^ rotrSL(Eh, El2, 18) ^ rotrBL(Eh, El2, 41);
          const CHIh = Eh & Fh ^ ~Eh & Gh;
          const CHIl = El2 & Fl ^ ~El2 & Gl;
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
          Fl = El2 | 0;
          ({ h: Eh, l: El2 } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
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
        ({ h: Eh, l: El2 } = add(this.Eh | 0, this.El | 0, Eh | 0, El2 | 0));
        ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
        ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
        ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
        this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El2, Fh, Fl, Gh, Gl, Hh, Hl);
      }
      roundClean() {
        clean(SHA512_W_H, SHA512_W_L);
      }
      destroy() {
        clean(this.buffer);
        this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
      }
    };
    sha512 = /* @__PURE__ */ createHasher(() => new SHA512());
    _0n = /* @__PURE__ */ BigInt(0);
    _1n = /* @__PURE__ */ BigInt(1);
    isPosBig = (n) => typeof n === "bigint" && _0n <= n;
    bitMask = (n) => (_1n << BigInt(n)) - _1n;
    notImplemented = () => {
      throw new Error("not implemented");
    };
    _0n2 = BigInt(0);
    _1n2 = BigInt(1);
    _2n = /* @__PURE__ */ BigInt(2);
    _3n = /* @__PURE__ */ BigInt(3);
    _4n = /* @__PURE__ */ BigInt(4);
    _5n = /* @__PURE__ */ BigInt(5);
    _7n = /* @__PURE__ */ BigInt(7);
    _8n = /* @__PURE__ */ BigInt(8);
    _9n = /* @__PURE__ */ BigInt(9);
    _16n = /* @__PURE__ */ BigInt(16);
    isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
    FIELD_FIELDS = [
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
    _0n3 = BigInt(0);
    _1n3 = BigInt(1);
    pointPrecomputes = /* @__PURE__ */ new WeakMap();
    pointWindowSizes = /* @__PURE__ */ new WeakMap();
    wNAF = class {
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
    _0n4 = BigInt(0);
    _1n4 = BigInt(1);
    _2n2 = BigInt(2);
    _8n2 = BigInt(8);
    PrimeEdwardsPoint = class {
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
    _0n5 = BigInt(0);
    _1n5 = BigInt(1);
    _2n3 = BigInt(2);
    _0n6 = /* @__PURE__ */ BigInt(0);
    _1n6 = BigInt(1);
    _2n4 = BigInt(2);
    _3n2 = BigInt(3);
    _5n2 = BigInt(5);
    _8n3 = BigInt(8);
    ed25519_CURVE_p = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
    ed25519_CURVE = /* @__PURE__ */ (() => ({
      p: ed25519_CURVE_p,
      n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
      h: _8n3,
      a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
      d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
      Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
      Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
    }))();
    ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
    Fp = /* @__PURE__ */ (() => Field(ed25519_CURVE.p, { isLE: true }))();
    Fn = /* @__PURE__ */ (() => Field(ed25519_CURVE.n, { isLE: true }))();
    ed25519Defaults = /* @__PURE__ */ (() => ({
      ...ed25519_CURVE,
      Fp,
      hash: sha512,
      adjustScalarBytes,
      // dom2
      // Ratio of u to v. Allows us to combine inversion and square root. Uses algo from RFC8032 5.1.3.
      // Constant-time, u/√v
      uvRatio
    }))();
    ed25519 = /* @__PURE__ */ (() => twistedEdwards(ed25519Defaults))();
    x25519 = /* @__PURE__ */ (() => {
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
    SQRT_M1 = ED25519_SQRT_M1;
    SQRT_AD_MINUS_ONE = /* @__PURE__ */ BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
    INVSQRT_A_MINUS_D = /* @__PURE__ */ BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
    ONE_MINUS_D_SQ = /* @__PURE__ */ BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
    D_MINUS_ONE_SQ = /* @__PURE__ */ BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
    invertSqrt = (number) => uvRatio(_1n6, number);
    MAX_255B = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    bytes255ToNumberLE = (bytes2) => ed25519.Point.Fp.create(bytesToNumberLE(bytes2) & MAX_255B);
    _RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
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
    enc3 = new TextEncoder();
    INFO = "qvault-protected-entry-v1";
    VERSION2 = 1;
    MAX3 = 4096;
    NO_OPEN3 = "This protected password could not be opened.";
    sealKey = async (shared, ephemeral, publicKey, usage) => {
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
    extras = (e) => ({ ...e?.note ? { note: e.note } : {}, ...e?.totp ? { totp: e.totp } : {} });
    BrowserParticipant = class {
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
    VaultRuntime = class {
      constructor({ store: store22 = new ProfileStore2(), lease = acquireProfileLease, makePeer = () => new BrowserParticipant(), load = loadCloudVault, save = saveCloudVault, makeTransport = (o) => new SyncTransport(o), makeSync = (o) => new SyncSession(o), now = () => Date.now(), idleMs = 3e5, syncIntervalMs = 2e4, notifications = null, onChange = null, onState = null, onCopied = null } = {}) {
        Object.assign(this, { store: store22, lease, makePeer, load, save, makeTransport, makeSync, now, idleMs, syncIntervalMs, notifications, onChange, onState, onCopied });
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
        return { unlocked: !!this.handle, saved, ...listed ? { profile: (({ id, name }) => ({ id, name }))(listed.profiles.find((p) => p.id === listed.active)), profiles: listed.profiles } : {}, confirmReveal: await this.store.readConfirmReveal?.() ?? true, clipboardClear: await this.store.readClipboardClear?.() ?? true, generator: await this.store.readGenerator?.() ?? { ...GENERATOR_DEFAULT2 }, lockMinutes: await this.store.readLockMinutes?.() ?? Math.round(this.idleMs / 6e4), auth: "passkey", busy: this.busy && !this.syncJob, syncing: !!this.syncJob, syncState: this.syncState, lastSync: this.lastSync, revision: this.sync?.head?.state.revision ?? this.sync?.payload?.vault?.object ?? null, pending: !!this.sync?.payload?.sync?.pending, conflicts: this.sync?.conflicts?.length || 0, mode: this.sync?.mode || "shared-sync" };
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
      async unlock(secret2) {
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
          const opened = await openProfile2(record, secret2);
          this.check(epoch);
          const payload = validateProfilePayload2(opened.payload);
          try {
            const pair = await protectedKeys(record, secret2);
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
          if (typeof m.prf === "string") prf = fromBase642(m.prf, 64);
          const secret2 = prf ? { prf } : typeof m.recoveryKey === "string" && m.recoveryKey ? { recoveryKey: m.recoveryKey } : null;
          if (!secret2) throw Error("Confirm with your passkey or recovery key");
          const record = await this.store.read();
          await openProfile2(record, secret2);
          let keys = null;
          const open = async (sealed, id) => {
            keys ??= await protectedKeys(record, secret2);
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
          await this.store.writeGenerator(generatorOptions2(m.options));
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
              if (typeof m.prf === "string") prf = fromBase642(m.prf, 64);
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
          if (m.action === "generate") return { password: generatePassword(m.options !== void 0 ? generatorOptions2(m.options) : await this.store.readGenerator?.() ?? void 0) };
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
            const note = entry.note === void 0 ? before?.note : entry.note, totp = entry.totp === null ? void 0 : typeof entry.totp === "string" && entry.totp.trim() ? normalizeTotp(entry.totp) : before?.totp;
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
            const next = { id, title: entry.title.trim(), url: m.origin, username: entry.username, password, ...extras({ note, totp }), ...protect ? secured : was ? {} : this.kept(before, password) };
            if (m.create) base = base.filter((e) => e.id !== next.id);
            return await this.commit([...this.entries.filter((e) => e.id !== next.id), next], base);
          }
          throw Error("Unsupported vault request");
        } finally {
          if (epoch === this.epoch) this.busy = false;
        }
      }
    };
    SetupPasskeyError = class extends Error {
    };
    quietRuntime = (memory) => new VaultRuntime({ store: memory, lease: async () => () => {
    }, syncIntervalMs: 2 ** 30 });
    memoryStore = (record, deviceId) => {
      let candidate = record;
      return { read: async () => candidate, getDeviceId: async () => deviceId, save: async (next, expected) => {
        if (candidate.revision !== expected) throw Error("Verification profile changed");
        candidate = next;
      } };
    };
    sameEntries2 = (a, b) => {
      const text = (list) => JSON.stringify([...list].sort((x, y) => x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
      return text(a) === text(b);
    };
    SetupPasskeyVault = class {
      // hostedKey (optional): creates a QKMS key shared with the hosted service and returns {keyId,participant}; see createHostedKey.
      constructor({ store: store22, lease, ensure = ensurePrivateBucket, passkey = createPasskey, hostedKey = null, secret: secret2 = (slots) => passkeySecret({ slots }), verify = reopenWithRuntime, read = readWithRuntime, write = writeWithRuntime }) {
        Object.assign(this, { store: store22, lease, ensure, passkey, hostedKey, secret: secret2, verify, read, write });
      }
      async create({ credentials: credentials2, bucket, signal, qkms = false, keyType = "rsa", qkmsCredentials = null, onProgress = () => {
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
            storage = validateStorageCredentials2({ accessKey: credentials2?.accessKey, secretKey: credentials2?.secretKey, region: credentials2?.region, bucket });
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
          const { handle, recoveryKey: recoveryKey2 } = await createPasskeyProfile(made);
          const localBytes = crypto.getRandomValues(new Uint8Array(32)), localKey = toBase642(localBytes);
          localBytes.fill(0);
          const topology = hosted ? "hosted" : "local";
          const payload = validateProfilePayload2({ version: 1, topology, keyId: hosted ? hosted.keyId : "local", credentials: service, ...service !== storage ? { storageCredentials: storage } : {}, participants: hosted ? [hosted.participant] : [], localKey, vault: null });
          const record = await sealProfile(payload, handle);
          for (const secret2 of [{ prf: made.prf }, { recoveryKey: recoveryKey2 }]) {
            const check = validateProfilePayload2((await openProfile2(record, secret2)).payload);
            if (check.localKey !== localKey || check.topology !== topology) throw Error("Encrypted profile verification failed.");
          }
          signal?.throwIfAborted();
          await this.store.save(record, null);
          onProgress("vault-created");
          return { recoveryKey: recoveryKey2, profileId: record.profileId };
        } finally {
          made?.prf?.fill(0);
          release();
        }
      }
      // Replace the cloud access details of a passkey vault. The passkey is asked first; the vault is reopened with the
      // new details before the saved profile is replaced. Blank access key and secret, bucket or region keep the saved value.
      async updateStorage({ credentials: credentials2, bucket, signal, onProgress = () => {
      } }) {
        const release = await this.lease();
        let secret2 = null;
        try {
          signal?.throwIfAborted();
          const record = await this.store.read();
          if (!record || !isPasskeyProfile2(record)) throw new SetupPasskeyError("There is no passkey vault on this device.");
          onProgress("passkey-confirm");
          secret2 = await this.secret(record.slots);
          signal?.throwIfAborted();
          let opened;
          try {
            opened = await openProfile2(record, { prf: secret2.prf });
          } catch {
            throw new SetupPasskeyError("This passkey does not open the saved vault. Nothing was changed.");
          }
          const payload = validateProfilePayload2(opened.payload);
          if (payload.sync?.pending) throw new SetupPasskeyError("Finish pending vault changes before updating storage settings.");
          const old = storageCredentialsFor(payload);
          if (!!credentials2?.accessKey !== !!credentials2?.secretKey) throw new SetupPasskeyError("Enter both the new access key and secret, or leave both blank to keep the saved pair.");
          let next;
          try {
            next = validateStorageCredentials2({ accessKey: credentials2.accessKey || old.accessKey, secretKey: credentials2.secretKey || old.secretKey, region: credentials2.region || old.region, bucket: bucket || old.bucket });
          } catch {
            throw new SetupPasskeyError("Enter a valid bucket name and region.");
          }
          if ((payload.vault || payload.sync?.generation) && (next.bucket !== old.bucket || next.region !== old.region)) throw new SetupPasskeyError("This vault already has cloud data. Keep its existing bucket and region; changing them requires a separate data migration.");
          onProgress("checking");
          await this.ensure({ credentials: next, bucket: next.bucket, signal, onProgress });
          signal?.throwIfAborted();
          const updated = payload.storageCredentials ? { ...payload, credentials: { ...payload.credentials, region: next.region, bucket: next.bucket }, storageCredentials: next } : { ...payload, credentials: next };
          let candidate = await sealProfile(validateProfilePayload2(updated), opened.handle);
          onProgress("reopening");
          try {
            candidate = await this.verify({ record: candidate, secret: secret2, deviceId: await this.store.getDeviceId(), signal });
          } catch {
            throw new SetupPasskeyError("The vault could not be reopened with these storage details. Your saved profile was not replaced. Check the access key and bucket, then try again.");
          }
          const check = validateProfilePayload2((await openProfile2(candidate, { prf: secret2.prf })).payload);
          if (candidate.profileId !== record.profileId || check.keyId !== payload.keyId || check.localKey !== payload.localKey) throw Error("Verification changed the vault identity");
          signal?.throwIfAborted();
          onProgress("saving");
          await this.store.save(candidate, record.revision);
          onProgress("profile-saved");
          return { profileSaved: true };
        } finally {
          secret2?.prf?.fill(0);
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
      async replaceKeys({ credentials: credentials2, qkmsCredentials = null, secondLock, signal, onProgress = () => {
      }, onLog = () => {
      } }) {
        const release = await this.lease();
        let secret2 = null;
        try {
          signal?.throwIfAborted();
          const record = await this.store.read();
          if (!record || !isPasskeyProfile2(record)) throw new SetupPasskeyError("There is no passkey vault on this device.");
          const changing = secondLock !== void 0 && secondLock !== "keep";
          if (changing && !["bls", "rsa"].includes(secondLock)) throw new SetupPasskeyError("Unknown key type");
          if (changing && typeof this.hostedKey !== "function") throw new SetupPasskeyError("The QKMS key layer is not available here.");
          const newStorage = !!(credentials2?.accessKey || credentials2?.secretKey), newService = !!(qkmsCredentials?.accessKey || qkmsCredentials?.secretKey);
          if (newStorage ? !credentials2.accessKey || !credentials2.secretKey : !changing) throw new SetupPasskeyError("Enter the new access key and its secret.");
          if (newService && (!qkmsCredentials.accessKey || !qkmsCredentials.secretKey)) throw new SetupPasskeyError("Enter both the QKMS access key and its secret, or leave both blank.");
          onProgress("passkey-confirm");
          secret2 = await this.secret(record.slots);
          signal?.throwIfAborted();
          let opened;
          try {
            opened = await openProfile2(record, { prf: secret2.prf });
          } catch {
            throw new SetupPasskeyError("This passkey does not open the saved vault. Nothing was changed.");
          }
          const payload = validateProfilePayload2(opened.payload);
          if (payload.sync?.pending) throw new SetupPasskeyError("Finish pending vault changes first. Nothing was changed.");
          const old = storageCredentialsFor(payload), split2 = !!payload.storageCredentials;
          if (newStorage && credentials2.accessKey === old.accessKey) throw new SetupPasskeyError("This is the access key the vault already uses. Create a new access key first, then enter it here.");
          if (newService && split2 && qkmsCredentials.accessKey === payload.credentials.accessKey) throw new SetupPasskeyError("This is the QKMS access key the vault already uses. Create a new one first, then enter it here.");
          if (newStorage && split2 && !newService) throw new SetupPasskeyError("This vault uses a separate access key for QKMS, and a lost computer knows that one too. Create a new one for QKMS as well and enter both. Nothing was changed.");
          let next = old;
          if (newStorage) {
            try {
              next = validateStorageCredentials2({ accessKey: credentials2.accessKey, secretKey: credentials2.secretKey, region: old.region, bucket: old.bucket });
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
          const passkeys = record.slots.filter((s) => s.type === "passkey"), slot = passkeys.find((s) => s.credentialId === secret2.credentialId) || (passkeys.length === 1 ? passkeys[0] : null);
          if (!slot) throw new SetupPasskeyError("Could not tell which passkey confirmed. Nothing was changed.");
          onProgress("checking");
          await this.ensure({ credentials: next, bucket: next.bucket, signal, onProgress });
          signal?.throwIfAborted();
          const deviceId = await this.store.getDeviceId();
          onProgress("reading");
          let entries;
          try {
            entries = await this.read({ record: await sealProfile(validateProfilePayload2(place(payload, separate && payload.topology !== "local")), opened.handle), secret: secret2, deviceId, signal });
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
          const { handle, recoveryKey: recoveryKey2 } = await createPasskeyProfile({ prf: secret2.prf, credentialId: slot.credentialId, prfSalt: slot.prfSalt });
          const localBytes = crypto.getRandomValues(new Uint8Array(32)), localKey = toBase642(localBytes);
          localBytes.fill(0);
          let fresh;
          try {
            fresh = validateProfilePayload2(place({ version: 1, ...topology ? { topology } : {}, keyId, participants: hosted ? [hosted.participant] : payload.participants, localKey, vault: null }, separate && topology !== "local"));
          } catch {
            throw new SetupPasskeyError("The new QKMS key cannot be used. Nothing was changed." + unused);
          }
          let candidate = await sealProfile(fresh, handle);
          if (entries.some((e) => e.sealed || e.previous?.sealed)) {
            let from = null, to = null;
            try {
              from = await protectedKeys(record, { prf: secret2.prf });
              to = await protectedKeys(candidate, { prf: secret2.prf });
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
            candidate = await this.write({ record: candidate, secret: secret2, entries, deviceId, signal });
          } catch {
            signal?.throwIfAborted();
            throw new SetupPasskeyError("The vault could not be saved under the new keys. Nothing was changed on this computer." + unused);
          }
          for (const way of [{ prf: secret2.prf }, { recoveryKey: recoveryKey2 }]) {
            let check;
            try {
              check = validateProfilePayload2((await openProfile2(candidate, way)).payload);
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
          return { recoveryKey: recoveryKey2, entries: entries.length, profileId: candidate.profileId, ...newStorage ? { oldAccessKeyEnd: old.accessKey.slice(-4) } : {}, ...newService && split2 ? { oldQkmsAccessKeyEnd: payload.credentials.accessKey.slice(-4) } : {}, ...changing ? { secondLock } : {}, ...changing && payload.keyId !== "local" ? { oldKeyId: payload.keyId } : {} };
        } finally {
          secret2?.prf?.fill(0);
          release();
        }
      }
    };
    SetupVaultError = class extends Error {
    };
    clean2 = (t) => String(t ?? "").replace(/[^\w .,:;()\/#-]/g, "").slice(0, 120);
    REMOTE_NOTE = " A QKMS key may have been created for this attempt; it was not deleted, and no vault profile was saved.";
    CHECK_FAILED = "The new key did not pass its encryption check.";
    $ = (id) => document.getElementById(id);
    store = new ProfileStore2();
    passkeyVault = new SetupPasskeyVault({ store, lease: acquireProfileLease, passkey: async () => createPasskey({ label: await passkeyLabel(store) }), hostedKey: (options) => createHostedKey({ ...options, makePeer: (onEvent) => {
      const peer = new BrowserParticipant();
      peer.onEvent = onEvent;
      return peer;
    } }) });
    busy = false;
    mode = "new";
    recoveryKey = "";
    sessionAbort = new AbortController();
    showProfile(store, $("profile-current"));
    profilesPanel({ store, lease: acquireProfileLease, $, onChange: () => {
      try {
        setTimeout(() => globalThis.location?.reload?.(), 900);
      } catch {
      }
    } }).refresh().catch(() => {
    });
    texts = { checking: "Checking the bucket\u2026", creating: "Creating a private bucket\u2026", verifying: "Checking bucket access\u2026", reopening: "Reopening your vault with the new storage settings\u2026", saving: "Saving encrypted settings on this device\u2026", "profile-saved": "Cloud storage settings saved in your encrypted profile. Your vault was reopened successfully.", "settings-saved": "Storage settings saved encrypted on this device.", passkey: "Confirm creating your passkey, for example with Touch ID\u2026", "passkey-confirm": "Confirm with your passkey\u2026", "vault-starting": "Creating the QKMS key: starting the local participant\u2026", "vault-preparing": "Creating the QKMS key: preparing key material on this device. Keep this page open.", "vault-creating": "Creating the QKMS key: asking the service\u2026", "vault-waiting": "Creating the QKMS key: waiting for it to become ready. This usually takes about a minute\u2026", "vault-verifying": "Checking that the new key can encrypt and decrypt\u2026", "vault-reopening": "Checking that the key still works after a restart\u2026", "vault-created": "Vault created. Save your recovery key below, then open the QVault toolbar icon and unlock with your passkey." };
    states = {
      new: { badge: "NO PROFILE YET", title: "Set up your vault", description: "Connect your cloud storage, then create a passkey. Already have a vault? Restore it on the Backup & restore page.", heading: "Cloud storage", intro: "Where your encrypted vault is kept. The bucket is checked and created privately if it does not exist.", action: "Set up vault with passkey", saved: "" },
      passkey: { badge: "PROFILE SAVED", title: "Your vault is ready", description: "Open the QVault toolbar icon and choose Unlock with passkey.", heading: "Cloud storage settings", intro: "To replace the access key and secret, enter the new pair and confirm with your passkey. Lock the vault first.", action: "Save cloud storage", saved: "Leave a field blank to keep what is saved. The bucket and region cannot change once the vault holds data." }
    };
    STEP = { checking: 1, creating: 1, verifying: 1, passkey: 2, "vault-starting": 3, "vault-preparing": 3, "vault-creating": 3, "vault-waiting": 3, "vault-verifying": 3, "vault-reopening": 3, "vault-created": 4 };
    stepping = false;
    currentStep = 0;
    $("recovery-copy").onclick = async () => {
      try {
        await navigator.clipboard.writeText(recoveryKey);
        $("recovery-note").textContent = "Copied. Paste it somewhere safe, then clear your clipboard.";
      } catch {
        $("recovery-note").textContent = "Could not copy. Select the key and copy it yourself.";
      }
    };
    $("recovery-download").onclick = () => {
      const url = URL.createObjectURL(new Blob(["QVault recovery key\n\n" + recoveryKey + "\n\nKeep this somewhere safe and away from the computer that holds your vault.\n"], { type: "text/plain" }));
      try {
        const a = document.createElement("a");
        a.href = url;
        a.download = "qvault-recovery-key.txt";
        a.click();
        $("recovery-note").textContent = "Downloaded. Move the file somewhere safe; do not leave it in Downloads.";
      } finally {
        setTimeout(() => URL.revokeObjectURL(url), 1e3);
      }
    };
    $("recovery-done").onclick = () => {
      if (!$("recovery-ack").checked) {
        $("recovery-note").textContent = "Confirm that you saved the recovery key first. It cannot be shown again.";
        return;
      }
      clearRecovery();
      if (stepping) {
        steps(5, { qkms: lastQkms });
        finished = true;
        showFinish();
      }
    };
    finished = false;
    $("finish-close").onclick = () => closeSelf();
    $("finish-settings").onclick = () => {
      finished = false;
      stepping = false;
      refresh();
    };
    $("storage-qkms").onchange = () => {
      $("storage-qkms-type-label").hidden = mode !== "new" || $("storage-qkms").checked !== true;
      $("storage-qkms-key").hidden = mode !== "new" || $("storage-qkms").checked !== true;
      if (!busy && mode === "new" && !stepping) steps(0, { qkms: $("storage-qkms").checked === true });
    };
    lastQkms = true;
    $("storage-form").onsubmit = async (e) => {
      e.preventDefault();
      if (busy) return;
      busy = true;
      clearError();
      $("storage-log").replaceChildren();
      $("storage-activity").hidden = true;
      const setup = mode === "new", qkms = $("storage-qkms").checked === true;
      if (setup) {
        stepping = true;
        lastQkms = qkms;
        $("setup-steps").hidden = false;
        steps(1, { qkms });
      }
      let lastPhase = "";
      const progress = (phase, seconds, task) => {
        if (setup && STEP[phase]) steps(STEP[phase], { qkms });
        const text = texts[phase] || "Checking cloud storage\u2026";
        $("storage-status").textContent = text + (task ? " Round " + task.round + " of " + task.totalRounds + "." : "") + (seconds ? " (" + seconds + "s)" : "");
        if (phase !== lastPhase) {
          lastPhase = phase;
          logLine(text);
        }
      };
      const request = { signal: sessionAbort.signal, credentials: { accessKey: $("storage-access").value, secretKey: $("storage-secret").value, region: $("storage-region").value.trim() }, bucket: $("storage-bucket").value.trim(), onProgress: progress, onLog: logLine, qkms, keyType: $("storage-qkms-type").value === "rsa" ? "rsa" : "bls", qkmsCredentials: qkms && setup && ($("storage-qkms-access").value.trim() || $("storage-qkms-secret").value.trim()) ? { accessKey: $("storage-qkms-access").value.trim(), secretKey: $("storage-qkms-secret").value.trim() } : null };
      $("storage-qkms-access").value = "";
      $("storage-qkms-secret").value = "";
      for (const id of ["storage-access", "storage-secret"]) $(id).value = "";
      lockForm(true);
      try {
        if (mode === "new") {
          const result = await passkeyVault.create(request);
          showRecovery(result.recoveryKey);
        } else await passkeyVault.updateStorage(request);
      } catch (error) {
        if (setup) steps(currentStep || 1, { qkms, error: true });
        errorMessage(error);
      } finally {
        request.credentials.accessKey = "";
        request.credentials.secretKey = "";
        busy = false;
        try {
          await refresh();
        } catch (error) {
          errorMessage(error);
        }
        lockForm(false);
      }
    };
    refresh().catch(errorMessage);
    globalThis.addEventListener?.("pagehide", () => {
      sessionAbort.abort();
      clearRecovery();
      for (const id of ["storage-access", "storage-secret"]) $(id).value = "";
    });
  }
});

// tests/onboarding-ui-source.js
import assert from "node:assert/strict";

// node_modules/fake-indexeddb/build/esm/lib/errors.js
var messages = {
  AbortError: "A request was aborted, for example through a call to IDBTransaction.abort.",
  ConstraintError: "A mutation operation in the transaction failed because a constraint was not satisfied. For example, an object such as an object store or index already exists and a request attempted to create a new one.",
  DataCloneError: "The data being stored could not be cloned by the internal structured cloning algorithm.",
  DataError: "Data provided to an operation does not meet requirements.",
  InvalidAccessError: "An invalid operation was performed on an object. For example transaction creation attempt was made, but an empty scope was provided.",
  InvalidStateError: "An operation was called on an object on which it is not allowed or at a time when it is not allowed. Also occurs if a request is made on a source object that has been deleted or removed. Use TransactionInactiveError or ReadOnlyError when possible, as they are more specific variations of InvalidStateError.",
  NotFoundError: "The operation failed because the requested database object could not be found. For example, an object store did not exist but was being opened.",
  ReadOnlyError: 'The mutating operation was attempted in a "readonly" transaction.',
  TransactionInactiveError: "A request was placed against a transaction which is currently not active, or which is finished.",
  SyntaxError: "The keypath argument contains an invalid key path",
  VersionError: "An attempt was made to open a database using a lower version than the existing version."
};
var setErrorCode = (error, value) => {
  Object.defineProperty(error, "code", {
    value,
    writable: false,
    enumerable: true,
    configurable: false
  });
};
var AbortError = class extends DOMException {
  constructor(message = messages.AbortError) {
    super(message, "AbortError");
  }
};
var ConstraintError = class extends DOMException {
  constructor(message = messages.ConstraintError) {
    super(message, "ConstraintError");
  }
};
var DataError = class extends DOMException {
  constructor(message = messages.DataError) {
    super(message, "DataError");
    setErrorCode(this, 0);
  }
};
var InvalidAccessError = class extends DOMException {
  constructor(message = messages.InvalidAccessError) {
    super(message, "InvalidAccessError");
  }
};
var InvalidStateError = class extends DOMException {
  constructor(message = messages.InvalidStateError) {
    super(message, "InvalidStateError");
    setErrorCode(this, 11);
  }
};
var NotFoundError = class extends DOMException {
  constructor(message = messages.NotFoundError) {
    super(message, "NotFoundError");
  }
};
var ReadOnlyError = class extends DOMException {
  constructor(message = messages.ReadOnlyError) {
    super(message, "ReadOnlyError");
  }
};
var SyntaxError = class extends DOMException {
  constructor(message = messages.VersionError) {
    super(message, "SyntaxError");
    setErrorCode(this, 12);
  }
};
var TransactionInactiveError = class extends DOMException {
  constructor(message = messages.TransactionInactiveError) {
    super(message, "TransactionInactiveError");
    setErrorCode(this, 0);
  }
};
var VersionError = class extends DOMException {
  constructor(message = messages.VersionError) {
    super(message, "VersionError");
  }
};

// node_modules/fake-indexeddb/build/esm/lib/isSharedArrayBuffer.js
function isSharedArrayBuffer(input) {
  return typeof SharedArrayBuffer !== "undefined" && input instanceof SharedArrayBuffer;
}

// node_modules/fake-indexeddb/build/esm/lib/valueToKeyWithoutThrowing.js
var INVALID_TYPE = Symbol("INVALID_TYPE");
var INVALID_VALUE = Symbol("INVALID_VALUE");
var valueToKeyWithoutThrowing = (input, seen) => {
  if (typeof input === "number") {
    if (isNaN(input)) {
      return INVALID_VALUE;
    }
    return input;
  } else if (Object.prototype.toString.call(input) === "[object Date]") {
    const ms = input.valueOf();
    if (isNaN(ms)) {
      return INVALID_VALUE;
    }
    return new Date(ms);
  } else if (typeof input === "string") {
    return input;
  } else if (
    // https://w3c.github.io/IndexedDB/#ref-for-dfn-buffer-source-type
    input instanceof ArrayBuffer || isSharedArrayBuffer(input) || typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView && ArrayBuffer.isView(input)
  ) {
    if ("detached" in input ? input.detached : input.byteLength === 0) {
      return INVALID_VALUE;
    }
    let arrayBuffer;
    let offset = 0;
    let length = 0;
    if (input instanceof ArrayBuffer || isSharedArrayBuffer(input)) {
      arrayBuffer = input;
      length = input.byteLength;
    } else {
      arrayBuffer = input.buffer;
      offset = input.byteOffset;
      length = input.byteLength;
    }
    return arrayBuffer.slice(offset, offset + length);
  } else if (Array.isArray(input)) {
    if (seen === void 0) {
      seen = /* @__PURE__ */ new Set();
    } else if (seen.has(input)) {
      return INVALID_VALUE;
    }
    seen.add(input);
    let hasInvalid = false;
    const keys = Array.from({
      length: input.length
    }, (_, i) => {
      if (hasInvalid) {
        return;
      }
      const hop = Object.hasOwn(input, i);
      if (!hop) {
        hasInvalid = true;
        return;
      }
      const entry = input[i];
      const key = valueToKeyWithoutThrowing(entry, seen);
      if (key === INVALID_VALUE || key === INVALID_TYPE) {
        hasInvalid = true;
        return;
      }
      return key;
    });
    if (hasInvalid) {
      return INVALID_VALUE;
    }
    return keys;
  } else {
    return INVALID_TYPE;
  }
};
var valueToKeyWithoutThrowing_default = valueToKeyWithoutThrowing;

// node_modules/fake-indexeddb/build/esm/lib/valueToKey.js
var valueToKey = (input, seen) => {
  const result = valueToKeyWithoutThrowing_default(input, seen);
  if (result === INVALID_VALUE || result === INVALID_TYPE) {
    throw new DataError();
  }
  return result;
};
var valueToKey_default = valueToKey;

// node_modules/fake-indexeddb/build/esm/lib/cmp.js
var getType = (x) => {
  if (typeof x === "number") {
    return "Number";
  }
  if (Object.prototype.toString.call(x) === "[object Date]") {
    return "Date";
  }
  if (Array.isArray(x)) {
    return "Array";
  }
  if (typeof x === "string") {
    return "String";
  }
  if (x instanceof ArrayBuffer) {
    return "Binary";
  }
  throw new DataError();
};
var cmp = (first, second) => {
  if (second === void 0) {
    throw new TypeError();
  }
  first = valueToKey_default(first);
  second = valueToKey_default(second);
  const t1 = getType(first);
  const t2 = getType(second);
  if (t1 !== t2) {
    if (t1 === "Array") {
      return 1;
    }
    if (t1 === "Binary" && (t2 === "String" || t2 === "Date" || t2 === "Number")) {
      return 1;
    }
    if (t1 === "String" && (t2 === "Date" || t2 === "Number")) {
      return 1;
    }
    if (t1 === "Date" && t2 === "Number") {
      return 1;
    }
    return -1;
  }
  if (t1 === "Binary") {
    first = new Uint8Array(first);
    second = new Uint8Array(second);
  }
  if (t1 === "Array" || t1 === "Binary") {
    const length = Math.min(first.length, second.length);
    for (let i = 0; i < length; i++) {
      const result = cmp(first[i], second[i]);
      if (result !== 0) {
        return result;
      }
    }
    if (first.length > second.length) {
      return 1;
    }
    if (first.length < second.length) {
      return -1;
    }
    return 0;
  }
  if (t1 === "Date") {
    if (first.getTime() === second.getTime()) {
      return 0;
    }
  } else {
    if (first === second) {
      return 0;
    }
  }
  return first > second ? 1 : -1;
};
var cmp_default = cmp;

// node_modules/fake-indexeddb/build/esm/FDBKeyRange.js
var FDBKeyRange = class _FDBKeyRange {
  static only(value) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    value = valueToKey_default(value);
    return new _FDBKeyRange(value, value, false, false);
  }
  static lowerBound(lower, open = false) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    lower = valueToKey_default(lower);
    return new _FDBKeyRange(lower, void 0, open, true);
  }
  static upperBound(upper, open = false) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    upper = valueToKey_default(upper);
    return new _FDBKeyRange(void 0, upper, true, open);
  }
  static bound(lower, upper, lowerOpen = false, upperOpen = false) {
    if (arguments.length < 2) {
      throw new TypeError();
    }
    const cmpResult = cmp_default(lower, upper);
    if (cmpResult === 1 || cmpResult === 0 && (lowerOpen || upperOpen)) {
      throw new DataError();
    }
    lower = valueToKey_default(lower);
    upper = valueToKey_default(upper);
    return new _FDBKeyRange(lower, upper, lowerOpen, upperOpen);
  }
  constructor(lower, upper, lowerOpen, upperOpen) {
    this.lower = lower;
    this.upper = upper;
    this.lowerOpen = lowerOpen;
    this.upperOpen = upperOpen;
  }
  // https://w3c.github.io/IndexedDB/#dom-idbkeyrange-includes
  includes(key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    key = valueToKey_default(key);
    if (this.lower !== void 0) {
      const cmpResult = cmp_default(this.lower, key);
      if (cmpResult === 1 || cmpResult === 0 && this.lowerOpen) {
        return false;
      }
    }
    if (this.upper !== void 0) {
      const cmpResult = cmp_default(this.upper, key);
      if (cmpResult === -1 || cmpResult === 0 && this.upperOpen) {
        return false;
      }
    }
    return true;
  }
  get [Symbol.toStringTag]() {
    return "IDBKeyRange";
  }
};
var FDBKeyRange_default = FDBKeyRange;

// node_modules/fake-indexeddb/build/esm/lib/extractKey.js
var extractKey = (keyPath, value) => {
  if (Array.isArray(keyPath)) {
    const result = [];
    for (let item of keyPath) {
      if (item !== void 0 && item !== null && typeof item !== "string" && item.toString) {
        item = item.toString();
      }
      const key = extractKey(item, value).key;
      result.push(valueToKey_default(key));
    }
    return {
      type: "found",
      key: result
    };
  }
  if (keyPath === "") {
    return {
      type: "found",
      key: value
    };
  }
  let remainingKeyPath = keyPath;
  let object = value;
  while (remainingKeyPath !== null) {
    let identifier;
    const i = remainingKeyPath.indexOf(".");
    if (i >= 0) {
      identifier = remainingKeyPath.slice(0, i);
      remainingKeyPath = remainingKeyPath.slice(i + 1);
    } else {
      identifier = remainingKeyPath;
      remainingKeyPath = null;
    }
    const isSpecialIdentifier = identifier === "length" && (typeof object === "string" || Array.isArray(object)) || (identifier === "size" || identifier === "type") && typeof Blob !== "undefined" && object instanceof Blob || (identifier === "name" || identifier === "lastModified") && typeof File !== "undefined" && object instanceof File;
    if (!isSpecialIdentifier && (typeof object !== "object" || object === null || !Object.hasOwn(object, identifier))) {
      return {
        type: "notFound"
      };
    }
    object = object[identifier];
  }
  return {
    type: "found",
    key: object
  };
};
var extractKey_default = extractKey;

// node_modules/fake-indexeddb/build/esm/lib/cloneValueForInsertion.js
function cloneValueForInsertion(value, transaction) {
  if (transaction._state !== "active") {
    throw new Error("Assert: transaction state is active");
  }
  transaction._state = "inactive";
  try {
    return structuredClone(value);
  } finally {
    transaction._state = "active";
  }
}

// node_modules/fake-indexeddb/build/esm/FDBCursor.js
var getEffectiveObjectStore = (cursor) => {
  if (cursor.source instanceof FDBObjectStore_default) {
    return cursor.source;
  }
  return cursor.source.objectStore;
};
var makeKeyRange = (range, lowers, uppers) => {
  let lower = range !== void 0 ? range.lower : void 0;
  let upper = range !== void 0 ? range.upper : void 0;
  for (const lowerTemp of lowers) {
    if (lowerTemp === void 0) {
      continue;
    }
    if (lower === void 0 || cmp_default(lower, lowerTemp) === 1) {
      lower = lowerTemp;
    }
  }
  for (const upperTemp of uppers) {
    if (upperTemp === void 0) {
      continue;
    }
    if (upper === void 0 || cmp_default(upper, upperTemp) === -1) {
      upper = upperTemp;
    }
  }
  if (lower !== void 0 && upper !== void 0) {
    return FDBKeyRange_default.bound(lower, upper);
  }
  if (lower !== void 0) {
    return FDBKeyRange_default.lowerBound(lower);
  }
  if (upper !== void 0) {
    return FDBKeyRange_default.upperBound(upper);
  }
};
var FDBCursor = class {
  _gotValue = false;
  _position = void 0;
  // Key of previously returned record
  _objectStorePosition = void 0;
  _keyOnly = false;
  _key = void 0;
  _primaryKey = void 0;
  constructor(source, range, direction = "next", request, keyOnly = false) {
    this._range = range;
    this._source = source;
    this._direction = direction;
    this._request = request;
    this._keyOnly = keyOnly;
  }
  // Read only properties
  get source() {
    return this._source;
  }
  set source(val) {
  }
  get request() {
    return this._request;
  }
  set request(val) {
  }
  get direction() {
    return this._direction;
  }
  set direction(val) {
  }
  get key() {
    return this._key;
  }
  set key(val) {
  }
  get primaryKey() {
    return this._primaryKey;
  }
  set primaryKey(val) {
  }
  // https://w3c.github.io/IndexedDB/#iterate-a-cursor
  _iterate(key, primaryKey) {
    const sourceIsObjectStore = this.source instanceof FDBObjectStore_default;
    const records = this.source instanceof FDBObjectStore_default ? this.source._rawObjectStore.records : this.source._rawIndex.records;
    let foundRecord;
    if (this.direction === "next") {
      const range = makeKeyRange(this._range, [key, this._position], []);
      for (const record of records.values(range)) {
        const cmpResultKey = key !== void 0 ? cmp_default(record.key, key) : void 0;
        const cmpResultPosition = this._position !== void 0 ? cmp_default(record.key, this._position) : void 0;
        if (key !== void 0) {
          if (cmpResultKey === -1) {
            continue;
          }
        }
        if (primaryKey !== void 0) {
          if (cmpResultKey === -1) {
            continue;
          }
          const cmpResultPrimaryKey = cmp_default(record.value, primaryKey);
          if (cmpResultKey === 0 && cmpResultPrimaryKey === -1) {
            continue;
          }
        }
        if (this._position !== void 0 && sourceIsObjectStore) {
          if (cmpResultPosition !== 1) {
            continue;
          }
        }
        if (this._position !== void 0 && !sourceIsObjectStore) {
          if (cmpResultPosition === -1) {
            continue;
          }
          if (cmpResultPosition === 0 && cmp_default(record.value, this._objectStorePosition) !== 1) {
            continue;
          }
        }
        if (this._range !== void 0) {
          if (!this._range.includes(record.key)) {
            continue;
          }
        }
        foundRecord = record;
        break;
      }
    } else if (this.direction === "nextunique") {
      const range = makeKeyRange(this._range, [key, this._position], []);
      for (const record of records.values(range)) {
        if (key !== void 0) {
          if (cmp_default(record.key, key) === -1) {
            continue;
          }
        }
        if (this._position !== void 0) {
          if (cmp_default(record.key, this._position) !== 1) {
            continue;
          }
        }
        if (this._range !== void 0) {
          if (!this._range.includes(record.key)) {
            continue;
          }
        }
        foundRecord = record;
        break;
      }
    } else if (this.direction === "prev") {
      const range = makeKeyRange(this._range, [], [key, this._position]);
      for (const record of records.values(range, "prev")) {
        const cmpResultKey = key !== void 0 ? cmp_default(record.key, key) : void 0;
        const cmpResultPosition = this._position !== void 0 ? cmp_default(record.key, this._position) : void 0;
        if (key !== void 0) {
          if (cmpResultKey === 1) {
            continue;
          }
        }
        if (primaryKey !== void 0) {
          if (cmpResultKey === 1) {
            continue;
          }
          const cmpResultPrimaryKey = cmp_default(record.value, primaryKey);
          if (cmpResultKey === 0 && cmpResultPrimaryKey === 1) {
            continue;
          }
        }
        if (this._position !== void 0 && sourceIsObjectStore) {
          if (cmpResultPosition !== -1) {
            continue;
          }
        }
        if (this._position !== void 0 && !sourceIsObjectStore) {
          if (cmpResultPosition === 1) {
            continue;
          }
          if (cmpResultPosition === 0 && cmp_default(record.value, this._objectStorePosition) !== -1) {
            continue;
          }
        }
        if (this._range !== void 0) {
          if (!this._range.includes(record.key)) {
            continue;
          }
        }
        foundRecord = record;
        break;
      }
    } else if (this.direction === "prevunique") {
      let tempRecord;
      const range = makeKeyRange(this._range, [], [key, this._position]);
      for (const record of records.values(range, "prev")) {
        if (key !== void 0) {
          if (cmp_default(record.key, key) === 1) {
            continue;
          }
        }
        if (this._position !== void 0) {
          if (cmp_default(record.key, this._position) !== -1) {
            continue;
          }
        }
        if (this._range !== void 0) {
          if (!this._range.includes(record.key)) {
            continue;
          }
        }
        tempRecord = record;
        break;
      }
      if (tempRecord) {
        foundRecord = records.get(tempRecord.key);
      }
    }
    let result;
    if (!foundRecord) {
      this._key = void 0;
      if (!sourceIsObjectStore) {
        this._objectStorePosition = void 0;
      }
      if (!this._keyOnly && this.toString() === "[object IDBCursorWithValue]") {
        this.value = void 0;
      }
      result = null;
    } else {
      this._position = foundRecord.key;
      if (!sourceIsObjectStore) {
        this._objectStorePosition = foundRecord.value;
      }
      this._key = foundRecord.key;
      if (sourceIsObjectStore) {
        this._primaryKey = structuredClone(foundRecord.key);
        if (!this._keyOnly && this.toString() === "[object IDBCursorWithValue]") {
          this.value = structuredClone(foundRecord.value);
        }
      } else {
        this._primaryKey = structuredClone(foundRecord.value);
        if (!this._keyOnly && this.toString() === "[object IDBCursorWithValue]") {
          if (this.source instanceof FDBObjectStore_default) {
            throw new Error("This should never happen");
          }
          const value = this.source.objectStore._rawObjectStore.getValue(foundRecord.value);
          this.value = structuredClone(value);
        }
      }
      this._gotValue = true;
      result = this;
    }
    return result;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBCursor-update-IDBRequest-any-value
  update(value) {
    if (value === void 0) {
      throw new TypeError();
    }
    const effectiveObjectStore = getEffectiveObjectStore(this);
    const effectiveKey = Object.hasOwn(this.source, "_rawIndex") ? this.primaryKey : this._position;
    const transaction = effectiveObjectStore.transaction;
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (transaction.mode === "readonly") {
      throw new ReadOnlyError();
    }
    if (effectiveObjectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    if (!(this.source instanceof FDBObjectStore_default) && this.source._rawIndex.deleted) {
      throw new InvalidStateError();
    }
    if (!this._gotValue || !Object.hasOwn(this, "value")) {
      throw new InvalidStateError();
    }
    const clone = cloneValueForInsertion(value, transaction);
    if (effectiveObjectStore.keyPath !== null) {
      let tempKey;
      try {
        tempKey = extractKey_default(effectiveObjectStore.keyPath, clone).key;
      } catch (err) {
      }
      if (cmp_default(tempKey, effectiveKey) !== 0) {
        throw new DataError();
      }
    }
    const record = {
      key: effectiveKey,
      value: clone
    };
    return transaction._execRequestAsync({
      operation: effectiveObjectStore._rawObjectStore.storeRecord.bind(effectiveObjectStore._rawObjectStore, record, false, transaction._rollbackLog),
      source: this
    });
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBCursor-advance-void-unsigned-long-count
  advance(count) {
    if (!Number.isInteger(count) || count <= 0) {
      throw new TypeError();
    }
    const effectiveObjectStore = getEffectiveObjectStore(this);
    const transaction = effectiveObjectStore.transaction;
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (effectiveObjectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    if (!(this.source instanceof FDBObjectStore_default) && this.source._rawIndex.deleted) {
      throw new InvalidStateError();
    }
    if (!this._gotValue) {
      throw new InvalidStateError();
    }
    if (this._request) {
      this._request.readyState = "pending";
    }
    transaction._execRequestAsync({
      operation: () => {
        let result;
        for (let i = 0; i < count; i++) {
          result = this._iterate();
          if (!result) {
            break;
          }
        }
        return result;
      },
      request: this._request,
      source: this.source
    });
    this._gotValue = false;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBCursor-continue-void-any-key
  continue(key) {
    const effectiveObjectStore = getEffectiveObjectStore(this);
    const transaction = effectiveObjectStore.transaction;
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (effectiveObjectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    if (!(this.source instanceof FDBObjectStore_default) && this.source._rawIndex.deleted) {
      throw new InvalidStateError();
    }
    if (!this._gotValue) {
      throw new InvalidStateError();
    }
    if (key !== void 0) {
      key = valueToKey_default(key);
      const cmpResult = cmp_default(key, this._position);
      if (cmpResult <= 0 && (this.direction === "next" || this.direction === "nextunique") || cmpResult >= 0 && (this.direction === "prev" || this.direction === "prevunique")) {
        throw new DataError();
      }
    }
    if (this._request) {
      this._request.readyState = "pending";
    }
    transaction._execRequestAsync({
      operation: this._iterate.bind(this, key),
      request: this._request,
      source: this.source
    });
    this._gotValue = false;
  }
  // hthttps://w3c.github.io/IndexedDB/#dom-idbcursor-continueprimarykey
  continuePrimaryKey(key, primaryKey) {
    const effectiveObjectStore = getEffectiveObjectStore(this);
    const transaction = effectiveObjectStore.transaction;
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (effectiveObjectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    if (!(this.source instanceof FDBObjectStore_default) && this.source._rawIndex.deleted) {
      throw new InvalidStateError();
    }
    if (this.source instanceof FDBObjectStore_default || this.direction !== "next" && this.direction !== "prev") {
      throw new InvalidAccessError();
    }
    if (!this._gotValue) {
      throw new InvalidStateError();
    }
    if (key === void 0 || primaryKey === void 0) {
      throw new DataError();
    }
    key = valueToKey_default(key);
    const cmpResult = cmp_default(key, this._position);
    if (cmpResult === -1 && this.direction === "next" || cmpResult === 1 && this.direction === "prev") {
      throw new DataError();
    }
    const cmpResult2 = cmp_default(primaryKey, this._objectStorePosition);
    if (cmpResult === 0) {
      if (cmpResult2 <= 0 && this.direction === "next" || cmpResult2 >= 0 && this.direction === "prev") {
        throw new DataError();
      }
    }
    if (this._request) {
      this._request.readyState = "pending";
    }
    transaction._execRequestAsync({
      operation: this._iterate.bind(this, key, primaryKey),
      request: this._request,
      source: this.source
    });
    this._gotValue = false;
  }
  delete() {
    const effectiveObjectStore = getEffectiveObjectStore(this);
    const effectiveKey = Object.hasOwn(this.source, "_rawIndex") ? this.primaryKey : this._position;
    const transaction = effectiveObjectStore.transaction;
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (transaction.mode === "readonly") {
      throw new ReadOnlyError();
    }
    if (effectiveObjectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    if (!(this.source instanceof FDBObjectStore_default) && this.source._rawIndex.deleted) {
      throw new InvalidStateError();
    }
    if (!this._gotValue || !Object.hasOwn(this, "value")) {
      throw new InvalidStateError();
    }
    return transaction._execRequestAsync({
      operation: effectiveObjectStore._rawObjectStore.deleteRecord.bind(effectiveObjectStore._rawObjectStore, effectiveKey, transaction._rollbackLog),
      source: this
    });
  }
  get [Symbol.toStringTag]() {
    return "IDBCursor";
  }
};
var FDBCursor_default = FDBCursor;

// node_modules/fake-indexeddb/build/esm/FDBCursorWithValue.js
var FDBCursorWithValue = class extends FDBCursor_default {
  value = void 0;
  constructor(source, range, direction, request) {
    super(source, range, direction, request);
  }
  get [Symbol.toStringTag]() {
    return "IDBCursorWithValue";
  }
};
var FDBCursorWithValue_default = FDBCursorWithValue;

// node_modules/fake-indexeddb/build/esm/lib/FakeEventTarget.js
var stopped = (event, listener) => {
  return event.immediatePropagationStopped || event.eventPhase === event.CAPTURING_PHASE && listener.capture === false || event.eventPhase === event.BUBBLING_PHASE && listener.capture === true;
};
var invokeEventListeners = (event, obj) => {
  event.currentTarget = obj;
  const errors = [];
  const invoke = (callback2) => {
    try {
      callback2.call(event.currentTarget, event);
    } catch (err) {
      errors.push(err);
    }
  };
  for (const listener of obj.listeners.slice()) {
    if (event.type !== listener.type || stopped(event, listener)) {
      continue;
    }
    invoke(listener.callback);
  }
  const typeToProp = {
    abort: "onabort",
    blocked: "onblocked",
    close: "onclose",
    complete: "oncomplete",
    error: "onerror",
    success: "onsuccess",
    upgradeneeded: "onupgradeneeded",
    versionchange: "onversionchange"
  };
  const prop = typeToProp[event.type];
  if (prop === void 0) {
    throw new Error(`Unknown event type: "${event.type}"`);
  }
  const callback = event.currentTarget[prop];
  if (callback) {
    const listener = {
      callback,
      capture: false,
      type: event.type
    };
    if (!stopped(event, listener)) {
      invoke(listener.callback);
    }
  }
  if (errors.length) {
    throw new AggregateError(errors);
  }
};
var FakeEventTarget = class {
  listeners = [];
  // These will be overridden in individual subclasses and made not readonly
  addEventListener(type, callback, capture = false) {
    this.listeners.push({
      callback,
      capture,
      type
    });
  }
  removeEventListener(type, callback, capture = false) {
    const i = this.listeners.findIndex((listener) => {
      return listener.type === type && listener.callback === callback && listener.capture === capture;
    });
    this.listeners.splice(i, 1);
  }
  // http://www.w3.org/TR/dom/#dispatching-events
  dispatchEvent(event) {
    if (event.dispatched || !event.initialized) {
      throw new InvalidStateError("The object is in an invalid state.");
    }
    event.isTrusted = false;
    event.dispatched = true;
    event.target = this;
    event.eventPhase = event.CAPTURING_PHASE;
    for (const obj of event.eventPath) {
      if (!event.propagationStopped) {
        invokeEventListeners(event, obj);
      }
    }
    event.eventPhase = event.AT_TARGET;
    if (!event.propagationStopped) {
      invokeEventListeners(event, event.target);
    }
    if (event.bubbles) {
      event.eventPath.reverse();
      event.eventPhase = event.BUBBLING_PHASE;
      for (const obj of event.eventPath) {
        if (!event.propagationStopped) {
          invokeEventListeners(event, obj);
        }
      }
    }
    event.dispatched = false;
    event.eventPhase = event.NONE;
    event.currentTarget = null;
    if (event.canceled) {
      return false;
    }
    return true;
  }
};
var FakeEventTarget_default = FakeEventTarget;

// node_modules/fake-indexeddb/build/esm/FDBRequest.js
var FDBRequest = class extends FakeEventTarget_default {
  _result = null;
  _error = null;
  source = null;
  transaction = null;
  readyState = "pending";
  onsuccess = null;
  onerror = null;
  get error() {
    if (this.readyState === "pending") {
      throw new InvalidStateError();
    }
    return this._error;
  }
  set error(value) {
    this._error = value;
  }
  get result() {
    if (this.readyState === "pending") {
      throw new InvalidStateError();
    }
    return this._result;
  }
  set result(value) {
    this._result = value;
  }
  get [Symbol.toStringTag]() {
    return "IDBRequest";
  }
};
var FDBRequest_default = FDBRequest;

// node_modules/fake-indexeddb/build/esm/lib/FakeDOMStringList.js
var FakeDOMStringList = class {
  constructor(...values) {
    this._values = values;
    for (let i = 0; i < values.length; i++) {
      this[i] = values[i];
    }
  }
  contains(value) {
    return this._values.includes(value);
  }
  item(i) {
    if (i < 0 || i >= this._values.length) {
      return null;
    }
    return this._values[i];
  }
  get length() {
    return this._values.length;
  }
  [Symbol.iterator]() {
    return this._values[Symbol.iterator]();
  }
  // Handled by proxy
  // Used internally, should not be used by others. I could maybe get rid of these and replace rather than mutate, but too lazy to check the spec.
  _push(...values) {
    for (let i = 0; i < values.length; i++) {
      this[this._values.length + i] = values[i];
    }
    this._values.push(...values);
  }
  _sort(...values) {
    this._values.sort(...values);
    for (let i = 0; i < this._values.length; i++) {
      this[i] = this._values[i];
    }
    return this;
  }
};
var FakeDOMStringList_default = FakeDOMStringList;

// node_modules/fake-indexeddb/build/esm/lib/valueToKeyRange.js
var valueToKeyRange = (value, nullDisallowedFlag = false) => {
  if (value instanceof FDBKeyRange_default) {
    return value;
  }
  if (value === null || value === void 0) {
    if (nullDisallowedFlag) {
      throw new DataError();
    }
    return new FDBKeyRange_default(void 0, void 0, false, false);
  }
  const key = valueToKey_default(value);
  return FDBKeyRange_default.only(key);
};
var valueToKeyRange_default = valueToKeyRange;

// node_modules/fake-indexeddb/build/esm/lib/getKeyPath.js
var convertKey = (key) => typeof key === "object" && key ? key + "" : key;
function getKeyPath(keyPath) {
  return Array.isArray(keyPath) ? keyPath.map(convertKey) : convertKey(keyPath);
}

// node_modules/fake-indexeddb/build/esm/lib/isPotentiallyValidKeyRange.js
var isPotentiallyValidKeyRange = (value) => {
  if (value instanceof FDBKeyRange_default) {
    return true;
  }
  const key = valueToKeyWithoutThrowing_default(value);
  return key !== INVALID_TYPE;
};
var isPotentiallyValidKeyRange_default = isPotentiallyValidKeyRange;

// node_modules/fake-indexeddb/build/esm/lib/enforceRange.js
var enforceRange = (num, type) => {
  const min = 0;
  const max = type === "unsigned long" ? 4294967295 : 9007199254740991;
  if (isNaN(num) || num < min || num > max) {
    throw new TypeError();
  }
  if (num >= 0) {
    return Math.floor(num);
  }
};
var enforceRange_default = enforceRange;

// node_modules/fake-indexeddb/build/esm/lib/extractGetAllOptions.js
var extractGetAllOptions = (queryOrOptions, count, numArguments) => {
  let query2;
  let direction;
  if (queryOrOptions === void 0 || queryOrOptions === null || isPotentiallyValidKeyRange_default(queryOrOptions)) {
    query2 = queryOrOptions;
    if (numArguments > 1 && count !== void 0) {
      count = enforceRange_default(count, "unsigned long");
    }
  } else {
    const getAllOptions = queryOrOptions;
    if (getAllOptions.query !== void 0) {
      query2 = getAllOptions.query;
    }
    if (getAllOptions.count !== void 0) {
      count = enforceRange_default(getAllOptions.count, "unsigned long");
    }
    if (getAllOptions.direction !== void 0) {
      direction = getAllOptions.direction;
    }
  }
  return {
    query: query2,
    count,
    direction
  };
};
var extractGetAllOptions_default = extractGetAllOptions;

// node_modules/fake-indexeddb/build/esm/FDBIndex.js
var confirmActiveTransaction = (index) => {
  if (index._rawIndex.deleted || index.objectStore._rawObjectStore.deleted) {
    throw new InvalidStateError();
  }
  if (index.objectStore.transaction._state !== "active") {
    throw new TransactionInactiveError();
  }
};
var FDBIndex = class {
  constructor(objectStore, rawIndex) {
    this._rawIndex = rawIndex;
    this._name = rawIndex.name;
    this.objectStore = objectStore;
    this.keyPath = getKeyPath(rawIndex.keyPath);
    this.multiEntry = rawIndex.multiEntry;
    this.unique = rawIndex.unique;
  }
  get name() {
    return this._name;
  }
  // https://w3c.github.io/IndexedDB/#dom-idbindex-name
  set name(name) {
    const transaction = this.objectStore.transaction;
    if (!transaction.db._runningVersionchangeTransaction) {
      throw transaction._state === "active" ? new InvalidStateError() : new TransactionInactiveError();
    }
    if (transaction._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (this._rawIndex.deleted || this.objectStore._rawObjectStore.deleted) {
      throw new InvalidStateError();
    }
    name = String(name);
    if (name === this._name) {
      return;
    }
    if (this.objectStore.indexNames.contains(name)) {
      throw new ConstraintError();
    }
    const oldName = this._name;
    const oldIndexNames = [...this.objectStore.indexNames];
    this._name = name;
    this._rawIndex.name = name;
    this.objectStore._indexesCache.delete(oldName);
    this.objectStore._indexesCache.set(name, this);
    this.objectStore._rawObjectStore.rawIndexes.delete(oldName);
    this.objectStore._rawObjectStore.rawIndexes.set(name, this._rawIndex);
    this.objectStore.indexNames = new FakeDOMStringList_default(...Array.from(this.objectStore._rawObjectStore.rawIndexes.keys()).filter((indexName) => {
      const index = this.objectStore._rawObjectStore.rawIndexes.get(indexName);
      return index && !index.deleted;
    }).sort());
    if (!this.objectStore.transaction._createdIndexes.has(this._rawIndex)) {
      transaction._rollbackLog.push(() => {
        this._name = oldName;
        this._rawIndex.name = oldName;
        this.objectStore._indexesCache.delete(name);
        this.objectStore._indexesCache.set(oldName, this);
        this.objectStore._rawObjectStore.rawIndexes.delete(name);
        this.objectStore._rawObjectStore.rawIndexes.set(oldName, this._rawIndex);
        this.objectStore.indexNames = new FakeDOMStringList_default(...oldIndexNames);
      });
    }
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBIndex-openCursor-IDBRequest-any-range-IDBCursorDirection-direction
  openCursor(range, direction) {
    confirmActiveTransaction(this);
    if (range === null) {
      range = void 0;
    }
    if (range !== void 0 && !(range instanceof FDBKeyRange_default)) {
      range = FDBKeyRange_default.only(valueToKey_default(range));
    }
    const request = new FDBRequest_default();
    request.source = this;
    request.transaction = this.objectStore.transaction;
    const cursor = new FDBCursorWithValue_default(this, range, direction, request);
    return this.objectStore.transaction._execRequestAsync({
      operation: cursor._iterate.bind(cursor),
      request,
      source: this
    });
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBIndex-openKeyCursor-IDBRequest-any-range-IDBCursorDirection-direction
  openKeyCursor(range, direction) {
    confirmActiveTransaction(this);
    if (range === null) {
      range = void 0;
    }
    if (range !== void 0 && !(range instanceof FDBKeyRange_default)) {
      range = FDBKeyRange_default.only(valueToKey_default(range));
    }
    const request = new FDBRequest_default();
    request.source = this;
    request.transaction = this.objectStore.transaction;
    const cursor = new FDBCursor_default(this, range, direction, request, true);
    return this.objectStore.transaction._execRequestAsync({
      operation: cursor._iterate.bind(cursor),
      request,
      source: this
    });
  }
  get(key) {
    confirmActiveTransaction(this);
    if (!(key instanceof FDBKeyRange_default)) {
      key = valueToKey_default(key);
    }
    return this.objectStore.transaction._execRequestAsync({
      operation: this._rawIndex.getValue.bind(this._rawIndex, key),
      source: this
    });
  }
  // http://w3c.github.io/IndexedDB/#dom-idbindex-getall
  getAll(queryOrOptions, count) {
    const options = extractGetAllOptions_default(queryOrOptions, count, arguments.length);
    confirmActiveTransaction(this);
    const range = valueToKeyRange_default(options.query);
    return this.objectStore.transaction._execRequestAsync({
      operation: this._rawIndex.getAllValues.bind(this._rawIndex, range, options.count, options.direction),
      source: this
    });
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBIndex-getKey-IDBRequest-any-key
  getKey(key) {
    confirmActiveTransaction(this);
    if (!(key instanceof FDBKeyRange_default)) {
      key = valueToKey_default(key);
    }
    return this.objectStore.transaction._execRequestAsync({
      operation: this._rawIndex.getKey.bind(this._rawIndex, key),
      source: this
    });
  }
  // http://w3c.github.io/IndexedDB/#dom-idbindex-getallkeys
  getAllKeys(queryOrOptions, count) {
    const options = extractGetAllOptions_default(queryOrOptions, count, arguments.length);
    confirmActiveTransaction(this);
    const range = valueToKeyRange_default(options.query);
    return this.objectStore.transaction._execRequestAsync({
      operation: this._rawIndex.getAllKeys.bind(this._rawIndex, range, options.count, options.direction),
      source: this
    });
  }
  // https://www.w3.org/TR/IndexedDB/#dom-idbobjectstore-getallrecords
  getAllRecords(options) {
    let query2;
    let count;
    let direction;
    if (options !== void 0) {
      if (options.query !== void 0) {
        query2 = options.query;
      }
      if (options.count !== void 0) {
        count = enforceRange_default(options.count, "unsigned long");
      }
      if (options.direction !== void 0) {
        direction = options.direction;
      }
    }
    confirmActiveTransaction(this);
    const range = valueToKeyRange_default(query2);
    return this.objectStore.transaction._execRequestAsync({
      operation: this._rawIndex.getAllRecords.bind(this._rawIndex, range, count, direction),
      source: this
    });
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBIndex-count-IDBRequest-any-key
  count(key) {
    confirmActiveTransaction(this);
    if (key === null) {
      key = void 0;
    }
    if (key !== void 0 && !(key instanceof FDBKeyRange_default)) {
      key = FDBKeyRange_default.only(valueToKey_default(key));
    }
    return this.objectStore.transaction._execRequestAsync({
      operation: () => {
        return this._rawIndex.count(key);
      },
      source: this
    });
  }
  get [Symbol.toStringTag]() {
    return "IDBIndex";
  }
};
var FDBIndex_default = FDBIndex;

// node_modules/fake-indexeddb/build/esm/lib/canInjectKey.js
var canInjectKey = (keyPath, value) => {
  if (Array.isArray(keyPath)) {
    throw new Error("The key paths used in this section are always strings and never sequences, since it is not possible to create a object store which has a key generator and also has a key path that is a sequence.");
  }
  const identifiers = keyPath.split(".");
  if (identifiers.length === 0) {
    throw new Error("Assert: identifiers is not empty");
  }
  identifiers.pop();
  for (const identifier of identifiers) {
    if (typeof value !== "object" && !Array.isArray(value)) {
      return false;
    }
    const hop = Object.hasOwn(value, identifier);
    if (!hop) {
      return true;
    }
    value = value[identifier];
  }
  return typeof value === "object" || Array.isArray(value);
};
var canInjectKey_default = canInjectKey;

// node_modules/fake-indexeddb/build/esm/FDBRecord.js
var FDBRecord = class {
  constructor(key, primaryKey, value) {
    this._key = key;
    this._primaryKey = primaryKey;
    this._value = value;
  }
  get key() {
    return this._key;
  }
  set key(_) {
  }
  get primaryKey() {
    return this._primaryKey;
  }
  set primaryKey(_) {
  }
  get value() {
    return this._value;
  }
  set value(_) {
  }
  get [Symbol.toStringTag]() {
    return "IDBRecord";
  }
};
var FDBRecord_default = FDBRecord;

// node_modules/fake-indexeddb/build/esm/lib/binarySearchTree.js
var MAX_TOMBSTONE_FACTOR = 2 / 3;
var EVERYTHING_KEY_RANGE = new FDBKeyRange_default(void 0, void 0, false, false);
var BinarySearchTree = class {
  _numTombstones = 0;
  _numNodes = 0;
  /**
   *
   * @param keysAreUnique - whether keys can be unique, and thus whether we cn skip checking `record.value` when
   * comparing. This is basically used to distinguish ObjectStores (where the value is the entire object, not used
   * as a key) from non-unique Indexes (where both the key and the value are meaningful keys used for sorting)
   */
  constructor(keysAreUnique) {
    this._keysAreUnique = !!keysAreUnique;
  }
  size() {
    return this._numNodes - this._numTombstones;
  }
  get(record) {
    return this._getByComparator(this._root, (otherRecord) => this._compare(record, otherRecord));
  }
  contains(record) {
    return !!this.get(record);
  }
  _compare(a, b) {
    const keyComparison = cmp_default(a.key, b.key);
    if (keyComparison !== 0) {
      return keyComparison;
    }
    return this._keysAreUnique ? 0 : cmp_default(a.value, b.value);
  }
  _getByComparator(node, comparator) {
    let current = node;
    while (current) {
      const comparison = comparator(current.record);
      if (comparison < 0) {
        current = current.left;
      } else if (comparison > 0) {
        current = current.right;
      } else {
        return current.record;
      }
    }
  }
  /**
   * Put a new record, and return the overwritten record if an overwrite occurred.
   * @param record
   * @param noOverwrite - throw a ConstraintError in case of overwrite
   */
  put(record, noOverwrite = false) {
    if (!this._root) {
      this._root = {
        record,
        left: void 0,
        right: void 0,
        parent: void 0,
        deleted: false,
        // the root is always black in a red-black tree
        red: false
      };
      this._numNodes++;
      return;
    }
    return this._put(this._root, record, noOverwrite);
  }
  _put(node, record, noOverwrite) {
    const comparison = this._compare(record, node.record);
    if (comparison < 0) {
      if (node.left) {
        return this._put(node.left, record, noOverwrite);
      } else {
        node.left = {
          record,
          left: void 0,
          right: void 0,
          parent: node,
          deleted: false,
          red: true
        };
        this._onNewNodeInserted(node.left);
      }
    } else if (comparison > 0) {
      if (node.right) {
        return this._put(node.right, record, noOverwrite);
      } else {
        node.right = {
          record,
          left: void 0,
          right: void 0,
          parent: node,
          deleted: false,
          red: true
        };
        this._onNewNodeInserted(node.right);
      }
    } else if (node.deleted) {
      node.deleted = false;
      node.record = record;
      this._numTombstones--;
    } else if (noOverwrite) {
      throw new ConstraintError();
    } else {
      const overwrittenRecord = node.record;
      node.record = record;
      return overwrittenRecord;
    }
  }
  delete(record) {
    if (!this._root) {
      return;
    }
    this._delete(this._root, record);
    if (this._numTombstones > this._numNodes * MAX_TOMBSTONE_FACTOR) {
      const records = [...this.getAllRecords()];
      this._root = this._rebuild(records, void 0, false);
      this._numNodes = records.length;
      this._numTombstones = 0;
    }
  }
  _delete(node, record) {
    if (!node) {
      return;
    }
    const comparison = this._compare(record, node.record);
    if (comparison < 0) {
      this._delete(node.left, record);
    } else if (comparison > 0) {
      this._delete(node.right, record);
    } else if (!node.deleted) {
      this._numTombstones++;
      node.deleted = true;
    }
  }
  *getAllRecords(descending = false) {
    yield* this.getRecords(EVERYTHING_KEY_RANGE, descending);
  }
  *getRecords(keyRange, descending = false) {
    yield* this._getRecordsForNode(this._root, keyRange, descending);
  }
  *_getRecordsForNode(node, keyRange, descending = false) {
    if (!node) {
      return;
    }
    yield* this._findRecords(node, keyRange, descending);
  }
  *_findRecords(node, keyRange, descending = false) {
    const {
      lower,
      upper,
      lowerOpen,
      upperOpen
    } = keyRange;
    const {
      record: {
        key
      }
    } = node;
    const lowerComparison = lower === void 0 ? -1 : cmp_default(lower, key);
    const upperComparison = upper === void 0 ? 1 : cmp_default(upper, key);
    const moreLeft = this._keysAreUnique ? lowerComparison < 0 : lowerComparison <= 0;
    const moreRight = this._keysAreUnique ? upperComparison > 0 : upperComparison >= 0;
    const moreStart = descending ? moreRight : moreLeft;
    const moreEnd = descending ? moreLeft : moreRight;
    const start = descending ? "right" : "left";
    const end = descending ? "left" : "right";
    const lowerMatches = lowerOpen ? lowerComparison < 0 : lowerComparison <= 0;
    const upperMatches = upperOpen ? upperComparison > 0 : upperComparison >= 0;
    if (moreStart && node[start]) {
      yield* this._findRecords(node[start], keyRange, descending);
    }
    if (lowerMatches && upperMatches && !node.deleted) {
      yield node.record;
    }
    if (moreEnd && node[end]) {
      yield* this._findRecords(node[end], keyRange, descending);
    }
  }
  _onNewNodeInserted(newNode) {
    this._numNodes++;
    this._rebalanceTree(newNode);
  }
  // based on https://en.wikipedia.org/wiki/Red%E2%80%93black_tree#Insertion
  _rebalanceTree(node) {
    let parent = node.parent;
    do {
      if (!parent.red) {
        return;
      }
      const grandparent = parent.parent;
      if (!grandparent) {
        parent.red = false;
        return;
      }
      const parentIsRightChild = parent === grandparent.right;
      const uncle = parentIsRightChild ? grandparent.left : grandparent.right;
      if (!uncle || !uncle.red) {
        if (node === (parentIsRightChild ? parent.left : parent.right)) {
          this._rotateSubtree(parent, parentIsRightChild);
          node = parent;
          parent = parentIsRightChild ? grandparent.right : grandparent.left;
        }
        this._rotateSubtree(grandparent, !parentIsRightChild);
        parent.red = false;
        grandparent.red = true;
        return;
      }
      parent.red = false;
      uncle.red = false;
      grandparent.red = true;
      node = grandparent;
    } while (node.parent ? parent = node.parent : false);
  }
  // based on https://en.wikipedia.org/wiki/Red%E2%80%93black_tree#Implementation
  _rotateSubtree(node, right) {
    const parent = node.parent;
    const newRoot = right ? node.left : node.right;
    const newChild = right ? newRoot.right : newRoot.left;
    node[right ? "left" : "right"] = newChild;
    if (newChild) {
      newChild.parent = node;
    }
    newRoot[right ? "right" : "left"] = node;
    newRoot.parent = parent;
    node.parent = newRoot;
    if (parent) {
      parent[node === parent.right ? "right" : "left"] = newRoot;
    } else {
      this._root = newRoot;
    }
    return newRoot;
  }
  // rebuild the whole tree from scratch, used to avoid too many deletion tombstones accumulating
  _rebuild(records, parent, red) {
    const {
      length
    } = records;
    if (!length) {
      return void 0;
    }
    const mid = length >>> 1;
    const node = {
      record: records[mid],
      left: void 0,
      right: void 0,
      parent,
      deleted: false,
      red
    };
    const left = this._rebuild(records.slice(0, mid), node, !red);
    const right = this._rebuild(records.slice(mid + 1), node, !red);
    node.left = left;
    node.right = right;
    return node;
  }
};

// node_modules/fake-indexeddb/build/esm/lib/RecordStore.js
var RecordStore = class {
  constructor(keysAreUnique) {
    this.keysAreUnique = keysAreUnique;
    this.records = new BinarySearchTree(this.keysAreUnique);
  }
  get(key) {
    const range = key instanceof FDBKeyRange_default ? key : FDBKeyRange_default.only(key);
    return this.records.getRecords(range).next().value;
  }
  /**
   * Put a new record, and return the overwritten record if an overwrite occurred.
   * @param newRecord
   * @param noOverwrite - throw a ConstraintError in case of overwrite
   */
  put(newRecord, noOverwrite = false) {
    return this.records.put(newRecord, noOverwrite);
  }
  delete(key) {
    const range = key instanceof FDBKeyRange_default ? key : FDBKeyRange_default.only(key);
    const deletedRecords = [...this.records.getRecords(range)];
    for (const record of deletedRecords) {
      this.records.delete(record);
    }
    return deletedRecords;
  }
  deleteByValue(key) {
    const range = key instanceof FDBKeyRange_default ? key : FDBKeyRange_default.only(key);
    const deletedRecords = [];
    for (const record of this.records.getAllRecords()) {
      if (range.includes(record.value)) {
        this.records.delete(record);
        deletedRecords.push(record);
      }
    }
    return deletedRecords;
  }
  clear() {
    const deletedRecords = [...this.records.getAllRecords()];
    this.records = new BinarySearchTree(this.keysAreUnique);
    return deletedRecords;
  }
  values(range, direction = "next") {
    const descending = direction === "prev" || direction === "prevunique";
    const records = range ? this.records.getRecords(range, descending) : this.records.getAllRecords(descending);
    return {
      [Symbol.iterator]: () => {
        const next = () => {
          return records.next();
        };
        if (direction === "next" || direction === "prev") {
          return {
            next
          };
        }
        if (direction === "nextunique") {
          let previousValue = void 0;
          return {
            next: () => {
              let current2 = next();
              while (!current2.done && previousValue !== void 0 && cmp_default(previousValue.key, current2.value.key) === 0) {
                current2 = next();
              }
              previousValue = current2.value;
              return current2;
            }
          };
        }
        let current = next();
        let nextResult = next();
        return {
          next: () => {
            while (!nextResult.done && cmp_default(current.value.key, nextResult.value.key) === 0) {
              current = nextResult;
              nextResult = next();
            }
            const result = current;
            current = nextResult;
            nextResult = next();
            return result;
          }
        };
      }
    };
  }
  size() {
    return this.records.size();
  }
};
var RecordStore_default = RecordStore;

// node_modules/fake-indexeddb/build/esm/lib/Index.js
var Index = class {
  deleted = false;
  // Initialized should be used to decide whether to throw an error or abort the versionchange transaction when there is a
  // constraint
  initialized = false;
  constructor(rawObjectStore, name, keyPath, multiEntry, unique) {
    this.rawObjectStore = rawObjectStore;
    this.name = name;
    this.keyPath = keyPath;
    this.multiEntry = multiEntry;
    this.unique = unique;
    this.records = new RecordStore_default(unique);
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-retrieving-a-value-from-an-index
  getKey(key) {
    const record = this.records.get(key);
    return record !== void 0 ? record.value : void 0;
  }
  // http://w3c.github.io/IndexedDB/#retrieve-multiple-referenced-values-from-an-index
  getAllKeys(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(structuredClone(record.value));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#index-referenced-value-retrieval-operation
  getValue(key) {
    const record = this.records.get(key);
    return record !== void 0 ? this.rawObjectStore.getValue(record.value) : void 0;
  }
  // http://w3c.github.io/IndexedDB/#retrieve-multiple-referenced-values-from-an-index
  getAllValues(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(this.rawObjectStore.getValue(record.value));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // https://www.w3.org/TR/IndexedDB/#dom-idbindex-getallrecords
  getAllRecords(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(new FDBRecord_default(structuredClone(record.key), structuredClone(this.rawObjectStore.getKey(record.value)), this.rawObjectStore.getValue(record.value)));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-storing-a-record-into-an-object-store (step 7)
  storeRecord(newRecord) {
    let indexKey;
    try {
      indexKey = extractKey_default(this.keyPath, newRecord.value).key;
    } catch (err) {
      if (err.name === "DataError") {
        return;
      }
      throw err;
    }
    if (!this.multiEntry || !Array.isArray(indexKey)) {
      try {
        valueToKey_default(indexKey);
      } catch (e) {
        return;
      }
    } else {
      const keep = [];
      for (const part of indexKey) {
        if (keep.indexOf(part) < 0) {
          try {
            keep.push(valueToKey_default(part));
          } catch (err) {
          }
        }
      }
      indexKey = keep;
    }
    if (!this.multiEntry || !Array.isArray(indexKey)) {
      if (this.unique) {
        const existingRecord = this.records.get(indexKey);
        if (existingRecord) {
          throw new ConstraintError();
        }
      }
    } else {
      if (this.unique) {
        for (const individualIndexKey of indexKey) {
          const existingRecord = this.records.get(individualIndexKey);
          if (existingRecord) {
            throw new ConstraintError();
          }
        }
      }
    }
    if (!this.multiEntry || !Array.isArray(indexKey)) {
      this.records.put({
        key: indexKey,
        value: newRecord.key
      });
    } else {
      for (const individualIndexKey of indexKey) {
        this.records.put({
          key: individualIndexKey,
          value: newRecord.key
        });
      }
    }
  }
  initialize(transaction) {
    if (this.initialized) {
      throw new Error("Index already initialized");
    }
    transaction._execRequestAsync({
      operation: () => {
        try {
          for (const record of this.rawObjectStore.records.values()) {
            this.storeRecord(record);
          }
          this.initialized = true;
        } catch (err) {
          transaction._abort(err.name);
        }
      },
      source: null
    });
  }
  count(range) {
    let count = 0;
    for (const record of this.records.values(range)) {
      count += 1;
    }
    return count;
  }
};
var Index_default = Index;

// node_modules/fake-indexeddb/build/esm/lib/validateKeyPath.js
var validateKeyPath = (keyPath, parent) => {
  if (keyPath !== void 0 && keyPath !== null && typeof keyPath !== "string" && keyPath.toString && (parent === "array" || !Array.isArray(keyPath))) {
    keyPath = keyPath.toString();
  }
  if (typeof keyPath === "string") {
    if (keyPath === "" && parent !== "string") {
      return;
    }
    try {
      const validIdentifierRegex = (
        // eslint-disable-next-line no-misleading-character-class
        /^(?:[$A-Z_a-z\xAA\xB5\xBA\xC0-\xD6\xD8-\xF6\xF8-\u02C1\u02C6-\u02D1\u02E0-\u02E4\u02EC\u02EE\u0370-\u0374\u0376\u0377\u037A-\u037D\u037F\u0386\u0388-\u038A\u038C\u038E-\u03A1\u03A3-\u03F5\u03F7-\u0481\u048A-\u052F\u0531-\u0556\u0559\u0561-\u0587\u05D0-\u05EA\u05F0-\u05F2\u0620-\u064A\u066E\u066F\u0671-\u06D3\u06D5\u06E5\u06E6\u06EE\u06EF\u06FA-\u06FC\u06FF\u0710\u0712-\u072F\u074D-\u07A5\u07B1\u07CA-\u07EA\u07F4\u07F5\u07FA\u0800-\u0815\u081A\u0824\u0828\u0840-\u0858\u08A0-\u08B2\u0904-\u0939\u093D\u0950\u0958-\u0961\u0971-\u0980\u0985-\u098C\u098F\u0990\u0993-\u09A8\u09AA-\u09B0\u09B2\u09B6-\u09B9\u09BD\u09CE\u09DC\u09DD\u09DF-\u09E1\u09F0\u09F1\u0A05-\u0A0A\u0A0F\u0A10\u0A13-\u0A28\u0A2A-\u0A30\u0A32\u0A33\u0A35\u0A36\u0A38\u0A39\u0A59-\u0A5C\u0A5E\u0A72-\u0A74\u0A85-\u0A8D\u0A8F-\u0A91\u0A93-\u0AA8\u0AAA-\u0AB0\u0AB2\u0AB3\u0AB5-\u0AB9\u0ABD\u0AD0\u0AE0\u0AE1\u0B05-\u0B0C\u0B0F\u0B10\u0B13-\u0B28\u0B2A-\u0B30\u0B32\u0B33\u0B35-\u0B39\u0B3D\u0B5C\u0B5D\u0B5F-\u0B61\u0B71\u0B83\u0B85-\u0B8A\u0B8E-\u0B90\u0B92-\u0B95\u0B99\u0B9A\u0B9C\u0B9E\u0B9F\u0BA3\u0BA4\u0BA8-\u0BAA\u0BAE-\u0BB9\u0BD0\u0C05-\u0C0C\u0C0E-\u0C10\u0C12-\u0C28\u0C2A-\u0C39\u0C3D\u0C58\u0C59\u0C60\u0C61\u0C85-\u0C8C\u0C8E-\u0C90\u0C92-\u0CA8\u0CAA-\u0CB3\u0CB5-\u0CB9\u0CBD\u0CDE\u0CE0\u0CE1\u0CF1\u0CF2\u0D05-\u0D0C\u0D0E-\u0D10\u0D12-\u0D3A\u0D3D\u0D4E\u0D60\u0D61\u0D7A-\u0D7F\u0D85-\u0D96\u0D9A-\u0DB1\u0DB3-\u0DBB\u0DBD\u0DC0-\u0DC6\u0E01-\u0E30\u0E32\u0E33\u0E40-\u0E46\u0E81\u0E82\u0E84\u0E87\u0E88\u0E8A\u0E8D\u0E94-\u0E97\u0E99-\u0E9F\u0EA1-\u0EA3\u0EA5\u0EA7\u0EAA\u0EAB\u0EAD-\u0EB0\u0EB2\u0EB3\u0EBD\u0EC0-\u0EC4\u0EC6\u0EDC-\u0EDF\u0F00\u0F40-\u0F47\u0F49-\u0F6C\u0F88-\u0F8C\u1000-\u102A\u103F\u1050-\u1055\u105A-\u105D\u1061\u1065\u1066\u106E-\u1070\u1075-\u1081\u108E\u10A0-\u10C5\u10C7\u10CD\u10D0-\u10FA\u10FC-\u1248\u124A-\u124D\u1250-\u1256\u1258\u125A-\u125D\u1260-\u1288\u128A-\u128D\u1290-\u12B0\u12B2-\u12B5\u12B8-\u12BE\u12C0\u12C2-\u12C5\u12C8-\u12D6\u12D8-\u1310\u1312-\u1315\u1318-\u135A\u1380-\u138F\u13A0-\u13F4\u1401-\u166C\u166F-\u167F\u1681-\u169A\u16A0-\u16EA\u16EE-\u16F8\u1700-\u170C\u170E-\u1711\u1720-\u1731\u1740-\u1751\u1760-\u176C\u176E-\u1770\u1780-\u17B3\u17D7\u17DC\u1820-\u1877\u1880-\u18A8\u18AA\u18B0-\u18F5\u1900-\u191E\u1950-\u196D\u1970-\u1974\u1980-\u19AB\u19C1-\u19C7\u1A00-\u1A16\u1A20-\u1A54\u1AA7\u1B05-\u1B33\u1B45-\u1B4B\u1B83-\u1BA0\u1BAE\u1BAF\u1BBA-\u1BE5\u1C00-\u1C23\u1C4D-\u1C4F\u1C5A-\u1C7D\u1CE9-\u1CEC\u1CEE-\u1CF1\u1CF5\u1CF6\u1D00-\u1DBF\u1E00-\u1F15\u1F18-\u1F1D\u1F20-\u1F45\u1F48-\u1F4D\u1F50-\u1F57\u1F59\u1F5B\u1F5D\u1F5F-\u1F7D\u1F80-\u1FB4\u1FB6-\u1FBC\u1FBE\u1FC2-\u1FC4\u1FC6-\u1FCC\u1FD0-\u1FD3\u1FD6-\u1FDB\u1FE0-\u1FEC\u1FF2-\u1FF4\u1FF6-\u1FFC\u2071\u207F\u2090-\u209C\u2102\u2107\u210A-\u2113\u2115\u2119-\u211D\u2124\u2126\u2128\u212A-\u212D\u212F-\u2139\u213C-\u213F\u2145-\u2149\u214E\u2160-\u2188\u2C00-\u2C2E\u2C30-\u2C5E\u2C60-\u2CE4\u2CEB-\u2CEE\u2CF2\u2CF3\u2D00-\u2D25\u2D27\u2D2D\u2D30-\u2D67\u2D6F\u2D80-\u2D96\u2DA0-\u2DA6\u2DA8-\u2DAE\u2DB0-\u2DB6\u2DB8-\u2DBE\u2DC0-\u2DC6\u2DC8-\u2DCE\u2DD0-\u2DD6\u2DD8-\u2DDE\u2E2F\u3005-\u3007\u3021-\u3029\u3031-\u3035\u3038-\u303C\u3041-\u3096\u309D-\u309F\u30A1-\u30FA\u30FC-\u30FF\u3105-\u312D\u3131-\u318E\u31A0-\u31BA\u31F0-\u31FF\u3400-\u4DB5\u4E00-\u9FCC\uA000-\uA48C\uA4D0-\uA4FD\uA500-\uA60C\uA610-\uA61F\uA62A\uA62B\uA640-\uA66E\uA67F-\uA69D\uA6A0-\uA6EF\uA717-\uA71F\uA722-\uA788\uA78B-\uA78E\uA790-\uA7AD\uA7B0\uA7B1\uA7F7-\uA801\uA803-\uA805\uA807-\uA80A\uA80C-\uA822\uA840-\uA873\uA882-\uA8B3\uA8F2-\uA8F7\uA8FB\uA90A-\uA925\uA930-\uA946\uA960-\uA97C\uA984-\uA9B2\uA9CF\uA9E0-\uA9E4\uA9E6-\uA9EF\uA9FA-\uA9FE\uAA00-\uAA28\uAA40-\uAA42\uAA44-\uAA4B\uAA60-\uAA76\uAA7A\uAA7E-\uAAAF\uAAB1\uAAB5\uAAB6\uAAB9-\uAABD\uAAC0\uAAC2\uAADB-\uAADD\uAAE0-\uAAEA\uAAF2-\uAAF4\uAB01-\uAB06\uAB09-\uAB0E\uAB11-\uAB16\uAB20-\uAB26\uAB28-\uAB2E\uAB30-\uAB5A\uAB5C-\uAB5F\uAB64\uAB65\uABC0-\uABE2\uAC00-\uD7A3\uD7B0-\uD7C6\uD7CB-\uD7FB\uF900-\uFA6D\uFA70-\uFAD9\uFB00-\uFB06\uFB13-\uFB17\uFB1D\uFB1F-\uFB28\uFB2A-\uFB36\uFB38-\uFB3C\uFB3E\uFB40\uFB41\uFB43\uFB44\uFB46-\uFBB1\uFBD3-\uFD3D\uFD50-\uFD8F\uFD92-\uFDC7\uFDF0-\uFDFB\uFE70-\uFE74\uFE76-\uFEFC\uFF21-\uFF3A\uFF41-\uFF5A\uFF66-\uFFBE\uFFC2-\uFFC7\uFFCA-\uFFCF\uFFD2-\uFFD7\uFFDA-\uFFDC])(?:[$0-9A-Z_a-z\xAA\xB5\xBA\xC0-\xD6\xD8-\xF6\xF8-\u02C1\u02C6-\u02D1\u02E0-\u02E4\u02EC\u02EE\u0300-\u0374\u0376\u0377\u037A-\u037D\u037F\u0386\u0388-\u038A\u038C\u038E-\u03A1\u03A3-\u03F5\u03F7-\u0481\u0483-\u0487\u048A-\u052F\u0531-\u0556\u0559\u0561-\u0587\u0591-\u05BD\u05BF\u05C1\u05C2\u05C4\u05C5\u05C7\u05D0-\u05EA\u05F0-\u05F2\u0610-\u061A\u0620-\u0669\u066E-\u06D3\u06D5-\u06DC\u06DF-\u06E8\u06EA-\u06FC\u06FF\u0710-\u074A\u074D-\u07B1\u07C0-\u07F5\u07FA\u0800-\u082D\u0840-\u085B\u08A0-\u08B2\u08E4-\u0963\u0966-\u096F\u0971-\u0983\u0985-\u098C\u098F\u0990\u0993-\u09A8\u09AA-\u09B0\u09B2\u09B6-\u09B9\u09BC-\u09C4\u09C7\u09C8\u09CB-\u09CE\u09D7\u09DC\u09DD\u09DF-\u09E3\u09E6-\u09F1\u0A01-\u0A03\u0A05-\u0A0A\u0A0F\u0A10\u0A13-\u0A28\u0A2A-\u0A30\u0A32\u0A33\u0A35\u0A36\u0A38\u0A39\u0A3C\u0A3E-\u0A42\u0A47\u0A48\u0A4B-\u0A4D\u0A51\u0A59-\u0A5C\u0A5E\u0A66-\u0A75\u0A81-\u0A83\u0A85-\u0A8D\u0A8F-\u0A91\u0A93-\u0AA8\u0AAA-\u0AB0\u0AB2\u0AB3\u0AB5-\u0AB9\u0ABC-\u0AC5\u0AC7-\u0AC9\u0ACB-\u0ACD\u0AD0\u0AE0-\u0AE3\u0AE6-\u0AEF\u0B01-\u0B03\u0B05-\u0B0C\u0B0F\u0B10\u0B13-\u0B28\u0B2A-\u0B30\u0B32\u0B33\u0B35-\u0B39\u0B3C-\u0B44\u0B47\u0B48\u0B4B-\u0B4D\u0B56\u0B57\u0B5C\u0B5D\u0B5F-\u0B63\u0B66-\u0B6F\u0B71\u0B82\u0B83\u0B85-\u0B8A\u0B8E-\u0B90\u0B92-\u0B95\u0B99\u0B9A\u0B9C\u0B9E\u0B9F\u0BA3\u0BA4\u0BA8-\u0BAA\u0BAE-\u0BB9\u0BBE-\u0BC2\u0BC6-\u0BC8\u0BCA-\u0BCD\u0BD0\u0BD7\u0BE6-\u0BEF\u0C00-\u0C03\u0C05-\u0C0C\u0C0E-\u0C10\u0C12-\u0C28\u0C2A-\u0C39\u0C3D-\u0C44\u0C46-\u0C48\u0C4A-\u0C4D\u0C55\u0C56\u0C58\u0C59\u0C60-\u0C63\u0C66-\u0C6F\u0C81-\u0C83\u0C85-\u0C8C\u0C8E-\u0C90\u0C92-\u0CA8\u0CAA-\u0CB3\u0CB5-\u0CB9\u0CBC-\u0CC4\u0CC6-\u0CC8\u0CCA-\u0CCD\u0CD5\u0CD6\u0CDE\u0CE0-\u0CE3\u0CE6-\u0CEF\u0CF1\u0CF2\u0D01-\u0D03\u0D05-\u0D0C\u0D0E-\u0D10\u0D12-\u0D3A\u0D3D-\u0D44\u0D46-\u0D48\u0D4A-\u0D4E\u0D57\u0D60-\u0D63\u0D66-\u0D6F\u0D7A-\u0D7F\u0D82\u0D83\u0D85-\u0D96\u0D9A-\u0DB1\u0DB3-\u0DBB\u0DBD\u0DC0-\u0DC6\u0DCA\u0DCF-\u0DD4\u0DD6\u0DD8-\u0DDF\u0DE6-\u0DEF\u0DF2\u0DF3\u0E01-\u0E3A\u0E40-\u0E4E\u0E50-\u0E59\u0E81\u0E82\u0E84\u0E87\u0E88\u0E8A\u0E8D\u0E94-\u0E97\u0E99-\u0E9F\u0EA1-\u0EA3\u0EA5\u0EA7\u0EAA\u0EAB\u0EAD-\u0EB9\u0EBB-\u0EBD\u0EC0-\u0EC4\u0EC6\u0EC8-\u0ECD\u0ED0-\u0ED9\u0EDC-\u0EDF\u0F00\u0F18\u0F19\u0F20-\u0F29\u0F35\u0F37\u0F39\u0F3E-\u0F47\u0F49-\u0F6C\u0F71-\u0F84\u0F86-\u0F97\u0F99-\u0FBC\u0FC6\u1000-\u1049\u1050-\u109D\u10A0-\u10C5\u10C7\u10CD\u10D0-\u10FA\u10FC-\u1248\u124A-\u124D\u1250-\u1256\u1258\u125A-\u125D\u1260-\u1288\u128A-\u128D\u1290-\u12B0\u12B2-\u12B5\u12B8-\u12BE\u12C0\u12C2-\u12C5\u12C8-\u12D6\u12D8-\u1310\u1312-\u1315\u1318-\u135A\u135D-\u135F\u1380-\u138F\u13A0-\u13F4\u1401-\u166C\u166F-\u167F\u1681-\u169A\u16A0-\u16EA\u16EE-\u16F8\u1700-\u170C\u170E-\u1714\u1720-\u1734\u1740-\u1753\u1760-\u176C\u176E-\u1770\u1772\u1773\u1780-\u17D3\u17D7\u17DC\u17DD\u17E0-\u17E9\u180B-\u180D\u1810-\u1819\u1820-\u1877\u1880-\u18AA\u18B0-\u18F5\u1900-\u191E\u1920-\u192B\u1930-\u193B\u1946-\u196D\u1970-\u1974\u1980-\u19AB\u19B0-\u19C9\u19D0-\u19D9\u1A00-\u1A1B\u1A20-\u1A5E\u1A60-\u1A7C\u1A7F-\u1A89\u1A90-\u1A99\u1AA7\u1AB0-\u1ABD\u1B00-\u1B4B\u1B50-\u1B59\u1B6B-\u1B73\u1B80-\u1BF3\u1C00-\u1C37\u1C40-\u1C49\u1C4D-\u1C7D\u1CD0-\u1CD2\u1CD4-\u1CF6\u1CF8\u1CF9\u1D00-\u1DF5\u1DFC-\u1F15\u1F18-\u1F1D\u1F20-\u1F45\u1F48-\u1F4D\u1F50-\u1F57\u1F59\u1F5B\u1F5D\u1F5F-\u1F7D\u1F80-\u1FB4\u1FB6-\u1FBC\u1FBE\u1FC2-\u1FC4\u1FC6-\u1FCC\u1FD0-\u1FD3\u1FD6-\u1FDB\u1FE0-\u1FEC\u1FF2-\u1FF4\u1FF6-\u1FFC\u200C\u200D\u203F\u2040\u2054\u2071\u207F\u2090-\u209C\u20D0-\u20DC\u20E1\u20E5-\u20F0\u2102\u2107\u210A-\u2113\u2115\u2119-\u211D\u2124\u2126\u2128\u212A-\u212D\u212F-\u2139\u213C-\u213F\u2145-\u2149\u214E\u2160-\u2188\u2C00-\u2C2E\u2C30-\u2C5E\u2C60-\u2CE4\u2CEB-\u2CF3\u2D00-\u2D25\u2D27\u2D2D\u2D30-\u2D67\u2D6F\u2D7F-\u2D96\u2DA0-\u2DA6\u2DA8-\u2DAE\u2DB0-\u2DB6\u2DB8-\u2DBE\u2DC0-\u2DC6\u2DC8-\u2DCE\u2DD0-\u2DD6\u2DD8-\u2DDE\u2DE0-\u2DFF\u2E2F\u3005-\u3007\u3021-\u302F\u3031-\u3035\u3038-\u303C\u3041-\u3096\u3099\u309A\u309D-\u309F\u30A1-\u30FA\u30FC-\u30FF\u3105-\u312D\u3131-\u318E\u31A0-\u31BA\u31F0-\u31FF\u3400-\u4DB5\u4E00-\u9FCC\uA000-\uA48C\uA4D0-\uA4FD\uA500-\uA60C\uA610-\uA62B\uA640-\uA66F\uA674-\uA67D\uA67F-\uA69D\uA69F-\uA6F1\uA717-\uA71F\uA722-\uA788\uA78B-\uA78E\uA790-\uA7AD\uA7B0\uA7B1\uA7F7-\uA827\uA840-\uA873\uA880-\uA8C4\uA8D0-\uA8D9\uA8E0-\uA8F7\uA8FB\uA900-\uA92D\uA930-\uA953\uA960-\uA97C\uA980-\uA9C0\uA9CF-\uA9D9\uA9E0-\uA9FE\uAA00-\uAA36\uAA40-\uAA4D\uAA50-\uAA59\uAA60-\uAA76\uAA7A-\uAAC2\uAADB-\uAADD\uAAE0-\uAAEF\uAAF2-\uAAF6\uAB01-\uAB06\uAB09-\uAB0E\uAB11-\uAB16\uAB20-\uAB26\uAB28-\uAB2E\uAB30-\uAB5A\uAB5C-\uAB5F\uAB64\uAB65\uABC0-\uABEA\uABEC\uABED\uABF0-\uABF9\uAC00-\uD7A3\uD7B0-\uD7C6\uD7CB-\uD7FB\uF900-\uFA6D\uFA70-\uFAD9\uFB00-\uFB06\uFB13-\uFB17\uFB1D-\uFB28\uFB2A-\uFB36\uFB38-\uFB3C\uFB3E\uFB40\uFB41\uFB43\uFB44\uFB46-\uFBB1\uFBD3-\uFD3D\uFD50-\uFD8F\uFD92-\uFDC7\uFDF0-\uFDFB\uFE00-\uFE0F\uFE20-\uFE2D\uFE33\uFE34\uFE4D-\uFE4F\uFE70-\uFE74\uFE76-\uFEFC\uFF10-\uFF19\uFF21-\uFF3A\uFF3F\uFF41-\uFF5A\uFF66-\uFFBE\uFFC2-\uFFC7\uFFCA-\uFFCF\uFFD2-\uFFD7\uFFDA-\uFFDC])*$/
      );
      if (keyPath.length >= 1 && validIdentifierRegex.test(keyPath)) {
        return;
      }
    } catch (err) {
      throw new SyntaxError(err.message);
    }
    if (keyPath.indexOf(" ") >= 0) {
      throw new SyntaxError("The keypath argument contains an invalid key path (no spaces allowed).");
    }
  }
  if (Array.isArray(keyPath) && keyPath.length > 0) {
    if (parent) {
      throw new SyntaxError("The keypath argument contains an invalid key path (nested arrays).");
    }
    for (const part of keyPath) {
      validateKeyPath(part, "array");
    }
    return;
  } else if (typeof keyPath === "string" && keyPath.indexOf(".") >= 0) {
    keyPath = keyPath.split(".");
    for (const part of keyPath) {
      validateKeyPath(part, "string");
    }
    return;
  }
  throw new SyntaxError();
};
var validateKeyPath_default = validateKeyPath;

// node_modules/fake-indexeddb/build/esm/FDBObjectStore.js
var confirmActiveTransaction2 = (objectStore) => {
  if (objectStore._rawObjectStore.deleted) {
    throw new InvalidStateError();
  }
  if (objectStore.transaction._state !== "active") {
    throw new TransactionInactiveError();
  }
};
var buildRecordAddPut = (objectStore, value, key) => {
  confirmActiveTransaction2(objectStore);
  if (objectStore.transaction.mode === "readonly") {
    throw new ReadOnlyError();
  }
  if (objectStore.keyPath !== null) {
    if (key !== void 0) {
      throw new DataError();
    }
  }
  const clone = cloneValueForInsertion(value, objectStore.transaction);
  if (objectStore.keyPath !== null) {
    const tempKey = extractKey_default(objectStore.keyPath, clone);
    if (tempKey.type === "found") {
      valueToKey_default(tempKey.key);
    } else {
      if (!objectStore._rawObjectStore.keyGenerator) {
        throw new DataError();
      } else if (!canInjectKey_default(objectStore.keyPath, clone)) {
        throw new DataError();
      }
    }
  }
  if (objectStore.keyPath === null && objectStore._rawObjectStore.keyGenerator === null && key === void 0) {
    throw new DataError();
  }
  if (key !== void 0) {
    key = valueToKey_default(key);
  }
  return {
    key,
    value: clone
  };
};
var FDBObjectStore = class {
  _indexesCache = /* @__PURE__ */ new Map();
  constructor(transaction, rawObjectStore) {
    this._rawObjectStore = rawObjectStore;
    this._name = rawObjectStore.name;
    this.keyPath = getKeyPath(rawObjectStore.keyPath);
    this.autoIncrement = rawObjectStore.autoIncrement;
    this.transaction = transaction;
    this.indexNames = new FakeDOMStringList_default(...Array.from(rawObjectStore.rawIndexes.keys()).sort());
  }
  get name() {
    return this._name;
  }
  // http://w3c.github.io/IndexedDB/#dom-idbobjectstore-name
  set name(name) {
    const transaction = this.transaction;
    if (!transaction.db._runningVersionchangeTransaction) {
      throw transaction._state === "active" ? new InvalidStateError() : new TransactionInactiveError();
    }
    confirmActiveTransaction2(this);
    name = String(name);
    if (name === this._name) {
      return;
    }
    if (this._rawObjectStore.rawDatabase.rawObjectStores.has(name)) {
      throw new ConstraintError();
    }
    const oldName = this._name;
    const oldObjectStoreNames = [...transaction.db.objectStoreNames];
    this._name = name;
    this._rawObjectStore.name = name;
    this.transaction._objectStoresCache.delete(oldName);
    this.transaction._objectStoresCache.set(name, this);
    this._rawObjectStore.rawDatabase.rawObjectStores.delete(oldName);
    this._rawObjectStore.rawDatabase.rawObjectStores.set(name, this._rawObjectStore);
    transaction.db.objectStoreNames = new FakeDOMStringList_default(...Array.from(this._rawObjectStore.rawDatabase.rawObjectStores.keys()).filter((objectStoreName) => {
      const objectStore = this._rawObjectStore.rawDatabase.rawObjectStores.get(objectStoreName);
      return objectStore && !objectStore.deleted;
    }).sort());
    const oldScope = new Set(transaction._scope);
    const oldTransactionObjectStoreNames = [...transaction.objectStoreNames];
    this.transaction._scope.delete(oldName);
    transaction._scope.add(name);
    transaction.objectStoreNames = new FakeDOMStringList_default(...Array.from(transaction._scope).sort());
    if (!this.transaction._createdObjectStores.has(this._rawObjectStore)) {
      transaction._rollbackLog.push(() => {
        this._name = oldName;
        this._rawObjectStore.name = oldName;
        this.transaction._objectStoresCache.delete(name);
        this.transaction._objectStoresCache.set(oldName, this);
        this._rawObjectStore.rawDatabase.rawObjectStores.delete(name);
        this._rawObjectStore.rawDatabase.rawObjectStores.set(oldName, this._rawObjectStore);
        transaction.db.objectStoreNames = new FakeDOMStringList_default(...oldObjectStoreNames);
        transaction._scope = oldScope;
        transaction.objectStoreNames = new FakeDOMStringList_default(...oldTransactionObjectStoreNames);
      });
    }
  }
  put(value, key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    const record = buildRecordAddPut(this, value, key);
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.storeRecord.bind(this._rawObjectStore, record, false, this.transaction._rollbackLog),
      source: this
    });
  }
  add(value, key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    const record = buildRecordAddPut(this, value, key);
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.storeRecord.bind(this._rawObjectStore, record, true, this.transaction._rollbackLog),
      source: this
    });
  }
  delete(key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    confirmActiveTransaction2(this);
    if (this.transaction.mode === "readonly") {
      throw new ReadOnlyError();
    }
    if (!(key instanceof FDBKeyRange_default)) {
      key = valueToKey_default(key);
    }
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.deleteRecord.bind(this._rawObjectStore, key, this.transaction._rollbackLog),
      source: this
    });
  }
  get(key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    confirmActiveTransaction2(this);
    if (!(key instanceof FDBKeyRange_default)) {
      key = valueToKey_default(key);
    }
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.getValue.bind(this._rawObjectStore, key),
      source: this
    });
  }
  // http://w3c.github.io/IndexedDB/#dom-idbobjectstore-getall
  getAll(queryOrOptions, count) {
    const options = extractGetAllOptions_default(queryOrOptions, count, arguments.length);
    confirmActiveTransaction2(this);
    const range = valueToKeyRange_default(options.query);
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.getAllValues.bind(this._rawObjectStore, range, options.count, options.direction),
      source: this
    });
  }
  // http://w3c.github.io/IndexedDB/#dom-idbobjectstore-getkey
  getKey(key) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    confirmActiveTransaction2(this);
    if (!(key instanceof FDBKeyRange_default)) {
      key = valueToKey_default(key);
    }
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.getKey.bind(this._rawObjectStore, key),
      source: this
    });
  }
  // http://w3c.github.io/IndexedDB/#dom-idbobjectstore-getallkeys
  getAllKeys(queryOrOptions, count) {
    const options = extractGetAllOptions_default(queryOrOptions, count, arguments.length);
    confirmActiveTransaction2(this);
    const range = valueToKeyRange_default(options.query);
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.getAllKeys.bind(this._rawObjectStore, range, options.count, options.direction),
      source: this
    });
  }
  // https://www.w3.org/TR/IndexedDB/#dom-idbobjectstore-getallrecords
  getAllRecords(options) {
    let query2;
    let count;
    let direction;
    if (options !== void 0) {
      if (options.query !== void 0) {
        query2 = options.query;
      }
      if (options.count !== void 0) {
        count = enforceRange_default(options.count, "unsigned long");
      }
      if (options.direction !== void 0) {
        direction = options.direction;
      }
    }
    confirmActiveTransaction2(this);
    const range = valueToKeyRange_default(query2);
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.getAllRecords.bind(this._rawObjectStore, range, count, direction),
      source: this
    });
  }
  clear() {
    confirmActiveTransaction2(this);
    if (this.transaction.mode === "readonly") {
      throw new ReadOnlyError();
    }
    return this.transaction._execRequestAsync({
      operation: this._rawObjectStore.clear.bind(this._rawObjectStore, this.transaction._rollbackLog),
      source: this
    });
  }
  openCursor(range, direction) {
    confirmActiveTransaction2(this);
    if (range === null) {
      range = void 0;
    }
    if (range !== void 0 && !(range instanceof FDBKeyRange_default)) {
      range = FDBKeyRange_default.only(valueToKey_default(range));
    }
    const request = new FDBRequest_default();
    request.source = this;
    request.transaction = this.transaction;
    const cursor = new FDBCursorWithValue_default(this, range, direction, request);
    return this.transaction._execRequestAsync({
      operation: cursor._iterate.bind(cursor),
      request,
      source: this
    });
  }
  openKeyCursor(range, direction) {
    confirmActiveTransaction2(this);
    if (range === null) {
      range = void 0;
    }
    if (range !== void 0 && !(range instanceof FDBKeyRange_default)) {
      range = FDBKeyRange_default.only(valueToKey_default(range));
    }
    const request = new FDBRequest_default();
    request.source = this;
    request.transaction = this.transaction;
    const cursor = new FDBCursor_default(this, range, direction, request, true);
    return this.transaction._execRequestAsync({
      operation: cursor._iterate.bind(cursor),
      request,
      source: this
    });
  }
  // tslint:-next-line max-line-length
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBObjectStore-createIndex-IDBIndex-DOMString-name-DOMString-sequence-DOMString--keyPath-IDBIndexParameters-optionalParameters
  createIndex(name, keyPath, optionalParameters = {}) {
    if (arguments.length < 2) {
      throw new TypeError();
    }
    const multiEntry = optionalParameters.multiEntry !== void 0 ? optionalParameters.multiEntry : false;
    const unique = optionalParameters.unique !== void 0 ? optionalParameters.unique : false;
    if (this.transaction.mode !== "versionchange") {
      throw new InvalidStateError();
    }
    confirmActiveTransaction2(this);
    if (this.indexNames.contains(name)) {
      throw new ConstraintError();
    }
    validateKeyPath_default(keyPath);
    if (Array.isArray(keyPath) && multiEntry) {
      throw new InvalidAccessError();
    }
    const indexNames = [...this.indexNames];
    const index = new Index_default(this._rawObjectStore, name, keyPath, multiEntry, unique);
    this.indexNames._push(name);
    this.indexNames._sort();
    this.transaction._createdIndexes.add(index);
    this._rawObjectStore.rawIndexes.set(name, index);
    index.initialize(this.transaction);
    this.transaction._rollbackLog.push(() => {
      index.deleted = true;
      this.indexNames = new FakeDOMStringList_default(...indexNames);
      this._rawObjectStore.rawIndexes.delete(index.name);
    });
    return new FDBIndex_default(this, index);
  }
  // https://w3c.github.io/IndexedDB/#dom-idbobjectstore-index
  index(name) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    if (this._rawObjectStore.deleted || this.transaction._state === "finished") {
      throw new InvalidStateError();
    }
    const index = this._indexesCache.get(name);
    if (index !== void 0) {
      return index;
    }
    const rawIndex = this._rawObjectStore.rawIndexes.get(name);
    if (!this.indexNames.contains(name) || rawIndex === void 0) {
      throw new NotFoundError();
    }
    const index2 = new FDBIndex_default(this, rawIndex);
    this._indexesCache.set(name, index2);
    return index2;
  }
  deleteIndex(name) {
    if (arguments.length === 0) {
      throw new TypeError();
    }
    if (this.transaction.mode !== "versionchange") {
      throw new InvalidStateError();
    }
    confirmActiveTransaction2(this);
    const rawIndex = this._rawObjectStore.rawIndexes.get(name);
    if (rawIndex === void 0) {
      throw new NotFoundError();
    }
    this.transaction._rollbackLog.push(() => {
      rawIndex.deleted = false;
      this._rawObjectStore.rawIndexes.set(rawIndex.name, rawIndex);
      this.indexNames._push(rawIndex.name);
      this.indexNames._sort();
    });
    this.indexNames = new FakeDOMStringList_default(...Array.from(this.indexNames).filter((indexName) => {
      return indexName !== name;
    }));
    rawIndex.deleted = true;
    this.transaction._execRequestAsync({
      operation: () => {
        const rawIndex2 = this._rawObjectStore.rawIndexes.get(name);
        if (rawIndex === rawIndex2) {
          this._rawObjectStore.rawIndexes.delete(name);
        }
      },
      source: this
    });
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBObjectStore-count-IDBRequest-any-key
  count(key) {
    confirmActiveTransaction2(this);
    if (key === null) {
      key = void 0;
    }
    if (key !== void 0 && !(key instanceof FDBKeyRange_default)) {
      key = FDBKeyRange_default.only(valueToKey_default(key));
    }
    return this.transaction._execRequestAsync({
      operation: () => {
        return this._rawObjectStore.count(key);
      },
      source: this
    });
  }
  get [Symbol.toStringTag]() {
    return "IDBObjectStore";
  }
};
var FDBObjectStore_default = FDBObjectStore;

// node_modules/fake-indexeddb/build/esm/lib/FakeEvent.js
var Event = class {
  eventPath = [];
  NONE = 0;
  CAPTURING_PHASE = 1;
  AT_TARGET = 2;
  BUBBLING_PHASE = 3;
  // Flags
  propagationStopped = false;
  immediatePropagationStopped = false;
  canceled = false;
  initialized = true;
  dispatched = false;
  target = null;
  currentTarget = null;
  eventPhase = 0;
  defaultPrevented = false;
  isTrusted = false;
  timeStamp = Date.now();
  constructor(type, eventInitDict = {}) {
    this.type = type;
    this.bubbles = eventInitDict.bubbles !== void 0 ? eventInitDict.bubbles : false;
    this.cancelable = eventInitDict.cancelable !== void 0 ? eventInitDict.cancelable : false;
  }
  preventDefault() {
    if (this.cancelable) {
      this.canceled = true;
    }
  }
  stopPropagation() {
    this.propagationStopped = true;
  }
  stopImmediatePropagation() {
    this.propagationStopped = true;
    this.immediatePropagationStopped = true;
  }
};
var FakeEvent_default = Event;

// node_modules/fake-indexeddb/build/esm/lib/scheduling.js
function getSetImmediateFromJsdom() {
  if (typeof navigator !== "undefined" && /jsdom/.test(navigator.userAgent)) {
    const outerRealmFunctionConstructor = Node.constructor;
    return new outerRealmFunctionConstructor("return setImmediate")();
  } else {
    return void 0;
  }
}
var schedulerPostTask = typeof scheduler !== "undefined" && ((fn) => scheduler.postTask(fn));
var doSetTimeout = (fn) => setTimeout(fn, 0);
var queueTask = (fn) => {
  const setImmediate = globalThis.setImmediate || getSetImmediateFromJsdom() || schedulerPostTask || doSetTimeout;
  setImmediate(fn);
};

// node_modules/fake-indexeddb/build/esm/FDBTransaction.js
var FDBTransaction = class extends FakeEventTarget_default {
  _state = "active";
  _started = false;
  _rollbackLog = [];
  _objectStoresCache = /* @__PURE__ */ new Map();
  _openRequest = null;
  error = null;
  onabort = null;
  oncomplete = null;
  onerror = null;
  _requests = [];
  _createdIndexes = /* @__PURE__ */ new Set();
  _createdObjectStores = /* @__PURE__ */ new Set();
  constructor(storeNames, mode2, durability, db) {
    super();
    this._scope = new Set(storeNames);
    this.mode = mode2;
    this.durability = durability;
    this.db = db;
    this.objectStoreNames = new FakeDOMStringList_default(...Array.from(this._scope).sort());
  }
  // https://w3c.github.io/IndexedDB/#abort-transaction
  _abort(errName) {
    for (const f of this._rollbackLog.reverse()) {
      f();
    }
    if (errName !== null) {
      const e = new DOMException(void 0, errName);
      this.error = e;
    }
    for (const {
      request
    } of this._requests) {
      if (request.readyState !== "done") {
        request.readyState = "done";
        if (request.source) {
          queueTask(() => {
            request.result = void 0;
            request.error = new AbortError();
            const event = new FakeEvent_default("error", {
              bubbles: true,
              cancelable: true
            });
            event.eventPath = [this.db, this];
            try {
              request.dispatchEvent(event);
            } catch (_err) {
              if (this._state === "active") {
                this._abort("AbortError");
              }
            }
          });
        }
      }
    }
    queueTask(() => {
      const isUpgradeTransaction = this.mode === "versionchange";
      if (isUpgradeTransaction) {
        this.db._rawDatabase.connections = this.db._rawDatabase.connections.filter((connection) => !connection._rawDatabase.transactions.includes(this));
      }
      const event = new FakeEvent_default("abort", {
        bubbles: true,
        cancelable: false
      });
      event.eventPath = [this.db];
      this.dispatchEvent(event);
      if (isUpgradeTransaction) {
        const request = this._openRequest;
        request.transaction = null;
        request.result = void 0;
      }
    });
    this._state = "finished";
  }
  abort() {
    if (this._state === "committing" || this._state === "finished") {
      throw new InvalidStateError();
    }
    this._state = "active";
    this._abort(null);
  }
  // http://w3c.github.io/IndexedDB/#dom-idbtransaction-objectstore
  objectStore(name) {
    if (this._state !== "active") {
      throw new InvalidStateError();
    }
    const objectStore = this._objectStoresCache.get(name);
    if (objectStore !== void 0) {
      return objectStore;
    }
    const rawObjectStore = this.db._rawDatabase.rawObjectStores.get(name);
    if (!this._scope.has(name) || rawObjectStore === void 0) {
      throw new NotFoundError();
    }
    const objectStore2 = new FDBObjectStore_default(this, rawObjectStore);
    this._objectStoresCache.set(name, objectStore2);
    return objectStore2;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-asynchronously-executing-a-request
  _execRequestAsync(obj) {
    const source = obj.source;
    const operation = obj.operation;
    let request = Object.hasOwn(obj, "request") ? obj.request : null;
    if (this._state !== "active") {
      throw new TransactionInactiveError();
    }
    if (!request) {
      if (!source) {
        request = new FDBRequest_default();
      } else {
        request = new FDBRequest_default();
        request.source = source;
        request.transaction = source.transaction;
      }
    }
    this._requests.push({
      operation,
      request
    });
    return request;
  }
  _start() {
    this._started = true;
    let operation;
    let request;
    while (this._requests.length > 0) {
      const r = this._requests.shift();
      if (r && r.request.readyState !== "done") {
        request = r.request;
        operation = r.operation;
        break;
      }
    }
    if (request && operation) {
      if (!request.source) {
        operation();
      } else {
        let defaultAction;
        let event;
        try {
          const result = operation();
          request.readyState = "done";
          request.result = result;
          request.error = void 0;
          if (this._state === "inactive") {
            this._state = "active";
          }
          event = new FakeEvent_default("success", {
            bubbles: false,
            cancelable: false
          });
        } catch (err) {
          request.readyState = "done";
          request.result = void 0;
          request.error = err;
          if (this._state === "inactive") {
            this._state = "active";
          }
          event = new FakeEvent_default("error", {
            bubbles: true,
            cancelable: true
          });
          defaultAction = this._abort.bind(this, err.name);
        }
        try {
          event.eventPath = [this.db, this];
          request.dispatchEvent(event);
        } catch (_err) {
          if (this._state === "active") {
            this._abort("AbortError");
            defaultAction = void 0;
          }
        }
        if (!event.canceled) {
          if (defaultAction) {
            defaultAction();
          }
        }
      }
      queueTask(this._start.bind(this));
      return;
    }
    if (this._state !== "finished") {
      this._state = "finished";
      if (!this.error) {
        const event = new FakeEvent_default("complete");
        this.dispatchEvent(event);
      }
    }
  }
  commit() {
    if (this._state !== "active") {
      throw new InvalidStateError();
    }
    this._state = "committing";
  }
  get [Symbol.toStringTag]() {
    return "IDBTransaction";
  }
};
var FDBTransaction_default = FDBTransaction;

// node_modules/fake-indexeddb/build/esm/lib/KeyGenerator.js
var MAX_KEY = 9007199254740992;
var KeyGenerator = class {
  // This is kind of wrong. Should start at 1 and increment only after record is saved
  num = 0;
  next() {
    if (this.num >= MAX_KEY) {
      throw new ConstraintError();
    }
    this.num += 1;
    return this.num;
  }
  // https://w3c.github.io/IndexedDB/#possibly-update-the-key-generator
  setIfLarger(num) {
    const value = Math.floor(Math.min(num, MAX_KEY)) - 1;
    if (value >= this.num) {
      this.num = value + 1;
    }
  }
};
var KeyGenerator_default = KeyGenerator;

// node_modules/fake-indexeddb/build/esm/lib/ObjectStore.js
var ObjectStore = class {
  deleted = false;
  records = new RecordStore_default(true);
  rawIndexes = /* @__PURE__ */ new Map();
  constructor(rawDatabase, name, keyPath, autoIncrement) {
    this.rawDatabase = rawDatabase;
    this.keyGenerator = autoIncrement === true ? new KeyGenerator_default() : null;
    this.deleted = false;
    this.name = name;
    this.keyPath = keyPath;
    this.autoIncrement = autoIncrement;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-retrieving-a-value-from-an-object-store
  getKey(key) {
    const record = this.records.get(key);
    return record !== void 0 ? structuredClone(record.key) : void 0;
  }
  // http://w3c.github.io/IndexedDB/#retrieve-multiple-keys-from-an-object-store
  getAllKeys(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(structuredClone(record.key));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-retrieving-a-value-from-an-object-store
  getValue(key) {
    const record = this.records.get(key);
    return record !== void 0 ? structuredClone(record.value) : void 0;
  }
  // http://w3c.github.io/IndexedDB/#retrieve-multiple-values-from-an-object-store
  getAllValues(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(structuredClone(record.value));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // https://www.w3.org/TR/IndexedDB/#dom-idbobjectstore-getallrecords
  getAllRecords(range, count, direction) {
    if (count === void 0 || count === 0) {
      count = Infinity;
    }
    const records = [];
    for (const record of this.records.values(range, direction)) {
      records.push(new FDBRecord_default(structuredClone(record.key), structuredClone(record.key), structuredClone(record.value)));
      if (records.length >= count) {
        break;
      }
    }
    return records;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-storing-a-record-into-an-object-store
  storeRecord(newRecord, noOverwrite, rollbackLog) {
    if (this.keyPath !== null) {
      const key = extractKey_default(this.keyPath, newRecord.value).key;
      if (key !== void 0) {
        newRecord.key = key;
      }
    }
    const rollbackLogForThisOperation = [];
    if (this.keyGenerator !== null && newRecord.key === void 0) {
      let rolledBack2 = false;
      const keyGeneratorBefore = this.keyGenerator.num;
      const rollbackKeyGenerator = () => {
        if (rolledBack2) {
          return;
        }
        rolledBack2 = true;
        if (this.keyGenerator) {
          this.keyGenerator.num = keyGeneratorBefore;
        }
      };
      rollbackLogForThisOperation.push(rollbackKeyGenerator);
      if (rollbackLog) {
        rollbackLog.push(rollbackKeyGenerator);
      }
      newRecord.key = this.keyGenerator.next();
      if (this.keyPath !== null) {
        if (Array.isArray(this.keyPath)) {
          throw new Error("Cannot have an array key path in an object store with a key generator");
        }
        let remainingKeyPath = this.keyPath;
        let object = newRecord.value;
        let identifier;
        let i = 0;
        while (i >= 0) {
          if (typeof object !== "object") {
            throw new DataError();
          }
          i = remainingKeyPath.indexOf(".");
          if (i >= 0) {
            identifier = remainingKeyPath.slice(0, i);
            remainingKeyPath = remainingKeyPath.slice(i + 1);
            if (!Object.hasOwn(object, identifier)) {
              Object.defineProperty(object, identifier, {
                configurable: true,
                enumerable: true,
                writable: true,
                value: {}
              });
            }
            object = object[identifier];
          }
        }
        identifier = remainingKeyPath;
        Object.defineProperty(object, identifier, {
          configurable: true,
          enumerable: true,
          writable: true,
          value: newRecord.key
        });
      }
    } else if (this.keyGenerator !== null && typeof newRecord.key === "number") {
      this.keyGenerator.setIfLarger(newRecord.key);
    }
    const existingRecord = this.records.put(newRecord, noOverwrite);
    let rolledBack = false;
    const rollbackStoreRecord = () => {
      if (rolledBack) {
        return;
      }
      rolledBack = true;
      if (existingRecord) {
        this.storeRecord(existingRecord, false);
      } else {
        this.deleteRecord(newRecord.key);
      }
    };
    rollbackLogForThisOperation.push(rollbackStoreRecord);
    if (rollbackLog) {
      rollbackLog.push(rollbackStoreRecord);
    }
    if (existingRecord) {
      for (const rawIndex of this.rawIndexes.values()) {
        rawIndex.records.deleteByValue(newRecord.key);
      }
    }
    try {
      for (const rawIndex of this.rawIndexes.values()) {
        if (rawIndex.initialized) {
          rawIndex.storeRecord(newRecord);
        }
      }
    } catch (err) {
      if (err.name === "ConstraintError") {
        for (const rollback of rollbackLogForThisOperation) {
          rollback();
        }
      }
      throw err;
    }
    return newRecord.key;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-deleting-records-from-an-object-store
  deleteRecord(key, rollbackLog) {
    const deletedRecords = this.records.delete(key);
    if (rollbackLog) {
      for (const record of deletedRecords) {
        rollbackLog.push(() => {
          this.storeRecord(record, true);
        });
      }
    }
    for (const rawIndex of this.rawIndexes.values()) {
      rawIndex.records.deleteByValue(key);
    }
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#dfn-steps-for-clearing-an-object-store
  clear(rollbackLog) {
    const deletedRecords = this.records.clear();
    if (rollbackLog) {
      for (const record of deletedRecords) {
        rollbackLog.push(() => {
          this.storeRecord(record, true);
        });
      }
    }
    for (const rawIndex of this.rawIndexes.values()) {
      rawIndex.records.clear();
    }
  }
  count(range) {
    if (range === void 0 || range.lower === void 0 && range.upper === void 0) {
      return this.records.size();
    }
    let count = 0;
    for (const record of this.records.values(range)) {
      count += 1;
    }
    return count;
  }
};
var ObjectStore_default = ObjectStore;

// node_modules/fake-indexeddb/build/esm/lib/closeConnection.js
var closeConnection = (connection, forced = false) => {
  connection._closePending = true;
  const transactionsComplete = connection._rawDatabase.transactions.every((transaction) => {
    return transaction._state === "finished";
  });
  if (transactionsComplete) {
    connection._closed = true;
    connection._rawDatabase.connections = connection._rawDatabase.connections.filter((otherConnection) => {
      return connection !== otherConnection;
    });
    if (forced) {
      const event = new FakeEvent_default("close", {
        bubbles: false,
        cancelable: false
      });
      event.eventPath = [];
      connection.dispatchEvent(event);
    }
  } else {
    queueTask(() => {
      closeConnection(connection, forced);
    });
  }
};
var closeConnection_default = closeConnection;

// node_modules/fake-indexeddb/build/esm/FDBDatabase.js
var confirmActiveVersionchangeTransaction = (database) => {
  let transaction;
  if (database._runningVersionchangeTransaction) {
    transaction = database._rawDatabase.transactions.findLast((tx) => {
      return tx.mode === "versionchange";
    });
  }
  if (!transaction) {
    throw new InvalidStateError();
  }
  if (transaction._state !== "active") {
    throw new TransactionInactiveError();
  }
  return transaction;
};
var FDBDatabase = class extends FakeEventTarget_default {
  _closePending = false;
  _closed = false;
  _runningVersionchangeTransaction = false;
  constructor(rawDatabase) {
    super();
    this._rawDatabase = rawDatabase;
    this._rawDatabase.connections.push(this);
    this.name = rawDatabase.name;
    this.version = rawDatabase.version;
    this.objectStoreNames = new FakeDOMStringList_default(...Array.from(rawDatabase.rawObjectStores.keys()).sort());
  }
  // http://w3c.github.io/IndexedDB/#dom-idbdatabase-createobjectstore
  createObjectStore(name, options = {}) {
    if (name === void 0) {
      throw new TypeError();
    }
    const transaction = confirmActiveVersionchangeTransaction(this);
    const keyPath = options !== null && options.keyPath !== void 0 ? options.keyPath : null;
    const autoIncrement = options !== null && options.autoIncrement !== void 0 ? options.autoIncrement : false;
    if (keyPath !== null) {
      validateKeyPath_default(keyPath);
    }
    if (this._rawDatabase.rawObjectStores.has(name)) {
      throw new ConstraintError();
    }
    if (autoIncrement && (keyPath === "" || Array.isArray(keyPath))) {
      throw new InvalidAccessError();
    }
    const objectStoreNames = [...this.objectStoreNames];
    const transactionObjectStoreNames = [...transaction.objectStoreNames];
    const rawObjectStore = new ObjectStore_default(this._rawDatabase, name, keyPath, autoIncrement);
    this.objectStoreNames._push(name);
    this.objectStoreNames._sort();
    transaction._scope.add(name);
    transaction._createdObjectStores.add(rawObjectStore);
    this._rawDatabase.rawObjectStores.set(name, rawObjectStore);
    transaction.objectStoreNames = new FakeDOMStringList_default(...this.objectStoreNames);
    transaction._rollbackLog.push(() => {
      rawObjectStore.deleted = true;
      this.objectStoreNames = new FakeDOMStringList_default(...objectStoreNames);
      transaction.objectStoreNames = new FakeDOMStringList_default(...transactionObjectStoreNames);
      transaction._scope.delete(rawObjectStore.name);
      this._rawDatabase.rawObjectStores.delete(rawObjectStore.name);
    });
    return transaction.objectStore(name);
  }
  // https://www.w3.org/TR/IndexedDB/#dom-idbdatabase-deleteobjectstore
  deleteObjectStore(name) {
    if (name === void 0) {
      throw new TypeError();
    }
    const transaction = confirmActiveVersionchangeTransaction(this);
    const store3 = this._rawDatabase.rawObjectStores.get(name);
    if (store3 === void 0) {
      throw new NotFoundError();
    }
    this.objectStoreNames = new FakeDOMStringList_default(...Array.from(this.objectStoreNames).filter((objectStoreName) => {
      return objectStoreName !== name;
    }));
    transaction.objectStoreNames = new FakeDOMStringList_default(...this.objectStoreNames);
    const objectStore = transaction._objectStoresCache.get(name);
    let prevIndexNames;
    if (objectStore) {
      prevIndexNames = [...objectStore.indexNames];
      objectStore.indexNames = new FakeDOMStringList_default();
    }
    transaction._rollbackLog.push(() => {
      store3.deleted = false;
      this._rawDatabase.rawObjectStores.set(store3.name, store3);
      this.objectStoreNames._push(store3.name);
      transaction.objectStoreNames._push(store3.name);
      this.objectStoreNames._sort();
      if (objectStore && prevIndexNames) {
        objectStore.indexNames = new FakeDOMStringList_default(...prevIndexNames);
      }
    });
    store3.deleted = true;
    this._rawDatabase.rawObjectStores.delete(name);
    transaction._objectStoresCache.delete(name);
  }
  transaction(storeNames, mode2, options) {
    mode2 = mode2 !== void 0 ? mode2 : "readonly";
    if (mode2 !== "readonly" && mode2 !== "readwrite" && mode2 !== "versionchange") {
      throw new TypeError("Invalid mode: " + mode2);
    }
    const hasActiveVersionchange = this._rawDatabase.transactions.some((transaction) => {
      return transaction._state === "active" && transaction.mode === "versionchange" && transaction.db === this;
    });
    if (hasActiveVersionchange) {
      throw new InvalidStateError();
    }
    if (this._closePending) {
      throw new InvalidStateError();
    }
    if (!Array.isArray(storeNames)) {
      storeNames = [storeNames];
    }
    if (storeNames.length === 0 && mode2 !== "versionchange") {
      throw new InvalidAccessError();
    }
    for (const storeName of storeNames) {
      if (!this.objectStoreNames.contains(storeName)) {
        throw new NotFoundError("No objectStore named " + storeName + " in this database");
      }
    }
    const durability = options?.durability ?? "default";
    if (durability !== "default" && durability !== "strict" && durability !== "relaxed") {
      throw new TypeError(
        // based on Firefox's error message
        `'${durability}' (value of 'durability' member of IDBTransactionOptions) is not a valid value for enumeration IDBTransactionDurability`
      );
    }
    const tx = new FDBTransaction_default(storeNames, mode2, durability, this);
    this._rawDatabase.transactions.push(tx);
    this._rawDatabase.processTransactions();
    return tx;
  }
  close() {
    closeConnection_default(this);
  }
  get [Symbol.toStringTag]() {
    return "IDBDatabase";
  }
};
var FDBDatabase_default = FDBDatabase;

// node_modules/fake-indexeddb/build/esm/FDBOpenDBRequest.js
var FDBOpenDBRequest = class extends FDBRequest_default {
  onupgradeneeded = null;
  onblocked = null;
  get [Symbol.toStringTag]() {
    return "IDBOpenDBRequest";
  }
};
var FDBOpenDBRequest_default = FDBOpenDBRequest;

// node_modules/fake-indexeddb/build/esm/FDBVersionChangeEvent.js
var FDBVersionChangeEvent = class extends FakeEvent_default {
  constructor(type, parameters = {}) {
    super(type);
    this.newVersion = parameters.newVersion !== void 0 ? parameters.newVersion : null;
    this.oldVersion = parameters.oldVersion !== void 0 ? parameters.oldVersion : 0;
  }
  get [Symbol.toStringTag]() {
    return "IDBVersionChangeEvent";
  }
};
var FDBVersionChangeEvent_default = FDBVersionChangeEvent;

// node_modules/fake-indexeddb/build/esm/lib/intersection.js
function intersection(set1, set2) {
  if ("intersection" in set1) {
    return set1.intersection(set2);
  }
  return new Set([...set1].filter((item) => set2.has(item)));
}

// node_modules/fake-indexeddb/build/esm/lib/Database.js
var Database = class {
  transactions = [];
  rawObjectStores = /* @__PURE__ */ new Map();
  connections = [];
  constructor(name, version) {
    this.name = name;
    this.version = version;
    this.processTransactions = this.processTransactions.bind(this);
  }
  processTransactions() {
    queueTask(() => {
      const running = this.transactions.filter((transaction) => transaction._started && transaction._state !== "finished");
      const waiting = this.transactions.filter((transaction) => !transaction._started && transaction._state !== "finished");
      const next = waiting.find((transaction, i) => {
        const anyRunning = running.some((other) => !(transaction.mode === "readonly" && other.mode === "readonly") && intersection(other._scope, transaction._scope).size > 0);
        if (anyRunning) {
          return false;
        }
        const anyWaiting = waiting.slice(0, i).some((other) => intersection(other._scope, transaction._scope).size > 0);
        return !anyWaiting;
      });
      if (next) {
        next.addEventListener("complete", this.processTransactions);
        next.addEventListener("abort", this.processTransactions);
        next._start();
      }
    });
  }
};
var Database_default = Database;

// node_modules/fake-indexeddb/build/esm/lib/validateRequiredArguments.js
function validateRequiredArguments(numArguments, expectedNumArguments, methodName) {
  if (numArguments < expectedNumArguments) {
    throw new TypeError(`${methodName}: At least ${expectedNumArguments} ${expectedNumArguments === 1 ? "argument" : "arguments"} required, but only ${arguments.length} passed`);
  }
}

// node_modules/fake-indexeddb/build/esm/FDBFactory.js
var runTaskInConnectionQueue = (connectionQueues, name, task) => {
  const queue = connectionQueues.get(name) ?? Promise.resolve();
  connectionQueues.set(name, queue.then(task));
};
var waitForOthersClosedDelete = (databases, name, openDatabases, cb) => {
  const anyOpen = openDatabases.some((openDatabase2) => {
    return !openDatabase2._closed && !openDatabase2._closePending;
  });
  if (anyOpen) {
    queueTask(() => waitForOthersClosedDelete(databases, name, openDatabases, cb));
    return;
  }
  databases.delete(name);
  cb(null);
};
var deleteDatabase = (databases, connectionQueues, name, request, cb) => {
  const deleteDBTask = () => {
    return new Promise((resolve) => {
      const db = databases.get(name);
      const oldVersion = db !== void 0 ? db.version : 0;
      const onComplete = (err) => {
        try {
          if (err) {
            cb(err);
          } else {
            cb(null, oldVersion);
          }
        } finally {
          resolve();
        }
      };
      try {
        const db2 = databases.get(name);
        if (db2 === void 0) {
          onComplete(null);
          return;
        }
        const openConnections = db2.connections.filter((connection) => {
          return !connection._closed;
        });
        for (const openDatabase2 of openConnections) {
          if (!openDatabase2._closePending) {
            queueTask(() => {
              const event = new FDBVersionChangeEvent_default("versionchange", {
                newVersion: null,
                oldVersion: db2.version
              });
              openDatabase2.dispatchEvent(event);
            });
          }
        }
        queueTask(() => {
          const anyOpen = openConnections.some((openDatabase3) => {
            return !openDatabase3._closed && !openDatabase3._closePending;
          });
          if (anyOpen) {
            queueTask(() => {
              const event = new FDBVersionChangeEvent_default("blocked", {
                newVersion: null,
                oldVersion: db2.version
              });
              request.dispatchEvent(event);
            });
          }
          waitForOthersClosedDelete(databases, name, openConnections, onComplete);
        });
      } catch (err) {
        onComplete(err);
      }
    });
  };
  runTaskInConnectionQueue(connectionQueues, name, deleteDBTask);
};
var runVersionchangeTransaction = (connection, version, request, cb) => {
  connection._runningVersionchangeTransaction = true;
  const oldVersion = connection._oldVersion = connection.version;
  const openConnections = connection._rawDatabase.connections.filter((otherDatabase) => {
    return connection !== otherDatabase;
  });
  for (const openDatabase2 of openConnections) {
    if (!openDatabase2._closed && !openDatabase2._closePending) {
      queueTask(() => {
        const event = new FDBVersionChangeEvent_default("versionchange", {
          newVersion: version,
          oldVersion
        });
        openDatabase2.dispatchEvent(event);
      });
    }
  }
  queueTask(() => {
    const anyOpen = openConnections.some((openDatabase3) => {
      return !openDatabase3._closed && !openDatabase3._closePending;
    });
    if (anyOpen) {
      queueTask(() => {
        const event = new FDBVersionChangeEvent_default("blocked", {
          newVersion: version,
          oldVersion
        });
        request.dispatchEvent(event);
      });
    }
    const waitForOthersClosed = () => {
      const anyOpen2 = openConnections.some((openDatabase2) => {
        return !openDatabase2._closed && !openDatabase2._closePending;
      });
      if (anyOpen2) {
        queueTask(waitForOthersClosed);
        return;
      }
      connection._rawDatabase.version = version;
      connection.version = version;
      const transaction = connection.transaction(Array.from(connection.objectStoreNames), "versionchange");
      transaction._openRequest = request;
      request.result = connection;
      request.readyState = "done";
      request.transaction = transaction;
      transaction._rollbackLog.push(() => {
        connection._rawDatabase.version = oldVersion;
        connection.version = oldVersion;
      });
      transaction._state = "active";
      const event = new FDBVersionChangeEvent_default("upgradeneeded", {
        newVersion: version,
        oldVersion
      });
      let didThrow = false;
      try {
        request.dispatchEvent(event);
      } catch (_err) {
        didThrow = true;
      }
      const concludeUpgrade = () => {
        if (transaction._state === "active") {
          transaction._state = "inactive";
          if (didThrow) {
            transaction._abort("AbortError");
          }
        }
      };
      if (didThrow) {
        concludeUpgrade();
      } else {
        queueTask(concludeUpgrade);
      }
      transaction.addEventListener("error", () => {
        connection._runningVersionchangeTransaction = false;
        connection._oldVersion = void 0;
      });
      transaction.addEventListener("abort", () => {
        connection._runningVersionchangeTransaction = false;
        connection._oldVersion = void 0;
        request.transaction = null;
        queueTask(() => {
          cb(new AbortError());
        });
      });
      transaction.addEventListener("complete", () => {
        connection._runningVersionchangeTransaction = false;
        connection._oldVersion = void 0;
        request.transaction = null;
        queueTask(() => {
          if (connection._closePending) {
            cb(new AbortError());
          } else {
            cb(null);
          }
        });
      });
    };
    waitForOthersClosed();
  });
};
var openDatabase = (databases, connectionQueues, name, version, request, cb) => {
  const openDBTask = () => {
    return new Promise((resolve) => {
      const onComplete = (err) => {
        try {
          if (err) {
            cb(err);
          } else {
            cb(null, connection);
          }
        } finally {
          resolve();
        }
      };
      let db = databases.get(name);
      if (db === void 0) {
        db = new Database_default(name, 0);
        databases.set(name, db);
      }
      if (version === void 0) {
        version = db.version !== 0 ? db.version : 1;
      }
      if (db.version > version) {
        return onComplete(new VersionError());
      }
      const connection = new FDBDatabase_default(db);
      if (db.version < version) {
        runVersionchangeTransaction(connection, version, request, (err) => {
          onComplete(err);
        });
      } else {
        onComplete(null);
      }
    });
  };
  runTaskInConnectionQueue(connectionQueues, name, openDBTask);
};
var FDBFactory = class {
  _databases = /* @__PURE__ */ new Map();
  // https://w3c.github.io/IndexedDB/#connection-queue
  _connectionQueues = /* @__PURE__ */ new Map();
  // promise chain as lightweight FIFO task queue
  // https://w3c.github.io/IndexedDB/#dom-idbfactory-cmp
  cmp(first, second) {
    validateRequiredArguments(arguments.length, 2, "IDBFactory.cmp");
    return cmp_default(first, second);
  }
  // https://w3c.github.io/IndexedDB/#dom-idbfactory-deletedatabase
  deleteDatabase(name) {
    validateRequiredArguments(arguments.length, 1, "IDBFactory.deleteDatabase");
    const request = new FDBOpenDBRequest_default();
    request.source = null;
    queueTask(() => {
      deleteDatabase(this._databases, this._connectionQueues, name, request, (err, oldVersion) => {
        if (err) {
          request.error = new DOMException(err.message, err.name);
          request.readyState = "done";
          const event = new FakeEvent_default("error", {
            bubbles: true,
            cancelable: true
          });
          event.eventPath = [];
          request.dispatchEvent(event);
          return;
        }
        request.result = void 0;
        request.readyState = "done";
        const event2 = new FDBVersionChangeEvent_default("success", {
          newVersion: null,
          oldVersion
        });
        request.dispatchEvent(event2);
      });
    });
    return request;
  }
  // http://www.w3.org/TR/2015/REC-IndexedDB-20150108/#widl-IDBFactory-open-IDBOpenDBRequest-DOMString-name-unsigned-long-long-version
  open(name, version) {
    validateRequiredArguments(arguments.length, 1, "IDBFactory.open");
    if (arguments.length > 1 && version !== void 0) {
      version = enforceRange_default(version, "MAX_SAFE_INTEGER");
    }
    if (version === 0) {
      throw new TypeError("Database version cannot be 0");
    }
    const request = new FDBOpenDBRequest_default();
    request.source = null;
    queueTask(() => {
      openDatabase(this._databases, this._connectionQueues, name, version, request, (err, connection) => {
        if (err) {
          request.result = void 0;
          request.readyState = "done";
          request.error = new DOMException(err.message, err.name);
          const event = new FakeEvent_default("error", {
            bubbles: true,
            cancelable: true
          });
          event.eventPath = [];
          request.dispatchEvent(event);
          return;
        }
        request.result = connection;
        request.readyState = "done";
        const event2 = new FakeEvent_default("success");
        event2.eventPath = [];
        request.dispatchEvent(event2);
      });
    });
    return request;
  }
  // https://w3c.github.io/IndexedDB/#dom-idbfactory-databases
  databases() {
    return Promise.resolve(Array.from(this._databases.entries(), ([name, database]) => {
      const activeVersionChangeConnection = database.connections.find((connection) => connection._runningVersionchangeTransaction);
      const version = activeVersionChangeConnection ? activeVersionChangeConnection._oldVersion : database.version;
      return {
        name,
        version
      };
    }).filter(({
      version
    }) => {
      return version > 0;
    }));
  }
  get [Symbol.toStringTag]() {
    return "IDBFactory";
  }
};
var FDBFactory_default = FDBFactory;

// node_modules/fake-indexeddb/build/esm/fakeIndexedDB.js
var fakeIndexedDB = new FDBFactory_default();

// src/profile-crypto.js
var FORMAT2 = "qvault-profile-v2";
var MAX = 4 * 1024 * 1024;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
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
async function slotKey(secret2, salt, type, usage) {
  const material = await crypto.subtle.importKey("raw", secret2, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("qvault-profile-key/" + type) }, material, { name: "AES-GCM", length: 256 }, false, [usage]);
}
async function unwrapSlot(slot, secret2, profileId) {
  const key = await slotKey(secret2, fromBase64(slot.salt, 16), slot.type, "decrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(slot.nonce, 12), additionalData: slotAad(profileId, slot) }, key, fromBase64(slot.wrapped, 48)));
  try {
    if (raw.length !== 32) throw Error();
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally {
    raw.fill(0);
  }
}
async function openPasskeyProfile(record, secret2) {
  let bytes2 = null, type;
  if (secret2?.prf instanceof Uint8Array && secret2.prf.length >= 32) {
    bytes2 = secret2.prf;
    type = "passkey";
  } else if (typeof secret2?.recoveryKey === "string") {
    try {
      bytes2 = parseRecoveryKey(secret2.recoveryKey);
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
  let plain3;
  try {
    plain3 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: aad2(record) }, key, fromBase64(record.ciphertext)));
    return { payload: JSON.parse(decoder.decode(plain3)), handle: { format: FORMAT2, key, profileId: record.profileId, slots: record.slots } };
  } catch {
    throw Error(NO_OPEN);
  } finally {
    plain3?.fill(0);
  }
}
async function openProfile(record, secret2) {
  validateEnvelope(record);
  return openPasskeyProfile(record, secret2);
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
  constructor(idb2 = globalThis.indexedDB) {
    this.idb = idb2;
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
        const tx = db.transaction(STORE, "readonly"), store3 = tx.objectStore(STORE), out = /* @__PURE__ */ new Map();
        for (const p of i.profiles) {
          const r = store3.get(prefixOf(p.id) + KEY);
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
    const profile = { id: crypto.randomUUID(), name: clean3 };
    await this.put(INDEX, { active: profile.id, profiles: [...i.profiles, profile] });
    return profile;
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
        const tx = db.transaction(STORE, "readwrite"), store3 = tx.objectStore(STORE), r = store3.get(prefixOf(id) + KEY);
        let held2 = false;
        r.onsuccess = () => {
          if (r.result) {
            held2 = true;
            tx.abort();
            return;
          }
          for (const k of SLOT_KEYS) store3.delete(prefixOf(id) + k);
          const profiles = i.profiles.filter((p) => p.id !== id);
          store3.put({ active: i.active === id ? profiles[0].id : i.active, profiles }, INDEX);
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(held2 ? "This profile still has a vault. Reset it on the Backup & restore page first." : "Profile removal aborted"));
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
        const tx = db.transaction(STORE, "readwrite"), store3 = tx.objectStore(STORE), r = store3.get(P + "device-id");
        let value;
        r.onsuccess = () => {
          value = r.result;
          if (!value) {
            value = crypto.randomUUID();
            store3.put(value, P + "device-id");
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
        const tx = db.transaction(STORE, "readwrite"), store3 = tx.objectStore(STORE), r = store3.get(P + KEY);
        let conflict = false;
        r.onsuccess = () => {
          const current = r.result;
          if ((current?.revision ?? null) !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          store3.put(record, P + KEY);
          store3.delete(P + "setup-storage");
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
  async writeCapability({ profileId, bucket, region, mode: mode2, checkedAt }) {
    if (typeof profileId !== "string" || typeof bucket !== "string" || typeof region !== "string" || !["shared", "single"].includes(mode2) || !Number.isFinite(checkedAt)) throw Error("Invalid capability record");
    await this.put("sync-capability", { profileId, bucket, region, mode: mode2, checkedAt });
  }
  async reset(expectedRevision, kind = "profile") {
    if (typeof expectedRevision !== "string" || !/^[a-f0-9-]{36}$/.test(expectedRevision)) throw Error("Refresh Setup before resetting this device");
    const P = await this.prefix(), db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store3 = tx.objectStore(STORE), r = store3.get(P + (kind === "settings" ? "setup-storage" : KEY));
        let conflict = false;
        r.onsuccess = () => {
          if (r.result?.revision !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          const active = store3.get(P + KEY);
          active.onsuccess = () => {
            if (kind === "settings" && active.result) {
              conflict = true;
              tx.abort();
              return;
            }
            for (const k of SLOT_KEYS) store3.delete(P + k);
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

// src/storage-config.js
function validateStorageCredentials(value) {
  if (!value || typeof value.accessKey !== "string" || !value.accessKey || typeof value.secretKey !== "string" || !value.secretKey || typeof value.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(value.region) || typeof value.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value.bucket)) throw Error("Invalid saved cloud storage settings");
  return value;
}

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

// tests/onboarding-ui-source.js
var El = class {
  constructor() {
    this.value = "";
    this.children = [];
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.textContent = "";
    this.className = "";
  }
  append(...n) {
    this.children.push(...n);
  }
  replaceChildren(...n) {
    this.children = n;
  }
};
var elements = /* @__PURE__ */ new Map();
var el = (id) => {
  if (!elements.has(id)) elements.set(id, new El());
  return elements.get(id);
};
var idb = new FDBFactory_default();
var store2 = new ProfileStore(idb);
var credentials = { accessKey: "FICTIONAL_UI_ACCESS", secretKey: "FICTIONAL_UI_SECRET", region: "q-world-1", bucket: "qvault-ui-vault" };
var secret = crypto.getRandomValues(new Uint8Array(32));
var rawId = crypto.getRandomValues(new Uint8Array(20));
var creates = 0;
var cancel = false;
var gets = 0;
var originalNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
var originalFetch = globalThis.fetch;
var held = false;
var requests = [];
Object.defineProperty(globalThis, "navigator", { configurable: true, value: { locks: { request: async (_n, _o, fn) => {
  if (held) return fn(null);
  held = true;
  try {
    return await fn({});
  } finally {
    held = false;
  }
} }, credentials: { create: async (o) => {
  creates++;
  if (cancel) throw Object.assign(Error("x"), { name: "NotAllowedError" });
  assert.equal(o.publicKey.authenticatorSelection.userVerification, "required");
  return { rawId: rawId.buffer, getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: Uint8Array.from(secret).buffer } } }) };
}, get: async () => {
  gets++;
  return { rawId: rawId.buffer, getClientExtensionResults: () => ({ prf: { results: { first: Uint8Array.from(secret).buffer } } }) };
} } } });
globalThis.Worker = class {
  constructor() {
    throw Error("Passkey setup must not start participant workers");
  }
};
globalThis.indexedDB = idb;
globalThis.document = { getElementById: el, createElement: () => new El() };
globalThis.fetch = async (request) => {
  assert.equal(request.url, "https://qstorage.quilibrium.com/qvault-ui-vault");
  requests.push(request.method);
  return new Response(null, { status: 200 });
};
var wait = async (fn) => {
  for (let i = 0; i < 400; i++) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 3));
  }
  throw Error("Setup UI timed out: " + el("storage-status").textContent);
};
var fill = () => {
  el("storage-access").value = credentials.accessKey;
  el("storage-secret").value = credentials.secretKey;
  el("storage-region").value = credentials.region;
  el("storage-bucket").value = credentials.bucket;
};
try {
  await Promise.resolve().then(() => (init_setup(), setup_exports));
  await wait(() => el("profile-state").textContent === "NO PROFILE YET");
  assert.equal(el("storage-submit-label").textContent, "Set up vault with passkey");
  el("storage-qkms").checked = false;
  assert.equal(el("recovery-panel").hidden, true);
  cancel = true;
  fill();
  await el("storage-form").onsubmit({ preventDefault() {
  } });
  assert.match(el("storage-status").textContent, /cancelled/);
  assert.equal(await store2.read(), null);
  assert.equal(el("step-1").className, "step done");
  assert.equal(el("step-2").className, "step error");
  assert.equal(el("recovery-panel").hidden, true);
  assert.equal(el("storage-submit").disabled, false);
  cancel = false;
  fill();
  const operation = el("storage-form").onsubmit({ preventDefault() {
  } });
  for (const id of ["storage-secret", "storage-access"]) assert.equal(el(id).value, "");
  assert.equal(el("storage-submit").disabled, true);
  el("storage-form").onsubmit({ preventDefault() {
  } });
  await operation;
  assert.equal(creates, 2);
  assert.deepEqual(requests, ["HEAD", "HEAD"]);
  const record = await store2.read();
  assert.ok(isPasskeyProfile(record));
  assert.ok(!JSON.stringify(record).includes(credentials.secretKey));
  assert.equal(el("recovery-panel").hidden, false);
  assert.deepEqual([1, 2, 3, 4].map((n) => el("step-" + n).className), ["step done", "step done", "step skipped", "step active"]);
  assert.equal(el("setup-steps").hidden, false);
  const key = el("recovery-key-text").textContent;
  assert.match(key, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
  const payload = validateProfilePayload((await openProfile(record, { recoveryKey: key })).payload);
  assert.equal(payload.topology, "local");
  assert.deepEqual(payload.credentials, credentials);
  assert.equal(el("profile-state").textContent, "PROFILE SAVED");
  assert.equal(el("storage-form").hidden, false);
  assert.equal(el("storage-submit-label").textContent, "Save cloud storage");
  assert.equal(el("storage-bucket").required, false);
  assert.match(el("storage-status").textContent, /Vault created/);
  el("recovery-done").onclick();
  assert.equal(el("recovery-panel").hidden, false);
  assert.equal(el("recovery-key-text").textContent, key);
  el("recovery-ack").checked = true;
  el("recovery-done").onclick();
  assert.equal(el("recovery-panel").hidden, true);
  assert.equal(el("recovery-key-text").textContent, "");
  assert.equal(el("step-4").className, "step done");
  assert.equal(el("finish-panel").hidden, false);
  assert.equal(el("storage-form").hidden, true);
  {
    let removed = null;
    const had = globalThis.chrome;
    globalThis.chrome = { ...had || {}, tabs: { getCurrent: (f) => f({ id: 7 }), remove: (id) => {
      removed = id;
    } } };
    el("finish-close").onclick();
    assert.equal(removed, 7);
    globalThis.chrome = had;
    el("finish-settings").onclick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(el("finish-panel").hidden, true);
    assert.equal(el("storage-form").hidden, false);
  }
  const saved = await store2.read();
  el("storage-access").value = "FICTIONAL_OTHER_ACCESS";
  el("storage-secret").value = "FICTIONAL_OTHER_SECRET";
  await el("storage-form").onsubmit({ preventDefault() {
  } });
  assert.equal(gets, 1);
  assert.match(el("storage-status").textContent, /could not be reopened/);
  assert.equal((await store2.read()).revision, saved.revision);
  assert.equal(el("storage-secret").value, "");
  console.log("PASS LOCAL: on a new device the exact Setup page needs no master password, checks storage, creates one passkey, saves only an encrypted passkey profile, starts no participant worker, survives a cancelled prompt, shows a working recovery key once and wipes it after confirmation. Simulated DOM/HTTP, synthetic authenticator, fake IndexedDB, real crypto.");
} finally {
  globalThis.fetch = originalFetch;
  delete globalThis.Worker;
  delete globalThis.document;
  delete globalThis.indexedDB;
  if (originalNavigator) Object.defineProperty(globalThis, "navigator", originalNavigator);
  else delete globalThis.navigator;
}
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
