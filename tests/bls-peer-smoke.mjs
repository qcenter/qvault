// tests/bls-peer-source.js
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

// src/profile-crypto.js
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

// src/bls-peer.js
var enc = new TextEncoder();
var LABEL = "qvault-bls-wrap-v1";
var VERSION = 1;
var SALT = 32;
var NONCE = 12;
var INNER = 60;
var BLOB = 1 + SALT + NONCE + INNER + 16;
var NO_OPEN = "The QKMS key layer does not open this cloud snapshot.";
var BlsKeyPeer = class {
  // cache:false asks for a signature on every use; setup uses it to prove that a fresh signature opens what was written.
  constructor(inner, keyId2, { cache = true } = {}) {
    this.inner = inner;
    this.keyId = keyId2;
    this.cache = cache;
    this.keys = /* @__PURE__ */ new Map();
    this.closed = false;
  }
  async wrapKey(salt) {
    const id = toBase64(salt);
    if (this.cache && this.keys.has(id)) return this.keys.get(id);
    const head = enc.encode(LABEL + "\n" + this.keyId + "\n"), message = new Uint8Array(head.length + SALT);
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
      if (signature.length < 48) throw Error("QKMS returned no usable signature.");
      const material = await crypto.subtle.importKey("raw", signature, "HKDF", false, ["deriveKey"]);
      const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(LABEL + "/" + this.keyId) }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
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
    const aad = enc.encode(LABEL + "|" + this.keyId);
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
        const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key2, raw)), blob2 = new Uint8Array(BLOB);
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
      throw Error(NO_OPEN);
    }
    if (blob.length !== BLOB) throw Error(NO_OPEN);
    if (blob[0] !== VERSION) throw Error("Unsupported QKMS key layer version.");
    const key = await this.wrapKey(blob.subarray(1, 1 + SALT));
    let plain;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1 + SALT, 1 + SALT + NONCE), additionalData: aad }, key, blob.subarray(1 + SALT + NONCE)));
    } catch {
      throw Error(NO_OPEN);
    }
    try {
      return { Plaintext: toBase64(plain) };
    } finally {
      plain.fill(0);
    }
  }
  stop() {
    this.closed = true;
    this.keys.clear();
    this.inner.stop();
  }
};

// src/storage-config.js
function validateStorageCredentials(value) {
  if (!value || typeof value.accessKey !== "string" || !value.accessKey || typeof value.secretKey !== "string" || !value.secretKey || typeof value.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(value.region) || typeof value.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value.bucket)) throw Error("Invalid saved cloud storage settings");
  return value;
}

// src/participant-state.js
function validateParticipantState(state, keyId2) {
  const bls = state?.kind === "bls", shareName = (bls ? "blskeyshare/" : "keyshare/") + keyId2;
  if (!state || state.kind !== void 0 && !bls || state.version !== 1 || state.keyId !== keyId2 || typeof keyId2 !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId2) || !/^[a-f0-9]{32}$/.test(state.sidecarId) || !Array.isArray(state.entries) || state.entries.length !== 2) throw Error("Invalid saved participant");
  const map = /* @__PURE__ */ new Map();
  for (const pair of state.entries) {
    if (!Array.isArray(pair) || pair.length !== 2 || !["identity", shareName].includes(pair[0]) || map.has(pair[0])) throw Error("Invalid saved participant entries");
    map.set(pair[0], fromBase64(pair[1], 65536));
  }
  const identity = JSON.parse(new TextDecoder().decode(map.get("identity"))), share = JSON.parse(new TextDecoder().decode(map.get(shareName)));
  if (identity.sidecarId !== state.sidecarId) throw Error("Saved participant identity mismatch");
  for (const field of ["identityPrivateX448", "identityPublicX448", "signedPreKeyPrivateX448", "signedPreKeyPublicX448", "signingPrivateEd448", "signingPublicEd448", "preKeySignature"]) if (typeof identity[field] !== "string" || !/^([a-f0-9]{2}){32,128}$/.test(identity[field])) throw Error("Incomplete saved participant identity");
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
async function exportParticipant(storage, sidecarId, keyId2, kind) {
  const bls = kind === "bls", entries = [];
  for (const k of ["identity", (bls ? "blskeyshare/" : "keyshare/") + keyId2]) {
    const bytes = await storage.get(k);
    if (!bytes) throw Error("Participant share is not ready for protected saving");
    entries.push([k, toBase64(bytes)]);
  }
  const state = { version: 1, ...bls ? { kind: "bls" } : {}, keyId: keyId2, sidecarId, entries };
  validateParticipantState(state, keyId2);
  return state;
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

// tests/bls-peer-source.js
var keyId = "fictional-bls-vault-key";
function signer(secret = "FICTIONAL_JOINT_SECRET") {
  const calls = [];
  return { calls, stopped: false, stop() {
    this.stopped = true;
  }, async call(action, args = {}) {
    calls.push([action, args]);
    if (action === "bls-sign") {
      assert.equal(args.keyId, keyId);
      const m = Buffer.from(args.value, "base64");
      return { Signature: Buffer.concat([1, 2, 3].map((i) => createHash("sha256").update(secret + i).update(m).digest())).toString("base64") };
    }
    if (action === "ready") return { ready: true };
    throw Error("Unexpected " + action);
  } };
}
var inner60 = () => Buffer.from(crypto.getRandomValues(new Uint8Array(60))).toString("base64");
var signs = (s) => s.calls.filter((c) => c[0] === "bls-sign");
{
  const s = signer(), peer = new BlsKeyPeer(s, keyId), value = inner60();
  const { CiphertextBlob } = await peer.call("encrypt", { keyId, value });
  assert.equal(Buffer.from(CiphertextBlob, "base64").length, 121);
  assert.ok(!CiphertextBlob.includes(value.slice(0, 20)));
  assert.equal(signs(s).length, 1);
  const signed = Buffer.from(signs(s)[0][1].value, "base64");
  assert.ok(signed.toString("latin1").startsWith("qvault-bls-wrap-v1\n" + keyId + "\n"));
  assert.equal(signed.length, ("qvault-bls-wrap-v1\n" + keyId + "\n").length + 32);
  assert.deepEqual(await peer.call("decrypt", { keyId, value: CiphertextBlob }), { Plaintext: value });
  assert.equal(signs(s).length, 1, "the key for a snapshot just written is kept for this session");
  const other = signer(), second = new BlsKeyPeer(other, keyId);
  assert.deepEqual(await second.call("decrypt", { keyId, value: CiphertextBlob }), { Plaintext: value });
  assert.equal(signs(other).length, 1);
  assert.deepEqual(signs(other)[0][1].value, signs(s)[0][1].value);
  const again = await peer.call("encrypt", { keyId, value });
  assert.notEqual(again.CiphertextBlob, CiphertextBlob);
  assert.equal(signs(s).length, 2);
  assert.notEqual(signs(s)[1][1].value, signs(s)[0][1].value);
  await assert.rejects(() => new BlsKeyPeer(signer("FICTIONAL_OTHER_SECRET"), keyId).call("decrypt", { keyId, value: CiphertextBlob }), /does not open/);
  const bytes = Buffer.from(CiphertextBlob, "base64");
  for (const index of [0, 5, 40, 60, 120]) {
    const t = Buffer.from(bytes);
    t[index] ^= 1;
    await assert.rejects(() => new BlsKeyPeer(signer(), keyId).call("decrypt", { keyId, value: t.toString("base64") }), /does not open|Unsupported/);
  }
  await assert.rejects(() => new BlsKeyPeer(signer(), keyId).call("decrypt", { keyId, value: bytes.subarray(0, 100).toString("base64") }), /does not open|Unsupported/);
  await assert.rejects(() => peer.call("decrypt", { keyId: "another-key", value: CiphertextBlob }), /this vault's key/);
}
{
  const s = signer(), peer = new BlsKeyPeer(s, keyId, { cache: false });
  await assert.rejects(() => peer.call("encrypt", { keyId, value: Buffer.alloc(32, 1).toString("base64") }), /unwrapped/);
  assert.equal(signs(s).length, 0);
  const value = inner60(), { CiphertextBlob } = await peer.call("encrypt", { keyId, value });
  await peer.call("decrypt", { keyId, value: CiphertextBlob });
  assert.equal(signs(s).length, 2);
  const short = { stop() {
  }, async call() {
    return { Signature: Buffer.alloc(40, 1).toString("base64") };
  } };
  await assert.rejects(() => new BlsKeyPeer(short, keyId).call("encrypt", { keyId, value }), /no usable signature/);
  assert.deepEqual(await peer.call("ready", { keyId }), { ready: true });
  peer.stop();
  assert.equal(s.stopped, true);
  await assert.rejects(() => peer.call("encrypt", { keyId, value }), /locked/);
}
{
  const id = "c".repeat(32), identity = Buffer.from(JSON.stringify({ sidecarId: id, ...Object.fromEntries(["identityPrivateX448", "identityPublicX448", "signedPreKeyPrivateX448", "signedPreKeyPublicX448", "signingPrivateEd448", "signingPublicEd448", "preKeySignature"].map((k) => [k, "ab".repeat(57)])) })).toString("base64");
  const share = (o) => Buffer.from(JSON.stringify({ curve: "BLS12-381", partyId: 2, skShareB64: Buffer.alloc(32, 5).toString("base64"), verificationKeyB64: Buffer.alloc(48, 6).toString("base64"), ...o })).toString("base64");
  const state = (o = {}, extra = {}) => ({ version: 1, kind: "bls", keyId, sidecarId: id, entries: [["identity", identity], ["blskeyshare/" + keyId, share(o)]], ...extra });
  assert.equal(validateParticipantState(state(), keyId).size, 2);
  for (const bad of [state({ curve: "BLS48-581" }), state({ partyId: 0 }), state({ skShareB64: Buffer.alloc(31, 5).toString("base64") }), state({ verificationKeyB64: Buffer.alloc(47, 6).toString("base64") }), state({}, { kind: "other" }), { ...state(), entries: [["identity", identity], ["keyshare/" + keyId, share({})]] }]) assert.throws(() => validateParticipantState(bad, keyId), /Invalid saved/);
  const credentials = { accessKey: "FICTIONAL_ACCESS", secretKey: "FICTIONAL_SECRET", region: "q-world-1", bucket: "fictional-bucket" };
  assert.ok(validateProfilePayload({ version: 1, topology: "hosted", keyId, credentials, participants: [state()], localKey: Buffer.alloc(32, 7).toString("base64"), vault: null }));
  const memory = /* @__PURE__ */ new Map([["identity", Buffer.from(identity, "base64")], ["blskeyshare/" + keyId, Buffer.from(share({}), "base64")]]), storage = { get: async (k) => memory.get(k) || null };
  assert.deepEqual(await exportParticipant(storage, id, keyId, "bls"), state());
  await assert.rejects(() => exportParticipant(storage, id, keyId), /not ready/);
}
console.log("PASS LOCAL: the BLS key layer wraps each snapshot key under a key derived from a joint signature over a fresh salt, opens it again on another instance with the same joint key, refuses a wrong key, a changed blob and an unwrapped key, and a saved BLS participant is validated strictly. Synthetic signer; no QKMS.");
