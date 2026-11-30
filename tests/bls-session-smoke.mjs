// tests/bls-session-source.js
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadMpcWasm as loadMpcWasm2 } from "../vendor/mpc/loader.js";

// upstream/sdk-core/sidecar/sessions/bls.ts
import { loadMpcWasm } from "../vendor/mpc/loader.js";
var BLS_G1_COMPRESSED_BYTES = 74;
function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error(`hex string has odd length: ${hex.length}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function wireToBase64(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return bytesToBase64(Uint8Array.from(value));
  throw new Error(`unexpected wire bytes: ${typeof value}`);
}
function decodeWireBytes(value) {
  if (value == null) return new Uint8Array();
  if (typeof value === "string") return base64ToBytes(value);
  if (Array.isArray(value)) return Uint8Array.from(value);
  throw new Error(`unexpected wire bytes: ${typeof value}`);
}
function parseWasmHex(jsonResult, fnName) {
  let parsed;
  try {
    parsed = JSON.parse(jsonResult);
  } catch {
    throw new Error(`bls48581-wasm ${fnName}: invalid JSON: ${jsonResult}`);
  }
  if (typeof parsed === "object" && parsed !== null && "error" in parsed) {
    throw new Error(`bls48581-wasm ${fnName}: ${parsed.error}`);
  }
  if (typeof parsed !== "string") {
    throw new Error(`bls48581-wasm ${fnName}: expected hex string, got ${typeof parsed}`);
  }
  return hexToBytes(parsed);
}
var initialized = false;
function ensureInit() {
  if (initialized) return;
  (void 0)();
  initialized = true;
}
function scalarRandom() {
  return parseWasmHex((void 0)(), "scalar_random");
}
function scalarMul(a, b) {
  return parseWasmHex((void 0)(bytesToHex(a), bytesToHex(b)), "scalar_mul");
}
function scalarAdd(a, b) {
  return parseWasmHex((void 0)(bytesToHex(a), bytesToHex(b)), "scalar_add");
}
function scalarSub(a, b) {
  return parseWasmHex((void 0)(bytesToHex(a), bytesToHex(b)), "scalar_sub");
}
function scalarNeg(a) {
  return parseWasmHex((void 0)(bytesToHex(a)), "scalar_neg");
}
function scalarInv(a) {
  return parseWasmHex((void 0)(bytesToHex(a)), "scalar_inv");
}
function scalarFromU64(v) {
  return parseWasmHex((void 0)(BigInt(v)), "scalar_from_u64");
}
function g1Add(a, b) {
  return parseWasmHex((void 0)(bytesToHex(a), bytesToHex(b)), "g1_add");
}
function scalarToG8(s) {
  return parseWasmHex((void 0)(bytesToHex(s)), "scalar_to_g8");
}
function g8Add(a, b) {
  return parseWasmHex((void 0)(bytesToHex(a), bytesToHex(b)), "g8_add");
}
function blsSign(sk, message2, domain) {
  return parseWasmHex(
    (void 0)(bytesToHex(sk), bytesToHex(message2), bytesToHex(domain)),
    "bls_sign"
  );
}
function evaluatePolynomial(coefficients, x) {
  if (coefficients.length === 0) {
    throw new Error("evaluatePolynomial: empty coefficients");
  }
  let result = scalarFromU64(0);
  let xPow = scalarFromU64(1);
  const xScalar = scalarFromU64(x);
  for (const coeff of coefficients) {
    const term = scalarMul(coeff, xPow);
    result = scalarAdd(result, term);
    xPow = scalarMul(xPow, xScalar);
  }
  return result;
}
function computeLagrangeCoeff(partyId, cosignerIds) {
  let num = scalarFromU64(1);
  let den = scalarFromU64(1);
  const i = scalarFromU64(partyId);
  for (const j of cosignerIds) {
    if (j === partyId) continue;
    const jScalar = scalarFromU64(j);
    num = scalarMul(num, scalarNeg(jScalar));
    den = scalarMul(den, scalarSub(i, jScalar));
  }
  return scalarMul(num, scalarInv(den));
}
var BLSSession = class {
  dkgStates = /* @__PURE__ */ new Map();
  signStates = /* @__PURE__ */ new Map();
  completedKeyShares = /* @__PURE__ */ new Map();
  /** Persist a finalized key share. Wired to StorageAdapter by the consumer. */
  onKeyShareReady;
  /** Resolver for stored key shares used by signing. JSON string or null. */
  loadKeyShare;
  /**
   * BLS12-381 DKG: whether the round-1 contribution carries the share this
   * party computed for ITSELF. The contribution goes through the task, so
   * the service reads it; with every share of a party's polynomial in it,
   * whoever reads it can rebuild that party's secret. No other party uses
   * a party's own share, so it can be left out. Default true: the wire
   * format the server-side sidecar sends.
   */
  publishOwnShare = true;
  /** Lazy handle to the loaded mpc-wasm API (used for BLS12-381 path). */
  mpcApiPromise = null;
  getMpcApi() {
    if (!this.mpcApiPromise) this.mpcApiPromise = loadMpcWasm();
    return this.mpcApiPromise;
  }
  canHandle(task) {
    const sd = parseServerData(task);
    const keySpec = task.KeySpec ?? sd.keySpec ?? "";
    const proto = (task.Protocol ?? sd.protocol ?? "").toLowerCase();
    if (keySpec === "ECC_BLS48_581" || keySpec === "ECC_BLS12_381") return true;
    return proto === "bls48581" || proto === "bls48581-n" || proto === "bls-n" || proto === "bls12381" || proto === "bls12381-n";
  }
  async process(task, ctx) {
    const operation = (task.Operation ?? "").toLowerCase();
    const sd = parseServerData(task);
    const keySpec = task.KeySpec ?? sd.keySpec ?? "";
    const proto = (task.Protocol ?? sd.protocol ?? "").toLowerCase();
    const isBls12381 = keySpec === "ECC_BLS12_381" || proto.includes("bls12381");
    if (isBls12381) {
      if (operation === "createkey") {
        await this.processDKG12381(task, ctx);
      } else if (operation === "sign") {
        await this.processSign12381(task, ctx);
      } else {
        throw new Error(`BLSSession: unsupported operation ${task.Operation} for BLS12-381`);
      }
      return;
    }
    if (operation === "createkey") {
      await this.processDKG(task, ctx);
    } else if (operation === "sign") {
      await this.processSign(task, ctx);
    } else {
      throw new Error(`BLSSession: unsupported operation ${task.Operation}`);
    }
  }
  // ----- DKG --------------------------------------------------------------
  async processDKG(task, ctx) {
    ensureInit();
    const serverData = parseServerData(task);
    const partyIdMap = serverData.partyIDMap ?? {};
    const myPartyId = partyIdMap[ctx.sidecarId];
    if (myPartyId == null) {
      throw new Error(`BLS DKG: sidecar id ${ctx.sidecarId} not in partyIDMap`);
    }
    const completed = this.completedKeyShares.get(task.TaskId);
    if (completed) {
      await this.submitContribution(task, ctx, {
        partyId: myPartyId,
        round: task.Round,
        complete: true,
        publicKey: bytesToBase64(hexToBytes(completed.verificationKeyHex))
      });
      return;
    }
    if (task.Round === 0) {
      if (this.dkgStates.has(task.TaskId)) {
        await this.submitContribution(task, ctx, { partyId: myPartyId, round: task.Round });
        return;
      }
      const threshold = serverData.thresholdConfig?.threshold ?? 2;
      const totalParties = serverData.thresholdConfig?.totalParties ?? 3;
      const coefficients = [];
      const commitments = [];
      for (let i = 0; i < threshold; i++) {
        const coeff = scalarRandom();
        coefficients.push(coeff);
        commitments.push(scalarToG8(coeff));
      }
      const shares2 = /* @__PURE__ */ new Map();
      for (let j = 1; j <= totalParties; j++) {
        shares2.set(j, evaluatePolynomial(coefficients, j));
      }
      this.dkgStates.set(task.TaskId, {
        internalRound: 0,
        partyId: myPartyId,
        threshold,
        totalParties,
        coefficients,
        commitments,
        shares: shares2,
        collectedCommitments: /* @__PURE__ */ new Map(),
        collectedShares: /* @__PURE__ */ new Map()
      });
      await this.submitContribution(task, ctx, {
        partyId: myPartyId,
        round: 0,
        commitments: commitments.map(bytesToBase64)
      });
      return;
    }
    const state = this.dkgStates.get(task.TaskId);
    if (!state) {
      throw new Error(`BLS DKG: no session for task ${task.TaskId} at round ${task.Round}`);
    }
    const partyContribs = serverData.partyContributions ?? {};
    if (state.internalRound === 0) {
      for (const [sidecarKey, contrib] of Object.entries(partyContribs)) {
        if (sidecarKey === ctx.sidecarId) continue;
        if (!contrib.commitments) continue;
        const coms = contrib.commitments.map(
          (c) => decodeWireBytes(c)
        );
        state.collectedCommitments.set(contrib.partyId, coms);
      }
      const expected2 = state.totalParties - 1;
      if (state.collectedCommitments.size < expected2) {
        throw new Error(
          `BLS DKG: expected ${expected2} other commitments, got ${state.collectedCommitments.size}`
        );
      }
      state.internalRound = 1;
      const sharesPayload = {};
      for (const [pid, share] of state.shares.entries()) {
        sharesPayload[String(pid)] = bytesToBase64(share);
      }
      await this.submitContribution(task, ctx, {
        partyId: state.partyId,
        round: task.Round,
        shares: sharesPayload
      });
      return;
    }
    if (state.internalRound === 1) {
      for (const [sidecarKey, contrib] of Object.entries(partyContribs)) {
        if (sidecarKey === ctx.sidecarId) continue;
        if (!contrib.shares) continue;
        const myShare = contrib.shares[String(state.partyId)];
        if (myShare == null) continue;
        state.collectedShares.set(contrib.partyId, decodeWireBytes(myShare));
      }
      const expected2 = state.totalParties - 1;
      if (state.collectedShares.size < expected2) {
        throw new Error(
          `BLS DKG: expected ${expected2} shares for us, got ${state.collectedShares.size}`
        );
      }
      let publicKey = state.commitments[0];
      for (const coms of state.collectedCommitments.values()) {
        if (coms.length === 0) continue;
        publicKey = g8Add(publicKey, coms[0]);
      }
      let combinedShare = state.shares.get(state.partyId);
      for (const share of state.collectedShares.values()) {
        combinedShare = scalarAdd(combinedShare, share);
      }
      const keyShare = {
        curve: "BLS48-581",
        partyId: state.partyId,
        skShareHex: bytesToHex(combinedShare),
        verificationKeyHex: bytesToHex(publicKey)
      };
      this.completedKeyShares.set(task.TaskId, keyShare);
      this.dkgStates.delete(task.TaskId);
      if (this.onKeyShareReady && task.KeyId) {
        await this.onKeyShareReady(
          task.KeyId,
          JSON.stringify(keyShare),
          keyShare.verificationKeyHex
        );
      }
      await this.submitContribution(task, ctx, {
        partyId: state.partyId,
        round: 2,
        complete: true,
        publicKey: bytesToBase64(publicKey)
      });
      return;
    }
    throw new Error(`BLS DKG: unexpected internal round ${state.internalRound}`);
  }
  // ----- Sign -------------------------------------------------------------
  async processSign(task, ctx) {
    ensureInit();
    const serverData = parseServerData(task);
    const partyIdMap = serverData.partyIDMap ?? {};
    const myPartyId = partyIdMap[ctx.sidecarId];
    if (myPartyId == null) {
      throw new Error(`BLS sign: sidecar id ${ctx.sidecarId} not in partyIDMap`);
    }
    const dkgPartyIdMap = serverData.dkgPartyIDMap ?? {};
    const dkgPartyId = dkgPartyIdMap[ctx.sidecarId] ?? myPartyId;
    let cosignerIds = [];
    if (Object.keys(dkgPartyIdMap).length > 0) {
      for (const sidecarKey of Object.keys(partyIdMap)) {
        const id = dkgPartyIdMap[sidecarKey];
        if (id != null) cosignerIds.push(id);
      }
    }
    if (cosignerIds.length === 0) {
      cosignerIds = Object.values(partyIdMap);
    }
    cosignerIds.sort((a, b) => a - b);
    if (task.Round === 0) {
      if (this.signStates.has(task.TaskId)) {
        await this.submitContribution(task, ctx, { partyId: dkgPartyId, round: task.Round });
        return;
      }
      const message2 = decodeWireBytes(serverData.message);
      if (message2.length === 0) {
        throw new Error("BLS sign: missing message in serverData");
      }
      if (!task.KeyId) throw new Error("BLS sign: task missing KeyId");
      if (!this.loadKeyShare) {
        throw new Error("BLS sign: loadKeyShare resolver not set on session");
      }
      const keyShareJson = await this.loadKeyShare(task.KeyId);
      if (!keyShareJson) {
        throw new Error(`BLS sign: no key share for key ${task.KeyId}`);
      }
      const keyShare = JSON.parse(keyShareJson);
      const skShare = hexToBytes(keyShare.skShareHex);
      const lagrange = computeLagrangeCoeff(dkgPartyId, cosignerIds);
      const scaledShare = scalarMul(skShare, lagrange);
      const partialSig = blsSign(scaledShare, message2, new Uint8Array());
      this.signStates.set(task.TaskId, {
        internalRound: 0,
        partyId: dkgPartyId,
        partialSig
      });
      await this.submitContribution(task, ctx, {
        partyId: dkgPartyId,
        round: 0,
        partialSig: bytesToBase64(partialSig)
      });
      return;
    }
    const state = this.signStates.get(task.TaskId);
    if (!state) {
      throw new Error(`BLS sign: no session for task ${task.TaskId} at round ${task.Round}`);
    }
    const partyContribs = serverData.partyContributions ?? {};
    let aggregated = state.partialSig;
    for (const [sidecarKey, contrib] of Object.entries(partyContribs)) {
      if (sidecarKey === ctx.sidecarId) continue;
      if (!contrib.partialSig) continue;
      const partial2 = decodeWireBytes(contrib.partialSig);
      if (partial2.length !== BLS_G1_COMPRESSED_BYTES) continue;
      aggregated = aggregated == null ? partial2 : g1Add(aggregated, partial2);
    }
    if (aggregated == null) {
      throw new Error("BLS sign: nothing to aggregate");
    }
    state.internalRound = 2;
    this.signStates.delete(task.TaskId);
    await this.submitContribution(task, ctx, {
      partyId: state.partyId,
      round: task.Round,
      complete: true,
      signature: bytesToBase64(aggregated)
    });
  }
  // ----- BLS12-381 DKG (via mpc-wasm) --------------------------------------
  /** Per-task cache of BLS12-381 key share JSON for re-poll idempotency. */
  completed12381KeyShares = /* @__PURE__ */ new Map();
  async processDKG12381(task, ctx) {
    const api2 = await this.getMpcApi();
    const serverData = parseServerData(task);
    const partyIdMap = serverData.partyIDMap ?? {};
    const myPartyId = partyIdMap[ctx.sidecarId];
    if (myPartyId == null) {
      throw new Error(`BLS12-381 DKG: sidecar id ${ctx.sidecarId} not in partyIDMap`);
    }
    const cached = this.completed12381KeyShares.get(task.TaskId);
    if (cached) {
      await this.submitContribution(task, ctx, {
        partyId: myPartyId,
        round: task.Round,
        complete: true,
        publicKey: cached.publicKeyB64
      });
      return;
    }
    if (task.Round === 0) {
      const threshold = serverData.thresholdConfig?.threshold ?? 2;
      const totalParties = serverData.thresholdConfig?.totalParties ?? 3;
      const initResult = JSON.parse(
        api2.bls12381_dkg_init(
          JSON.stringify({
            sessionId: task.TaskId,
            partyId: myPartyId,
            threshold,
            totalParties
          })
        )
      );
      if (initResult.error) throw new Error(`BLS12-381 DKG init: ${initResult.error}`);
      await ctx.client.updateTask({
        TaskId: task.TaskId,
        ClientData: { sidecarId: ctx.sidecarId, ...initResult.contribution }
      });
      return;
    }
    const roundResult = JSON.parse(
      api2.bls12381_dkg_round(
        JSON.stringify({
          sessionId: task.TaskId,
          taskRound: task.Round,
          mySidecarId: ctx.sidecarId,
          partyContributions: serverData.partyContributions ?? {}
        })
      )
    );
    if (roundResult.error) throw new Error(`BLS12-381 DKG round: ${roundResult.error}`);
    if (roundResult.complete && roundResult.keyShare) {
      const ks = roundResult.keyShare;
      const skShareB64 = wireToBase64(ks.skShare);
      const vkB64 = wireToBase64(ks.verificationKey);
      if (base64ToBytes(skShareB64).length !== 32 || base64ToBytes(vkB64).length !== 48) {
        throw new Error("BLS12-381 DKG: unexpected key share size");
      }
      const keyShareJson = JSON.stringify({
        curve: ks.curve,
        partyId: ks.partyId,
        skShareB64,
        verificationKeyB64: vkB64
      });
      this.completed12381KeyShares.set(task.TaskId, { publicKeyB64: vkB64 });
      api2.clear(task.TaskId);
      if (this.onKeyShareReady && task.KeyId) {
        await this.onKeyShareReady(task.KeyId, keyShareJson, vkB64);
      }
    }
    const contribution = { ...roundResult.contribution };
    if (!this.publishOwnShare && contribution.shares && typeof contribution.shares === "object") {
      const shares2 = { ...contribution.shares };
      delete shares2[String(myPartyId)];
      contribution.shares = shares2;
    }
    await ctx.client.updateTask({
      TaskId: task.TaskId,
      ClientData: { sidecarId: ctx.sidecarId, ...contribution }
    });
  }
  // ----- BLS12-381 Sign (via mpc-wasm) -------------------------------------
  /** Cache of submitted BLS12-381 sign contributions for re-poll. */
  submitted12381Sigs = /* @__PURE__ */ new Map();
  async processSign12381(task, ctx) {
    const api2 = await this.getMpcApi();
    const serverData = parseServerData(task);
    const partyIdMap = serverData.partyIDMap ?? {};
    const myPartyId = partyIdMap[ctx.sidecarId];
    if (myPartyId == null) {
      throw new Error(`BLS12-381 sign: sidecar id ${ctx.sidecarId} not in partyIDMap`);
    }
    const dkgPartyIdMap = serverData.dkgPartyIDMap ?? {};
    const dkgPartyId = dkgPartyIdMap[ctx.sidecarId] ?? myPartyId;
    let cosignerIds = [];
    if (Object.keys(dkgPartyIdMap).length > 0) {
      for (const sidecarKey of Object.keys(partyIdMap)) {
        const id = dkgPartyIdMap[sidecarKey];
        if (id != null) cosignerIds.push(id);
      }
    }
    if (cosignerIds.length === 0) {
      cosignerIds = Object.values(partyIdMap);
    }
    cosignerIds.sort((a, b) => a - b);
    if (task.Round === 0) {
      const cached = this.submitted12381Sigs.get(task.TaskId);
      if (cached) {
        await ctx.client.updateTask({ TaskId: task.TaskId, ClientData: { sidecarId: ctx.sidecarId, ...cached } });
        return;
      }
      const message2 = decodeWireBytes(serverData.message);
      if (message2.length === 0) throw new Error("BLS12-381 sign: missing message");
      if (!task.KeyId) throw new Error("BLS12-381 sign: task missing KeyId");
      if (!this.loadKeyShare) throw new Error("BLS12-381 sign: loadKeyShare not set");
      const keyShareJson = await this.loadKeyShare(task.KeyId);
      if (!keyShareJson) throw new Error(`BLS12-381 sign: no key share for key ${task.KeyId}`);
      const ks = JSON.parse(keyShareJson);
      let skShareB64;
      if (ks.skShareB64) {
        skShareB64 = ks.skShareB64;
      } else if (ks.skShareHex) {
        skShareB64 = bytesToBase64(hexToBytes(ks.skShareHex));
      } else {
        throw new Error("BLS12-381 sign: key share missing skShareB64 and skShareHex");
      }
      const result = JSON.parse(
        api2.bls12381_partial_sig(
          JSON.stringify({
            keyShare: skShareB64,
            message: bytesToBase64(message2),
            partyId: dkgPartyId,
            cosignerIds
          })
        )
      );
      if (result.error) throw new Error(`BLS12-381 partial sig: ${result.error}`);
      const contrib = { partyId: dkgPartyId, round: 0, partialSig: result.partialSig };
      this.submitted12381Sigs.set(task.TaskId, contrib);
      await ctx.client.updateTask({ TaskId: task.TaskId, ClientData: { sidecarId: ctx.sidecarId, ...contrib } });
      return;
    }
    const partyContribs = serverData.partyContributions ?? {};
    const partials = {};
    const myContrib = this.submitted12381Sigs.get(task.TaskId);
    if (myContrib?.partialSig) {
      partials[String(dkgPartyId)] = myContrib.partialSig;
    }
    for (const [sidecarKey, contrib] of Object.entries(partyContribs)) {
      if (sidecarKey === ctx.sidecarId) continue;
      if (!contrib.partialSig) continue;
      const partialB64 = typeof contrib.partialSig === "string" ? contrib.partialSig : bytesToBase64(decodeWireBytes(contrib.partialSig));
      const pid = dkgPartyIdMap[sidecarKey] ?? contrib.partyId;
      partials[String(pid)] = partialB64;
    }
    const aggResult = JSON.parse(
      api2.bls12381_aggregate_sigs(JSON.stringify({ partials }))
    );
    if (aggResult.error) throw new Error(`BLS12-381 aggregate: ${aggResult.error}`);
    this.submitted12381Sigs.delete(task.TaskId);
    await this.submitContribution(task, ctx, {
      partyId: dkgPartyId,
      round: task.Round,
      complete: true,
      signature: aggResult.signature
    });
  }
  // ----- Common -----------------------------------------------------------
  async submitContribution(task, ctx, payload) {
    await ctx.client.updateTask({
      TaskId: task.TaskId,
      ClientData: { sidecarId: ctx.sidecarId, ...payload }
    });
  }
};
function parseServerData(task) {
  if (!task.ServerData) return {};
  if (typeof task.ServerData === "string") {
    try {
      return JSON.parse(task.ServerData);
    } catch {
      return {};
    }
  }
  return task.ServerData;
}

// tests/bls-session-source.js
var api = await loadMpcWasm2({ wasmBytes: readFileSync(new URL("../vendor/mpc/mpc.wasm", import.meta.url)) });
var real = /* @__PURE__ */ new Map();
var original = api.bls12381_dkg_round;
api.bls12381_dkg_round = (request) => {
  const text = original(request), r = JSON.parse(text);
  if (r.keyShare) real.set(JSON.parse(request).mySidecarId, r.keyShare);
  return text;
};
var keyId = "fictional-bls-key";
var A = "a".repeat(32);
var B = "b".repeat(32);
var partyIDMap = { [A]: 1, [B]: 2 };
function party(sidecarId, publishOwnShare) {
  const stored = /* @__PURE__ */ new Map(), sent = [], session = new BLSSession();
  session.publishOwnShare = publishOwnShare;
  session.onKeyShareReady = async (id, json) => {
    stored.set(id, json);
  };
  session.loadKeyShare = async (id) => stored.get(id) || null;
  return { sidecarId, stored, sent, session, ctx: { sidecarId, client: { updateTask: async (u) => {
    sent.push(u.ClientData);
  } } } };
}
var parties = [party(A, false), party(B, true)];
async function run(operation, rounds, extra = {}) {
  let contributions = {}, last = null;
  for (let round = 0; round < rounds; round++) {
    const next = {};
    for (const p of parties) {
      const before = p.sent.length, task = { TaskId: "fictional-" + operation + "-" + p.sidecarId.slice(0, 1) + (extra.tag || ""), KeyId: keyId, Operation: operation, KeySpec: "ECC_BLS12_381", Round: round, Status: "AWAITING_CLIENT", ServerData: { thresholdConfig: { threshold: 2, totalParties: 2 }, partyIDMap, partyContributions: contributions, ...extra.message ? { message: extra.message } : {} } };
      assert.equal(p.session.canHandle(task), true);
      await p.session.process(task, p.ctx);
      assert.equal(p.sent.length, before + 1);
      next[p.sidecarId] = p.sent.at(-1);
    }
    contributions = next;
    last = next;
  }
  return last;
}
var done = await run("CreateKey", 3);
for (const p of parties) {
  assert.equal(done[p.sidecarId].complete, true);
  assert.ok(p.stored.has(keyId));
}
var shares = parties.map((p) => JSON.parse(p.stored.get(keyId)));
for (const [i, p] of parties.entries()) {
  const truth = real.get(p.sidecarId);
  assert.ok(truth, "the module produced a key share");
  assert.equal(shares[i].skShareB64, truth.skShare, "stored share equals the module's share");
  assert.equal(Buffer.from(shares[i].skShareB64, "base64").length, 32);
  assert.equal(shares[i].verificationKeyB64, truth.verificationKey);
  assert.equal(Buffer.from(shares[i].verificationKeyB64, "base64").length, 48);
  assert.equal(shares[i].partyId, i + 1);
  assert.equal(shares[i].curve, "BLS12-381");
}
assert.equal(shares[0].verificationKeyB64, shares[1].verificationKeyB64, "one public key");
assert.notEqual(shares[0].skShareB64, shares[1].skShareB64);
var round1 = (p) => p.sent.find((c) => c.shares);
assert.deepEqual(Object.keys(round1(parties[0]).shares), ["2"]);
assert.deepEqual(Object.keys(round1(parties[1]).shares).sort(), ["1", "2"]);
var message = Buffer.from("fictional message to sign").toString("base64");
var signed = await run("Sign", 2, { message, tag: "-1" });
var again = await run("Sign", 2, { message, tag: "-2" });
var other = await run("Sign", 2, { message: Buffer.from("another").toString("base64"), tag: "-3" });
var sig = (r) => {
  const all = Object.values(r).map((c) => c.signature);
  assert.ok(all.every((s) => typeof s === "string" && s === all[0]));
  return all[0];
};
assert.equal(sig(signed), sig(again));
assert.notEqual(sig(signed), sig(other));
assert.equal(Buffer.from(sig(signed), "base64").length, 96);
var partial = (share, id) => JSON.parse(api.bls12381_partial_sig(JSON.stringify({ keyShare: share, message, partyId: id, cosignerIds: [1, 2] }))).partialSig;
var expected = JSON.parse(api.bls12381_aggregate_sigs(JSON.stringify({ partials: { "1": partial(real.get(A).skShare, 1), "2": partial(real.get(B).skShare, 2) } }))).signature;
assert.equal(sig(signed), expected, "the joint signature is made from the true key shares");
console.log("PASS LOCAL: the BLS12-381 session stores exactly the key share the MPC module produced, both parties get one public key, a party can keep its own creation share to itself, and signing gives one repeatable 96-byte signature made from the true shares. Two parties in one process; no service.");
process.exit(0);
