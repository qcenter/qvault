// tests/bls-check-source.js
import assert from "node:assert/strict";

// src/profile-crypto.js
var MAX = 4 * 1024 * 1024;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var toBase64 = (b) => {
  let s = "";
  for (const n of b) s += String.fromCharCode(n);
  return btoa(s);
};

// src/bls-check.js
var clean = (t) => String(t ?? "").replace(/[^\w .,:;()\/#'-]/g, "").slice(0, 300);
var Step = class extends Error {
  constructor(step, message) {
    super(message);
    this.step = step;
  }
};
async function runBlsCheck(options = {}) {
  const { accessKey, secretKey } = options.credentials || {};
  if (!accessKey || !secretKey) throw Error("Enter the access key ID and the secret access key");
  const log = options.log || (() => {
  });
  log("Run 1: this browser keeps its own key-creation share to itself.");
  const first = await attempt({ ...options, publishOwnShare: false });
  if (first.ok || first.cancelled || !["create", "ready"].includes(first.step)) return { ...first, mode: "withheld", keys: first.keyId ? [first.keyId] : [] };
  log("Run 2 (control): the SDK's standard form, in which every share is published.");
  const second = await attempt({ ...options, publishOwnShare: true });
  return { ...second, mode: "published", first: { step: first.step, error: first.error }, keys: [first.keyId, second.keyId].filter(Boolean), requested: first.requested || second.requested };
}
async function attempt({ credentials: credentials2, makePeer, log = () => {
}, signal, pollMs = 2e3, readyTimeoutMs = 3e5, publishOwnShare }) {
  const peers = [], stopAll = () => {
    for (const p of peers) try {
      p?.stop();
    } catch {
    }
  }, live = () => {
    if (signal?.aborted) throw new Step("cancelled", "cancelled");
  };
  let serviceShares = null;
  const seen = /* @__PURE__ */ new Set(), event = (e) => {
    if (!e || typeof e !== "object") return;
    if (e.event === "bls-shares") {
      if (!serviceShares && Number.isInteger(e.count)) {
        serviceShares = { count: e.count, own: e.own === true };
        log("The service sent " + e.count + " share" + (e.count === 1 ? "" : "s") + " in its contribution" + (e.own ? ", its own included." : "."));
      }
      return;
    }
    const round = Number.isFinite(e.task?.round) && Number.isFinite(e.task?.totalRounds) ? ", round " + e.task.round + "/" + e.task.totalRounds : "";
    const line = e.event === "participant-error" ? "Local participant reported: " + clean(e.error) + round : e.event === "participant-progress" ? "Local participant: " + clean(e.stage) + round : "";
    if (line && !seen.has(line) && seen.size < 500) {
      seen.add(line);
      log(line);
    }
  };
  const at = async (step, fn) => {
    try {
      const r = await fn();
      live();
      return r;
    } catch (e) {
      live();
      throw e instanceof Step ? e : new Step(step, clean(e?.message));
    }
  };
  const base = { credentials: credentials2, hosted: true, blsProbe: true, blsPublishOwnShare: publishOwnShare === true, exportPrivateShareForTest: false, preparationBackend: "rust" };
  let keyId2 = null, requested = false;
  signal?.addEventListener("abort", stopAll, { once: true });
  try {
    live();
    log("Starting the local participant.");
    const first = makePeer(event);
    peers.push(first);
    const sidecarId = (await at("start", () => first.call("start", base, 6e4)))?.sidecarId;
    if (typeof sidecarId !== "string" || !/^[a-f0-9]{32}$/.test(sidecarId)) throw new Step("start", "The local participant did not start.");
    log("Asking QKMS to create a BLS12-381 key with the hosted service and this browser.");
    requested = true;
    keyId2 = (await at("create", () => first.call("bls-create", { participants: ["service", sidecarId] }, 9e4)))?.keyId;
    if (typeof keyId2 !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId2)) throw new Step("create", "QKMS returned no usable key identifier.");
    log("Key requested: " + keyId2 + ". Waiting for it to become ready.");
    const observer = makePeer();
    peers.push(observer);
    await at("ready", () => observer.call("observe-start", { credentials: credentials2, keyId: keyId2 }, 15e3));
    const started = Date.now();
    let previous = "";
    for (; ; ) {
      const r = await at("ready", () => observer.call("ready", { keyId: keyId2, sidecarId }, 3e4));
      if (r?.ready === true) break;
      const t = r?.task, line = t && Number.isFinite(t.round) ? "QKMS task: " + clean(t.operation) + " " + clean(t.status) + ", round " + t.round + "/" + t.totalRounds : r?.taskError ? "QKMS task: " + clean(r.taskError) : "";
      if (line && line !== previous) {
        previous = line;
        log(line);
      }
      if (Date.now() - started > readyTimeoutMs) throw new Step("ready", "The key did not become ready in time.");
      await new Promise((r2) => setTimeout(r2, pollMs));
      live();
    }
    log("Key is ready.");
    const message = toBase64(crypto.getRandomValues(new Uint8Array(32))), other = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const sign = async (step, value) => {
      const r = await at(step, () => observer.call("bls-sign", { keyId: keyId2, value }, 12e4));
      if (typeof r?.Signature !== "string" || !r.Signature) throw new Step(step, "QKMS returned no signature.");
      return r.Signature;
    };
    const one = await sign("sign", message);
    log("First signature received.");
    const two = await sign("repeat", message);
    if (two !== one) throw new Step("repeat", "differ");
    log("Signing the same message again gave the same signature.");
    const three = await sign("repeat", other);
    if (three === one) throw new Step("repeat", "same-for-other");
    log("Another message gave another signature.");
    const state = await at("restart", () => first.call("bls-export", { keyId: keyId2 }, 15e3));
    if (state?.sidecarId !== sidecarId) throw new Step("restart", "The local participant changed identity.");
    const partyId = Number.isInteger(state.partyId) ? state.partyId : null;
    if (partyId) log("This browser is party " + partyId + " of 2.");
    log("Restarting the local participant.");
    first.stop();
    seen.clear();
    const baseline = await at("restart", () => observer.call("pending-tasks", { sidecarIds: [sidecarId] }, 3e4));
    if (!Array.isArray(baseline?.ids)) throw new Step("restart", "Could not list pending key tasks.");
    const second = makePeer(event);
    peers.push(second);
    const again = await at("restart", () => second.call("start", { ...base, blsRestore: state, syncSession: true, ignoreTaskIds: baseline.ids }, 6e4));
    if (again?.sidecarId !== sidecarId) throw new Step("restart", "The restarted local participant changed identity.");
    const four = await sign("restart", message);
    if (four !== one) throw new Step("restart", "different-after-restart");
    log("After the restart the same message gave the same signature.");
    let taskKeepsServiceShares = null;
    try {
      const t = await observer.call("bls-task-data", { keyId: keyId2, sidecarId }, 3e4);
      if (t?.found === true) {
        taskKeepsServiceShares = !!(t.service && t.service.shares >= 2 && t.service.own === true);
        log(taskKeepsServiceShares ? "The finished key-creation task (" + clean(t.status) + ") still lists the service's shares, its own included." : "The finished key-creation task (" + clean(t.status) + ") no longer lists all of the service's shares.");
      } else log("The finished key-creation task is no longer listed.");
    } catch (e) {
      log("The finished key-creation task could not be read: " + clean(e?.message));
    }
    live();
    let signatureVerified = null;
    try {
      const publicKey = JSON.parse(atob(state.share)).verificationKeyB64;
      if (typeof publicKey === "string" && publicKey) {
        signatureVerified = (await observer.call("bls-verify", { publicKey, message, signature: one }, 6e4))?.valid === true;
        log(signatureVerified ? "The signature matches the public key this browser computed." : "The signature does NOT match the public key this browser computed.");
      }
    } catch {
    }
    if (signatureVerified === null) log("The signature could not be checked against the public key.");
    live();
    let signatureBytes = 0;
    try {
      signatureBytes = atob(one).length;
    } catch {
    }
    return { ok: true, keyId: keyId2, partyId, signatureBytes, signatureVerified, serviceRevealsAll: serviceShares ? serviceShares.own : null, taskKeepsServiceShares };
  } catch (e) {
    if (signal?.aborted || e?.step === "cancelled") return { ok: false, cancelled: true, keyId: keyId2, requested };
    const step = e instanceof Step ? e.step : "start";
    if (step === "create" && /^QKMS HTTP 4\d\d/.test(e?.message || "")) requested = false;
    log('Failed at "' + step + '": ' + clean(e?.message));
    return { ok: false, step, error: clean(e?.message), keyId: keyId2, requested };
  } finally {
    signal?.removeEventListener("abort", stopAll);
    stopAll();
  }
}
var left = (r) => {
  const n = (r.keys || []).length;
  return n ? " " + (n === 1 ? "One unused key was" : "Two unused keys were") + " left in QKMS (" + r.keys.join(", ") + ")." : r.requested ? " A key may have been created in QKMS." : " No key was created in QKMS.";
};
var failure = (r) => ({
  start: "The local participant could not start: " + r.error,
  create: "QKMS did not create the key: " + r.error,
  ready: r.error === "The key did not become ready in time." ? r.error : "Waiting for the key failed: " + r.error,
  sign: "The key was created but signing failed: " + r.error,
  repeat: r.error === "differ" ? "Not usable as a key source: two signatures of the same message differ." : r.error === "same-for-other" ? "Not usable as a key source: two different messages gave the same signature." : "Signing a second time failed: " + r.error,
  restart: r.error === "different-after-restart" ? "Not usable: after the restart the same message gave a different signature." : "Signing failed after the restart of the local participant: " + r.error
})[r.step] || "The check failed: " + r.error;
function blsCheckMessage(r) {
  if (r.cancelled) return "The check was cancelled. No conclusion." + left(r);
  if (r.ok && r.mode === "withheld") return "Usable: the hosted service creates a BLS12-381 key together with this browser while the browser keeps its own share to itself, the same message always gives the same signature (" + r.signatureBytes + " bytes), and it still does after the local participant was restarted. " + (r.serviceRevealsAll === true ? "The service published all of its own shares, so this browser could have computed the whole key when it was created; the service could not." : r.serviceRevealsAll === false ? "Neither side published enough to rebuild the other side's secret." : "What the service published about its own secret was not observed.") + (r.signatureVerified === true ? " The signature matches the public key this browser computed." : r.signatureVerified === false ? " The signature does NOT match the public key this browser computed: a vault with a BLS key would refuse it. Do not use a BLS key for a vault until this is understood." : " The signature could not be checked against the public key.") + (r.taskKeepsServiceShares === true ? " The finished key-creation task still gives out the service's shares to anyone holding the access key." : r.taskKeepsServiceShares === false ? " The finished key-creation task no longer gives out the service's shares." : " Whether the finished key-creation task still gives out the service's shares could not be checked.") + left(r);
  if (r.ok) return "No improvement: the key is only created in the SDK's standard form, in which this browser publishes all its shares and the service can rebuild the whole key. Signing itself works and repeats. With the own share withheld: " + failure(r.first) + left(r);
  return (r.mode === "published" ? "Not available. With the own share withheld: " + failure(r.first) + " In the standard form: " : "") + failure(r) + left(r);
}

// tests/bls-check-source.js
var credentials = { accessKey: "FICTIONAL_BLS_ACCESS", secretKey: "FICTIONAL_BLS_SECRET", region: "q-world-1" };
var keyId = "fictional-bls-key";
var id = "a".repeat(32);
function fixture(options = {}) {
  const made = [];
  let signs = 0, restarted = false, withheld = true, created = 0;
  const makePeer = (onEvent) => {
    const index = made.length, peer = { calls: [], stopped: false, stop() {
      this.stopped = true;
    }, async call(action, args = {}) {
      if (this.stopped) throw Error("Vault locked");
      this.calls.push([action, args]);
      if (action === "start") {
        if (args.blsRestore) restarted = true;
        else {
          withheld = args.blsPublishOwnShare !== true;
          restarted = false;
        }
        if (options.serviceShares) onEvent?.({ event: "bls-shares", count: options.serviceShares, own: options.serviceShares === 2 });
        onEvent?.({ event: "participant-progress", stage: "task-found", task: { round: 0, totalRounds: 2 } });
        return { sidecarId: id };
      }
      if (action === "bls-create") {
        created++;
        if (options.createFails) throw Error("QKMS HTTP 400 (CreateKey) ValidationException: FICTIONAL unsupported key spec");
        return { keyId: keyId + "-" + created, pending: true };
      }
      if (action === "observe-start") return { observer: true };
      if (action === "ready") return options.neverReady || options.withheldFails && withheld ? { ready: false, task: { status: "IN_PROGRESS", operation: "CreateKey", round: 0, totalRounds: 2 } } : { ready: true };
      if (action === "pending-tasks") return { ids: ["fictional-stale"] };
      if (action === "bls-task-data") {
        if (options.taskData === "error") throw Error("QKMS HTTP 500 (ListTasksForSidecar)");
        return options.taskData || { found: false };
      }
      if (action === "bls-export") return { sidecarId: id, keyId: args.keyId, partyId: options.partyId ?? 2, identity: "aWRlbnRpdHk=", share: options.share ?? "FICTIONAL_PRIVATE_SHARE" };
      if (action === "bls-verify") {
        if (options.verify === void 0) throw Error("no check here");
        (options.verified ??= []).push(args);
        return { valid: options.verify };
      }
      if (action === "bls-sign") {
        signs++;
        if (restarted && options.restartFails) throw Error("Service request timed out");
        const tag = options.random ? "-" + signs : "";
        return { Signature: Buffer.from("sig:" + args.value + tag + (restarted && options.restartDiffers ? "-other" : "")).toString("base64") };
      }
      throw Error("Unexpected participant action " + action);
    } };
    made.push(peer);
    return peer;
  };
  return { made, makePeer };
}
var run = (f, extra = {}) => runBlsCheck({ credentials, makePeer: f.makePeer, pollMs: 1, ...extra });
{
  const f = fixture(), lines = [];
  const r = await run(f, { log: (l) => lines.push(l) });
  assert.equal(r.ok, true);
  assert.equal(r.mode, "withheld");
  assert.equal(r.keyId, keyId + "-1");
  assert.equal(r.partyId, 2);
  assert.equal(r.serviceRevealsAll, null);
  assert.ok(r.signatureBytes > 0);
  assert.match(blsCheckMessage(r), /^Usable/);
  assert.match(blsCheckMessage(r), /keeps its own share to itself/);
  assert.match(blsCheckMessage(r), /One unused key/);
  assert.equal(f.made.length, 3);
  assert.ok(f.made.every((p) => p.stopped));
  const first = f.made[0].calls.find((c) => c[0] === "start")[1];
  assert.equal(first.hosted, true);
  assert.equal(first.blsProbe, true);
  assert.equal(first.blsPublishOwnShare, false);
  assert.equal(first.exportPrivateShareForTest, false);
  assert.deepEqual(f.made[0].calls.find((c) => c[0] === "bls-create")[1].participants, ["service", id]);
  const again = f.made[2].calls.find((c) => c[0] === "start")[1];
  assert.equal(again.blsProbe, true);
  assert.equal(again.syncSession, true);
  assert.deepEqual(again.ignoreTaskIds, ["fictional-stale"]);
  assert.equal(again.blsRestore.share, "FICTIONAL_PRIVATE_SHARE");
  assert.equal(f.made[1].calls.filter((c) => c[0] === "bls-sign").length, 4);
  const text = lines.join("\n");
  for (const secret of ["FICTIONAL_BLS_SECRET", "FICTIONAL_PRIVATE_SHARE"]) assert.ok(!text.includes(secret));
  assert.match(text, /party 2 of 2/);
  assert.match(text, /task-found/);
}
{
  const r = await run(fixture({ random: true }));
  assert.equal(r.ok, false);
  assert.equal(r.step, "repeat");
  assert.match(blsCheckMessage(r), /not usable[\s\S]*differ/i);
}
{
  const f = fixture({ createFails: true }), r = await run(f);
  assert.equal(r.ok, false);
  assert.equal(r.mode, "published");
  assert.equal(r.step, "create");
  assert.match(blsCheckMessage(r), /^Not available/);
  assert.match(blsCheckMessage(r), /FICTIONAL unsupported key spec/);
  assert.match(blsCheckMessage(r), /No key was created/);
  assert.equal(f.made.filter((p) => p.calls.some((c) => c[0] === "bls-create")).length, 2, "the control run was tried too");
  assert.ok(f.made.every((p) => p.stopped));
}
{
  const r = await run(fixture({ neverReady: true }), { readyTimeoutMs: 20 });
  assert.equal(r.ok, false);
  assert.equal(r.step, "ready");
  assert.match(blsCheckMessage(r), /did not become ready/);
  assert.match(blsCheckMessage(r), /Two unused keys/);
}
{
  const r = await run(fixture({ restartFails: true }));
  assert.equal(r.ok, false);
  assert.equal(r.step, "restart");
  assert.match(blsCheckMessage(r), /after the restart/);
}
{
  const r = await run(fixture({ restartDiffers: true }));
  assert.equal(r.ok, false);
  assert.equal(r.step, "restart");
  assert.match(blsCheckMessage(r), /different signature/);
}
{
  const f = fixture({ withheldFails: true }), lines = [];
  const r = await run(f, { readyTimeoutMs: 20, log: (l) => lines.push(l) });
  assert.equal(r.ok, true);
  assert.equal(r.mode, "published");
  assert.match(blsCheckMessage(r), /^No improvement/);
  assert.match(blsCheckMessage(r), /service can rebuild the whole key/);
  assert.match(blsCheckMessage(r), /Two unused keys/);
  assert.equal(f.made.filter((p) => p.calls.some((c) => c[0] === "start" && c[1].blsPublishOwnShare === true && !c[1].blsRestore)).length, 1);
  assert.ok(lines.some((l) => /^Run 2/.test(l)));
}
{
  const r = await run(fixture({ serviceShares: 2 }));
  assert.equal(r.serviceRevealsAll, true);
  assert.match(blsCheckMessage(r), /this browser could have computed the whole key/);
}
{
  const r = await run(fixture({ serviceShares: 1 }));
  assert.equal(r.serviceRevealsAll, false);
  assert.match(blsCheckMessage(r), /Neither side published enough/);
}
{
  const r = await run(fixture({ taskData: { found: true, status: "COMPLETED", service: { shares: 2, own: true } } }));
  assert.equal(r.ok, true);
  assert.equal(r.taskKeepsServiceShares, true);
  assert.match(blsCheckMessage(r), /finished key-creation task still gives out/);
}
{
  const r = await run(fixture({ taskData: { found: true, status: "COMPLETED", service: null } }));
  assert.equal(r.taskKeepsServiceShares, false);
  assert.match(blsCheckMessage(r), /no longer gives out/);
}
{
  const share = Buffer.from(JSON.stringify({ curve: "BLS12-381", partyId: 2, skShareB64: "x", verificationKeyB64: Buffer.alloc(48, 6).toString("base64") })).toString("base64");
  const good = { share, verify: true }, r = await run(fixture(good));
  assert.equal(r.ok, true);
  assert.equal(r.signatureVerified, true);
  assert.equal(good.verified.length, 1);
  assert.equal(good.verified[0].publicKey, Buffer.alloc(48, 6).toString("base64"));
  assert.match(blsCheckMessage(r), /matches the public key/);
  const bad = await run(fixture({ share, verify: false }));
  assert.equal(bad.ok, true);
  assert.equal(bad.signatureVerified, false);
  assert.match(blsCheckMessage(bad), /does NOT match the public key[\s\S]*would refuse/);
  const none = await run(fixture({}));
  assert.equal(none.signatureVerified, null);
  assert.match(blsCheckMessage(none), /could not be checked against the public key/);
}
{
  const r = await run(fixture({ taskData: "error" }));
  assert.equal(r.ok, true);
  assert.equal(r.taskKeepsServiceShares, null);
  assert.match(blsCheckMessage(r), /could not be checked/);
}
{
  const abort = new AbortController(), f = fixture({ neverReady: true });
  setTimeout(() => abort.abort(), 15);
  const r = await run(f, { signal: abort.signal, readyTimeoutMs: 5e3 });
  assert.equal(r.ok, false);
  assert.equal(r.cancelled, true);
  assert.ok(f.made.every((p) => p.stopped));
  assert.match(blsCheckMessage(r), /cancelled/i);
}
await assert.rejects(() => runBlsCheck({ credentials: { accessKey: "", secretKey: "" }, makePeer: () => {
  throw Error("must not start");
} }), /Enter the access key/);
console.log("PASS LOCAL: the BLS key check creates a key with the hosted service, signs the same message twice and another once, restarts the local participant and signs again, reports usable only when the signatures repeat, names the failing step, and never logs the secret or the key share. Synthetic participants; no live QKMS.");
