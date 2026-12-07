// Firefox 150+ requires an explicit web RP ID for extension WebAuthn. Use a reserved
// .invalid host so no real website (including either service) can request this credential.
// The Firefox manifest grants this synthetic host solely for WebAuthn; nothing is fetched.
// Chromium keeps its existing extension-bound passkeys unchanged.
export function passkeyRpId(){
 return globalThis.location?.protocol==='moz-extension:'?'qvault.invalid':undefined;
}
