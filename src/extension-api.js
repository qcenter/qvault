// Firefox's MV2 chrome namespace is callback-only. Use its Promise-based browser namespace;
// Chromium keeps its native chrome API. Resolve at call time so tests can supply either API.
export const extensionApi=()=>globalThis.browser||globalThis.chrome;
