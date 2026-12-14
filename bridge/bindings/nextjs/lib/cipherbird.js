/*
 * Server-only helper: loads the cipherbird npm package once.
 *
 * The package calls its native engine through koffi, so it runs in the Node
 * runtime, never Edge or the browser. It is imported lazily inside the
 * function, and next.config.mjs keeps it out of the server bundle, so the
 * engine is not touched until the first request needs it. The package loads
 * the engine it bundles for this platform; CIPHERBIRD_LIBRARY points it at
 * another build.
 */
let crypto = null;

export async function lib() {
  if (crypto) return crypto;
  const mod = await import('cipherbird');
  crypto = mod.default ?? mod;
  crypto.init();
  return crypto;
}
