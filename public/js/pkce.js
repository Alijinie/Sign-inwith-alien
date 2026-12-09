export function assertSecureContext() {
  if (!globalThis.crypto?.getRandomValues || !globalThis.crypto?.subtle) {
    throw new Error(
      "Web Crypto is unavailable. Open this app over http://localhost or HTTPS, not from a file:// URL or plain-HTTP LAN address."
    );
  }
}

export function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomBytes(length) {
  assertSecureContext();
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function generateVerifier() {
  return base64UrlEncode(randomBytes(48));
}

export function generateState() {
  return base64UrlEncode(randomBytes(32));
}

export function generateNonce() {
  return base64UrlEncode(randomBytes(32));
}

export async function sha256Base64Url(value) {
  assertSecureContext();
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function createPkce() {
  const verifier = generateVerifier();
  const challenge = await sha256Base64Url(verifier);
  const state = generateState();
  const nonce = generateNonce();
  return { verifier, challenge, state, nonce };
}
