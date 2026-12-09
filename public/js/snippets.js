export const CODE_SNIPPETS = {
  frontend: `// Frontend: PKCE -> QR -> poll -> server exchange

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}

const verifier = base64url(crypto.getRandomValues(new Uint8Array(48)));
const challenge = base64url(
  await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))
);
const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));

sessionStorage.setItem("alien_verifier", verifier);
sessionStorage.setItem("alien_state", state);
sessionStorage.setItem("alien_nonce", nonce);

const params = new URLSearchParams({
  response_type: "code",
  response_mode: "json",
  client_id: PROVIDER_ADDRESS,
  scope: "openid",
  code_challenge: challenge,
  code_challenge_method: "S256",
  state,
  nonce
});

const authorizeRes = await fetch(
  SSO_BASE_URL + "/oauth/authorize?" + params.toString()
);
const { deep_link, polling_code, expired_at } = await authorizeRes.json();
renderQRCode(deep_link);

async function poll() {
  const res = await fetch(SSO_BASE_URL + "/oauth/poll", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ polling_code })
  });
  const data = await res.json();
  if (data.status === "pending") return setTimeout(poll, 3000);
  if (data.status !== "authorized") throw new Error(data.status);
  if (data.state !== state) throw new Error("state mismatch");
  if (data.iss && data.iss !== SSO_BASE_URL) throw new Error("issuer mismatch");

  const exchangeRes = await fetch("/api/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      code: data.authorization_code,
      codeVerifier: verifier,
      providerAddress: PROVIDER_ADDRESS
    })
  });
  const tokens = await exchangeRes.json();

  const verifyRes = await fetch("/api/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      idToken: tokens.id_token,
      providerAddress: PROVIDER_ADDRESS,
      nonce
    })
  });
  return verifyRes.json();
}

poll();`,
  backend: `// Backend: token exchange + strict ID token verification
// The code + verifier arrive from the browser.

const form = new URLSearchParams({
  grant_type: "authorization_code",
  code,
  client_id: providerAddress,
  code_verifier: codeVerifier
});

const tokenRes = await fetch(SSO_BASE_URL + "/oauth/token", {
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: form.toString()
});
const tokens = await tokenRes.json();
if (!tokenRes.ok) throw new Error(tokens.error_description);

const discovery = await (await fetch(
  SSO_BASE_URL + "/.well-known/openid-configuration"
)).json();

const jwks = await (await fetch(discovery.jwks_uri)).json();

const result = verifyIdToken({
  token: tokens.id_token,
  jwks,
  expectedIssuer: discovery.issuer,
  expectedAudience: providerAddress,
  expectedNonce: nonce
});

if (!result.valid) throw new Error("ID token verification failed");
// result.payload.sub is the user/session ID

// The verifier must check:
// alg=RS256, kid -> JWKS, RSA >= 2048 bits, signature,
// iss, aud/azp, exp/nbf/iat, sub, and nonce.`,
  sdk: `// Official SDK: the same flow with fewer lines
// npm install @alien-id/sso

import { AlienSsoClient, verifyIdToken, JwksCache } from "@alien-id/sso";

const client = new AlienSsoClient({
  ssoBaseUrl: "https://sso.alien-api.com",
  providerAddress: PROVIDER_ADDRESS
});

const { deep_link, polling_code } = await client.generateDeeplink();
renderQRCode(deep_link);

const { status, authorization_code, state, iss } =
  await client.pollAuth(polling_code);
if (status !== "authorized") throw new Error(status);

const tokens = await client.exchangeToken(authorization_code);
const userInfo = await client.verifyAuth();
console.log("Signed in as", userInfo?.sub);

// Server-side verification without the client instance:
const jwks = new JwksCache("https://sso.alien-api.com/oauth/jwks");
const verified = await verifyIdToken(tokens.id_token, {
  jwks: await jwks.get(),
  expectedIssuer: "https://sso.alien-api.com",
  expectedAudience: PROVIDER_ADDRESS,
  expectedNonce: nonce
});
if (!verified) throw new Error("Invalid ID token");`,
  jose: `// Production-style verification with jose
// npm install jose

import { createRemoteJWKSet, jwtVerify } from "jose";

const JWKS = createRemoteJWKSet(
  new URL("https://sso.alien-api.com/oauth/jwks")
);

export async function verifyAlienIdToken(idToken, expectedNonce) {
  const { payload } = await jwtVerify(idToken, JWKS, {
    issuer: "https://sso.alien-api.com",
    audience: PROVIDER_ADDRESS
  });

  if (payload.nonce !== expectedNonce) {
    throw new Error("nonce mismatch");
  }

  // payload.sub is the session address. Use it as your user ID.
  return payload;
}`
};
