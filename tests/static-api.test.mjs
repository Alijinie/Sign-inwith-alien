import assert from "node:assert/strict";
import { generateKeyPairSync, sign, webcrypto } from "node:crypto";
import test from "node:test";

import { ApiError } from "../public/js/api.js";
import { createStaticApi } from "../public/js/static-api.js";
import { STATIC_CONFIG } from "../public/js/static-config.js";

const PROVIDER = "000000010400000000000f83df01dea4";
const NONCE = "nonce-value";

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signingJwk = publicKey.export({ format: "jwk" });
signingJwk.kid = "test-key";
signingJwk.alg = "RS256";
signingJwk.use = "sig";
const jwks = { keys: [signingJwk] };

function encodeJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function makeIdToken() {
  const now = Math.floor(Date.now() / 1000);
  const header = encodeJson({ alg: "RS256", typ: "JWT", kid: "test-key" });
  const payload = encodeJson({
    iss: STATIC_CONFIG.issuer,
    sub: "session-address",
    aud: PROVIDER,
    nonce: NONCE,
    iat: now,
    exp: now + 3600
  });
  const signingInput = `${header}.${payload}`;
  const signature = sign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

test("static API exchanges the code with the live token endpoint format", async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return jsonResponse({ access_token: "access", id_token: "id", token_type: "Bearer" });
  };
  const api = createStaticApi({ fetchImpl, timeoutMs: 1000 });
  const tokens = await api.exchange({
    code: "authorization-code",
    codeVerifier: "verifier",
    providerAddress: PROVIDER
  });

  assert.equal(tokens.access_token, "access");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, STATIC_CONFIG.endpoints.token);
  assert.equal(calls[0].options.method, "POST");
  const body = new URLSearchParams(calls[0].options.body);
  assert.equal(body.get("grant_type"), "authorization_code");
  assert.equal(body.get("code"), "authorization-code");
  assert.equal(body.get("client_id"), PROVIDER);
  assert.equal(body.get("code_verifier"), "verifier");
});

test("static API passes through token endpoint errors", async () => {
  const fetchImpl = async () =>
    jsonResponse(
      { error: "invalid_grant", error_description: "Invalid authorization code" },
      400
    );
  const api = createStaticApi({ fetchImpl, timeoutMs: 1000 });

  await assert.rejects(
    () =>
      api.exchange({
        code: "bad",
        codeVerifier: "verifier",
        providerAddress: PROVIDER
      }),
    (error) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.status, 400);
      assert.equal(error.code, "invalid_grant");
      return true;
    }
  );
});

test("static API calls UserInfo with the bearer token", async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return jsonResponse({ sub: "session-address", aud: PROVIDER });
  };
  const api = createStaticApi({ fetchImpl, timeoutMs: 1000 });
  const result = await api.userinfo({
    accessToken: "access-token",
    providerAddress: PROVIDER
  });

  assert.deepEqual(result, {
    sub: "session-address",
    aud: PROVIDER,
    providerAddress: PROVIDER
  });
  assert.equal(calls[0].url, STATIC_CONFIG.endpoints.userinfo);
  assert.equal(calls[0].options.headers.Authorization, "Bearer access-token");
});

test("static API verifies the ID token against fetched JWKS", async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    return jsonResponse(jwks);
  };
  const api = createStaticApi({ fetchImpl, timeoutMs: 1000, cryptoImpl: webcrypto });
  const result = await api.verify({
    idToken: makeIdToken(),
    providerAddress: PROVIDER,
    nonce: NONCE
  });

  assert.equal(result.valid, true);
  assert.equal(result.issuer, STATIC_CONFIG.issuer);
  assert.equal(result.expectedAudience, PROVIDER);
  assert.deepEqual(calls, [STATIC_CONFIG.endpoints.jwks]);
});

test("static API refreshes JWKS once when the key id is unknown", async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return calls === 1 ? jsonResponse({ keys: [] }) : jsonResponse(jwks);
  };
  const api = createStaticApi({ fetchImpl, timeoutMs: 1000, cryptoImpl: webcrypto });
  const result = await api.verify({
    idToken: makeIdToken(),
    providerAddress: PROVIDER,
    nonce: NONCE
  });

  assert.equal(result.valid, true);
  assert.equal(calls, 2);
});
