import assert from "node:assert/strict";
import { generateKeyPairSync, sign, webcrypto } from "node:crypto";
import test from "node:test";

import { base64UrlToBytes, parseJwt, verifyIdToken } from "../public/js/verify-client.js";

const ISSUER = "https://sso.alien-api.com";
const PROVIDER = "000000010400000000000f83df01dea4";
const NONCE = "nonce-value";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signingJwk = publicKey.export({ format: "jwk" });
signingJwk.kid = "test-key";
signingJwk.alg = "RS256";
signingJwk.use = "sig";
const jwks = { keys: [signingJwk] };

function encodeJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function makeToken({
  header = { alg: "RS256", typ: "JWT", kid: "test-key" },
  payload = {},
  signToken = true
} = {}) {
  const now = Math.floor(Date.now() / 1000);
  const headerB64 = encodeJson(header);
  const payloadB64 = encodeJson({
    iss: ISSUER,
    sub: "session-address",
    aud: PROVIDER,
    nonce: NONCE,
    iat: now,
    exp: now + 3600,
    ...payload
  });
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = signToken
    ? sign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url")
    : "c2ln";
  return `${signingInput}.${signature}`;
}

function verify(token, overrides = {}) {
  return verifyIdToken({
    token,
    jwks,
    expectedIssuer: ISSUER,
    expectedAudience: PROVIDER,
    expectedNonce: NONCE,
    cryptoImpl: webcrypto,
    ...overrides
  });
}

test("browser verifier accepts a correctly signed ID token", async () => {
  const result = await verify(makeToken());
  assert.equal(result.valid, true);
  assert.equal(result.payload.sub, "session-address");
  assert.equal(result.checks.find((check) => check.id === "signature").status, "pass");
});

test("browser verifier rejects a tampered payload", async () => {
  const token = makeToken();
  const [header, payload, signature] = token.split(".");
  const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  decoded.sub = "attacker";
  const tampered = `${header}.${encodeJson(decoded)}.${signature}`;
  const result = await verify(tampered);
  assert.equal(result.valid, false);
  assert.equal(result.checks.find((check) => check.id === "signature").status, "fail");
});

test("browser verifier rejects a wrong issuer and audience", async () => {
  const result = await verify(makeToken({ payload: { iss: "https://evil.example", aud: "other" } }));
  assert.equal(result.valid, false);
  assert.equal(result.checks.find((check) => check.id === "issuer").status, "fail");
  assert.equal(result.checks.find((check) => check.id === "audience").status, "fail");
});

test("browser verifier rejects a wrong nonce", async () => {
  const result = await verify(makeToken({ payload: { nonce: "wrong" } }));
  assert.equal(result.valid, false);
  assert.equal(result.checks.find((check) => check.id === "nonce").status, "fail");
});

test("browser verifier rejects alg=none", async () => {
  const token = makeToken({ header: { alg: "none", typ: "JWT" }, signToken: false });
  const result = await verify(token);
  assert.equal(result.valid, false);
  assert.equal(result.checks.find((check) => check.id === "algorithm").status, "fail");
});

test("browser verifier reports malformed tokens without throwing", async () => {
  const result = await verify("not-a-jwt");
  assert.equal(result.valid, false);
  assert.equal(result.checks[0].id, "structure");
});

test("base64url helpers reject padded and non-canonical values", () => {
  assert.equal(base64UrlToBytes("eyJhbGciOiJSUzI1NiJ9").length > 0, true);
  assert.throws(() => base64UrlToBytes("abcd="), /Invalid base64url/);
  assert.throws(() => parseJwt("a.b"), /three segments/);
});
