import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { parseJwt, verifyIdToken } from "../server/verify.mjs";

const ISSUER = "https://sso.example.test";
const AUDIENCE = "provider-address";
const NONCE = "nonce-value";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk" });
const jwks = {
  keys: [{ ...publicJwk, kid: "test-key", use: "sig", alg: "RS256" }]
};

const now = Date.UTC(2030, 0, 1, 0, 0, 0);
const nowSec = Math.floor(now / 1000);

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function makeToken(payloadOverrides = {}, headerOverrides = {}) {
  const header = { alg: "RS256", typ: "JWT", kid: "test-key", ...headerOverrides };
  const payload = {
    iss: ISSUER,
    sub: "session-address",
    aud: [AUDIENCE],
    exp: nowSec + 3600,
    iat: nowSec,
    auth_time: nowSec,
    nonce: NONCE,
    ...payloadOverrides
  };
  const signingInput = `${encode(header)}.${encode(payload)}`;
  const signature = cryptoSign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

function run(token, overrides = {}) {
  return verifyIdToken({
    token,
    jwks,
    expectedIssuer: ISSUER,
    expectedAudience: AUDIENCE,
    expectedNonce: NONCE,
    clockSkewSec: 30,
    now,
    ...overrides
  });
}

function check(result, id) {
  return result.checks.find((entry) => entry.id === id);
}

test("a correctly signed ID token passes every required check", () => {
  const result = run(makeToken());
  assert.equal(result.valid, true);
  assert.equal(check(result, "signature").status, "pass");
  assert.equal(check(result, "issuer").status, "pass");
  assert.equal(check(result, "audience").status, "pass");
  assert.equal(check(result, "nonce").status, "pass");
  assert.equal(result.jwk.kid, "test-key");
  assert.equal(result.jwk.modulusBits, 2048);
});

test("a tampered payload fails signature verification", () => {
  const token = makeToken();
  const [header, , signature] = token.split(".");
  const tamperedPayload = encode({ sub: "attacker", iss: ISSUER, aud: [AUDIENCE], exp: nowSec + 3600 });
  const result = run(`${header}.${tamperedPayload}.${signature}`);
  assert.equal(result.valid, false);
  assert.equal(check(result, "signature").status, "fail");
});

test("alg=none is rejected", () => {
  const token = makeToken({}, { alg: "none" });
  const result = run(token);
  assert.equal(result.valid, false);
  assert.equal(check(result, "algorithm").status, "fail");
  assert.equal(check(result, "signature").status, "fail");
});

test("a wrong issuer is rejected", () => {
  const result = run(makeToken({ iss: "https://attacker.example" }));
  assert.equal(result.valid, false);
  assert.equal(check(result, "issuer").status, "fail");
});

test("a wrong audience is rejected", () => {
  const result = run(makeToken({ aud: ["another-provider"] }));
  assert.equal(result.valid, false);
  assert.equal(check(result, "audience").status, "fail");
});

test("a wrong nonce is rejected", () => {
  const result = run(makeToken({ nonce: "wrong-nonce" }));
  assert.equal(result.valid, false);
  assert.equal(check(result, "nonce").status, "fail");
});

test("an expired token is rejected", () => {
  const result = run(makeToken({ exp: nowSec - 120, iat: nowSec - 7200 }));
  assert.equal(result.valid, false);
  assert.equal(check(result, "expiry").status, "fail");
});

test("a token from an unknown kid is rejected", () => {
  const result = run(makeToken({}, { kid: "unknown-kid" }));
  assert.equal(result.valid, false);
  assert.equal(check(result, "key").status, "fail");
  assert.equal(check(result, "signature").status, "fail");
});

test("multiple audiences require azp and a trusted audience", () => {
  const withoutAzp = run(makeToken({ aud: [AUDIENCE, ISSUER] }), {
    trustedAudiences: [AUDIENCE, ISSUER]
  });
  assert.equal(withoutAzp.valid, false);
  assert.equal(check(withoutAzp, "azp").status, "fail");

  const withAzp = run(makeToken({ aud: [AUDIENCE, ISSUER], azp: AUDIENCE }), {
    trustedAudiences: [AUDIENCE, ISSUER]
  });
  assert.equal(withAzp.valid, true);
  assert.equal(check(withAzp, "azp").status, "pass");
});

test("a malformed token returns failure checks instead of throwing", () => {
  const result = run("not-a-jwt");
  assert.equal(result.valid, false);
  assert.equal(result.header, null);
  assert.equal(check(result, "structure").status, "fail");
});

test("parseJwt rejects non-canonical base64url segments", () => {
  assert.throws(() => parseJwt("a=b.c.d"), /Invalid base64url/);
  assert.throws(() => parseJwt("a.b"), /three segments/);
});
