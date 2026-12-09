import test from "node:test";
import assert from "node:assert/strict";
import {
  base64UrlEncode,
  createPkce,
  sha256Base64Url
} from "../public/js/pkce.js";

test("S256 matches the RFC 7636 appendix B vector", async () => {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = await sha256Base64Url(verifier);
  assert.equal(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("base64url encoding has no padding and uses URL-safe characters", () => {
  const encoded = base64UrlEncode(new Uint8Array([251, 255, 191]));
  assert.equal(encoded, "-_-_");
  assert.doesNotMatch(encoded, /[+/=]/);
});

test("createPkce produces RFC 7636 compatible values", async () => {
  const pkce = await createPkce();
  assert.match(pkce.verifier, /^[A-Za-z0-9\-._~]{43,128}$/);
  assert.equal(pkce.verifier.length, 64);
  assert.match(pkce.challenge, /^[A-Za-z0-9_-]{43}$/);
  assert.match(pkce.state, /^[A-Za-z0-9_-]{43}$/);
  assert.match(pkce.nonce, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(await sha256Base64Url(pkce.verifier), pkce.challenge);
  assert.notEqual(pkce.state, pkce.nonce);
});

test("createPkce returns fresh values on every call", async () => {
  const first = await createPkce();
  const second = await createPkce();
  assert.notEqual(first.verifier, second.verifier);
  assert.notEqual(first.state, second.state);
  assert.notEqual(first.nonce, second.nonce);
});
