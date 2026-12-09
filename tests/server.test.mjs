import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { loadConfig } from "../server/config.mjs";
import { createApp } from "../server/app.mjs";
import { resolveStaticPath } from "../server/http.mjs";

const PROVIDER = "provider-address";
const NONCE = "test-nonce";
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk" });
let mockServer;
let appServer;
let appBaseUrl;
let mockOrigin;
let idToken;

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function makeToken(issuer) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT", kid: "test-key" };
  const payload = {
    iss: issuer,
    sub: "session-address",
    aud: [PROVIDER],
    exp: nowSec + 3600,
    iat: nowSec,
    auth_time: nowSec,
    nonce: NONCE
  };
  const signingInput = `${encode(header)}.${encode(payload)}`;
  const signature = cryptoSign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve(server.address().port);
    });
  });
}

function close(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

before(async () => {
  mockServer = createHttpServer((req, res) => {
    const origin = `http://${req.headers.host}`;
    if (req.url === "/.well-known/openid-configuration") {
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          issuer: origin,
          authorization_endpoint: `${origin}/oauth/authorize`,
          token_endpoint: `${origin}/oauth/token`,
          userinfo_endpoint: `${origin}/oauth/userinfo`,
          jwks_uri: `${origin}/oauth/jwks`
        })
      );
      return;
    }
    if (req.url === "/oauth/jwks") {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ keys: [{ ...publicJwk, kid: "test-key", use: "sig", alg: "RS256" }] }));
      return;
    }
    if (req.url === "/oauth/token") {
      res.setHeader("Content-Type", "application/json");
      res.setHeader("Cache-Control", "no-store");
      res.end(
        JSON.stringify({
          access_token: "access-token",
          id_token: idToken,
          refresh_token: "refresh-token",
          token_type: "Bearer",
          expires_in: 900
        })
      );
      return;
    }
    if (req.url === "/oauth/userinfo") {
      if (req.headers.authorization !== "Bearer access-token") {
        res.statusCode = 401;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "invalid_token" }));
        return;
      }
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ sub: "session-address", aud: PROVIDER }));
      return;
    }
    res.statusCode = 404;
    res.end("not found");
  });

  const mockPort = await listen(mockServer);
  mockOrigin = `http://127.0.0.1:${mockPort}`;
  idToken = makeToken(mockOrigin);

  const config = loadConfig({
    PORT: "0",
    HOST: "127.0.0.1",
    SSO_BASE_URL: mockOrigin
  });
  const app = createApp({ config });
  appServer = app.server;
  const appPort = await listen(appServer);
  appBaseUrl = `http://127.0.0.1:${appPort}`;
});

after(async () => {
  if (appServer) await close(appServer);
  if (mockServer) await close(mockServer);
});

async function api(pathname, options = {}) {
  const response = await fetch(`${appBaseUrl}${pathname}`, options);
  const text = await response.text();
  let body = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { response, body };
}

function post(pathname, body, headers = {}) {
  return api(pathname, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
}

test("GET /api/config returns discovery and the demo provider", async () => {
  const { response, body } = await api("/api/config");
  assert.equal(response.status, 200);
  assert.equal(body.discoveryOk, true);
  assert.equal(body.issuer, mockOrigin);
  assert.equal(body.demoProviderAddress, "000000010400000000000f83df01dea4");
  assert.equal(body.endpoints.token, `${mockOrigin}/oauth/token`);
});

test("the app shell is served with strict security headers", async () => {
  const response = await fetch(`${appBaseUrl}/`);
  const html = await response.text();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /text\/html/);
  assert.match(response.headers.get("content-security-policy"), /script-src 'self'/);
  assert.match(response.headers.get("content-security-policy"), new RegExp(`connect-src 'self' ${mockOrigin}`));
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.match(html, /Create Provider/);
});

test("POST /api/exchange forwards the code and PKCE verifier", async () => {
  const { response, body } = await post("/api/exchange", {
    code: "authorization-code",
    codeVerifier: "a".repeat(64),
    providerAddress: PROVIDER
  });
  assert.equal(response.status, 200);
  assert.equal(body.access_token, "access-token");
  assert.equal(body.token_type, "Bearer");
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("POST /api/exchange rejects an invalid verifier", async () => {
  const { response, body } = await post("/api/exchange", {
    code: "authorization-code",
    codeVerifier: "short",
    providerAddress: PROVIDER
  });
  assert.equal(response.status, 400);
  assert.equal(body.error, "invalid_code_verifier");
});

test("POST /api/verify validates the ID token signature and claims", async () => {
  const { response, body } = await post("/api/verify", {
    idToken,
    providerAddress: PROVIDER,
    nonce: NONCE
  });
  assert.equal(response.status, 200);
  assert.equal(body.valid, true);
  assert.equal(body.payload.sub, "session-address");
  assert.equal(body.checks.find((check) => check.id === "signature").status, "pass");
});

test("POST /api/verify reports a tampered token as invalid", async () => {
  const [header, , signature] = idToken.split(".");
  const tamperedPayload = encode({ sub: "attacker", iss: mockOrigin, aud: [PROVIDER] });
  const { response, body } = await post("/api/verify", {
    idToken: `${header}.${tamperedPayload}.${signature}`,
    providerAddress: PROVIDER,
    nonce: NONCE
  });
  assert.equal(response.status, 200);
  assert.equal(body.valid, false);
  assert.equal(body.checks.find((check) => check.id === "signature").status, "fail");
});

test("POST /api/userinfo proxies the access token to the SSO userinfo endpoint", async () => {
  const { response, body } = await post("/api/userinfo", {
    accessToken: "access-token",
    providerAddress: PROVIDER
  });
  assert.equal(response.status, 200);
  assert.equal(body.sub, "session-address");
  assert.equal(body.aud, PROVIDER);
});

test("cross-origin API requests are rejected", async () => {
  const { response, body } = await api("/api/config", {
    headers: { Origin: "https://attacker.example" }
  });
  assert.equal(response.status, 403);
  assert.equal(body.error, "forbidden_origin");
});

test("API input errors are explicit", async () => {
  const wrongType = await api("/api/exchange", {
    method: "POST",
    headers: { "Content-Type": "text/plain" },
    body: "{}"
  });
  assert.equal(wrongType.response.status, 415);

  const invalidJson = await api("/api/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{"
  });
  assert.equal(invalidJson.response.status, 400);
  assert.equal(invalidJson.body.error, "invalid_json");

  const wrongMethod = await api("/api/config", { method: "POST" });
  assert.equal(wrongMethod.response.status, 405);

  const missing = await api("/api/unknown");
  assert.equal(missing.response.status, 404);
});

test("static path traversal is blocked", () => {
  assert.throws(() => resolveStaticPath("/app/public", "/../../etc/passwd"), /Not found|Invalid/);
});
