import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { validateEndpointUrl } from "./url.mjs";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

export function base64UrlToBytes(value) {
  if (typeof value !== "string" || value.length === 0 || !BASE64URL_PATTERN.test(value)) {
    throw new Error("Invalid base64url value");
  }
  const remainder = value.length % 4;
  if (remainder === 1) throw new Error("Invalid base64url length");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - remainder) % 4);
  const bytes = Buffer.from(base64, "base64");
  if (bytes.toString("base64url") !== value) {
    throw new Error("Non-canonical base64url value");
  }
  return bytes;
}

export function parseJwt(token) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("JWT must contain exactly three segments");

  const headerBytes = base64UrlToBytes(parts[0]);
  const payloadBytes = base64UrlToBytes(parts[1]);
  const signature = base64UrlToBytes(parts[2]);

  let header;
  let payload;
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes));
  } catch {
    throw new Error("JWT header is not valid JSON");
  }
  try {
    payload = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    throw new Error("JWT payload is not valid JSON");
  }
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new Error("JWT header must be a JSON object");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("JWT payload must be a JSON object");
  }

  return {
    header,
    payload,
    signature,
    signingInput: Buffer.from(`${parts[0]}.${parts[1]}`, "utf8")
  };
}

function selectJwk(jwks, kid, alg) {
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const candidates = keys.filter((key) => {
    if (!key || typeof key !== "object") return false;
    if (key.kty !== "RSA") return false;
    if (key.use !== undefined && key.use !== "sig") return false;
    if (key.alg !== undefined && key.alg !== alg) return false;
    return true;
  });

  if (typeof kid === "string" && kid.length > 0) {
    return candidates.find((key) => key.kid === kid) ?? null;
  }
  return candidates.length === 1 ? candidates[0] : null;
}

function numericDate(value) {
  return typeof value === "number" && Number.isFinite(value);
}

function formatDate(seconds) {
  return new Date(seconds * 1000).toISOString();
}

function claimAudience(payload) {
  if (Array.isArray(payload.aud)) return payload.aud;
  if (payload.aud === undefined) return [];
  return [payload.aud];
}

export function verifyIdToken({
  token,
  jwks,
  expectedIssuer,
  expectedAudience,
  expectedNonce,
  trustedAudiences,
  clockSkewSec = 30,
  now = Date.now()
}) {
  if (typeof expectedIssuer !== "string" || expectedIssuer.length === 0) {
    throw new TypeError("expectedIssuer is required");
  }
  if (typeof expectedAudience !== "string" || expectedAudience.length === 0) {
    throw new TypeError("expectedAudience is required");
  }

  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail });
  const nowSec = Math.floor(now / 1000);
  const skew = Math.max(0, Number(clockSkewSec) || 0);
  const audienceTrust = Array.isArray(trustedAudiences) && trustedAudiences.length > 0
    ? trustedAudiences
    : [expectedAudience];

  let parsed;
  try {
    parsed = parseJwt(token);
  } catch (error) {
    add("structure", "JWT structure", "fail", error.message);
    return { valid: false, checks, header: null, payload: null, jwk: null, jwksKeys: [] };
  }

  const { header, payload, signature, signingInput } = parsed;

  add(
    "algorithm",
    "Signing algorithm",
    header.alg === "RS256" ? "pass" : "fail",
    header.alg === undefined ? "Missing alg header" : `alg = ${String(header.alg)}`
  );

  const typ = header.typ;
  const typOk =
    typ === undefined ||
    (typeof typ === "string" && ["jwt", "application/jwt"].includes(typ.toLowerCase()));
  add(
    "type",
    "Token type header",
    typOk ? "pass" : "fail",
    typ === undefined ? "typ is absent (allowed)" : `typ = ${String(typ)}`
  );

  const critOk = header.crit === undefined || (Array.isArray(header.crit) && header.crit.length === 0);
  add(
    "crit",
    "Critical header extensions",
    critOk ? "pass" : "fail",
    header.crit === undefined ? "No critical extensions" : "Non-empty crit header is rejected"
  );

  let selectedJwk = null;
  let modulusBits = null;
  if (header.alg === "RS256") {
    selectedJwk = selectJwk(jwks, header.kid, "RS256");
    add(
      "key",
      "JWKS key selection",
      selectedJwk ? "pass" : "fail",
      selectedJwk
        ? `Matched kid ${selectedJwk.kid ?? "(none)"}`
        : `No RSA signing key matched kid ${String(header.kid)}`
    );

    if (selectedJwk) {
      try {
        const modulus = base64UrlToBytes(selectedJwk.n);
        modulusBits = modulus.length * 8;
        add(
          "modulus",
          "RSA key size",
          modulusBits >= 2048 ? "pass" : "fail",
          `${modulusBits}-bit RSA modulus`
        );
      } catch {
        add("modulus", "RSA key size", "fail", "JWK modulus is missing or invalid");
      }

      try {
        const publicKey = createPublicKey({ key: selectedJwk, format: "jwk" });
        const validSignature = cryptoVerify("RSA-SHA256", signingInput, publicKey, signature);
        add(
          "signature",
          "RS256 signature",
          validSignature ? "pass" : "fail",
          validSignature ? "Signature verifies against the JWKS key" : "Signature does not verify"
        );
      } catch (error) {
        add("signature", "RS256 signature", "fail", `Signature verification failed: ${error.message}`);
      }
    } else {
      add("signature", "RS256 signature", "fail", "Signature verification skipped: no matching key");
    }
  } else {
    add("signature", "RS256 signature", "fail", "Signature verification skipped: alg is not RS256");
  }

  const issuerOk = payload.iss === expectedIssuer;
  add(
    "issuer",
    "Issuer",
    issuerOk ? "pass" : "fail",
    `iss = ${String(payload.iss)}`
  );

  const subjectOk = typeof payload.sub === "string" && payload.sub.length > 0;
  add(
    "subject",
    "Subject",
    subjectOk ? "pass" : "fail",
    subjectOk ? `sub = ${payload.sub}` : "sub is missing or empty"
  );

  const audiences = claimAudience(payload);
  const audienceTypesOk =
    audiences.length > 0 && audiences.every((audience) => typeof audience === "string" && audience.length > 0);
  const audienceIncludesExpected = audiences.includes(expectedAudience);
  const audienceTrustOk = audienceTypesOk && audiences.every((audience) => audienceTrust.includes(audience));
  add(
    "audience",
    "Audience",
    audienceTypesOk && audienceIncludesExpected && audienceTrustOk ? "pass" : "fail",
    audiences.length === 0 ? "aud is missing" : `aud = ${audiences.join(", ")}`
  );

  const hasMultipleAudiences = audiences.length > 1;
  const azpOk = hasMultipleAudiences
    ? payload.azp === expectedAudience
    : payload.azp === undefined || payload.azp === expectedAudience;
  add(
    "azp",
    "Authorized party",
    azpOk ? "pass" : "fail",
    payload.azp === undefined
      ? hasMultipleAudiences
        ? "azp is required for multiple audiences"
        : "azp is absent (allowed for a single audience)"
      : `azp = ${String(payload.azp)}`
  );

  const expOk = numericDate(payload.exp) && payload.exp > nowSec - skew;
  add(
    "expiry",
    "Expiration (exp)",
    expOk ? "pass" : "fail",
    numericDate(payload.exp) ? `exp = ${formatDate(payload.exp)}` : "exp is missing or not numeric"
  );

  const nbfOk =
    payload.nbf === undefined || (numericDate(payload.nbf) && payload.nbf <= nowSec + skew);
  add(
    "not-before",
    "Not before (nbf)",
    nbfOk ? "pass" : "fail",
    payload.nbf === undefined
      ? "nbf is absent (allowed)"
      : numericDate(payload.nbf)
        ? `nbf = ${formatDate(payload.nbf)}`
        : "nbf is not numeric"
  );

  const iatOk =
    payload.iat === undefined || (numericDate(payload.iat) && payload.iat <= nowSec + skew);
  add(
    "issued-at",
    "Issued at (iat)",
    iatOk ? "pass" : "fail",
    payload.iat === undefined
      ? "iat is absent (allowed)"
      : numericDate(payload.iat)
        ? `iat = ${formatDate(payload.iat)}`
        : "iat is not numeric"
  );

  const nonceOk =
    expectedNonce === undefined
      ? true
      : typeof payload.nonce === "string" && payload.nonce === expectedNonce;
  add(
    "nonce",
    "Nonce",
    expectedNonce === undefined ? "info" : nonceOk ? "pass" : "fail",
    expectedNonce === undefined
      ? "No nonce was expected"
      : nonceOk
        ? "nonce matches the value generated for this flow"
        : "nonce is missing or does not match"
  );

  const authTimeOk = payload.auth_time === undefined || numericDate(payload.auth_time);
  add(
    "auth-time",
    "Authentication time",
    authTimeOk ? "info" : "fail",
    payload.auth_time === undefined
      ? "auth_time is absent (optional unless max_age was requested)"
      : numericDate(payload.auth_time)
        ? `auth_time = ${formatDate(payload.auth_time)}`
        : "auth_time is not numeric"
  );

  const jwk = selectedJwk
    ? {
        kid: selectedJwk.kid ?? null,
        kty: selectedJwk.kty,
        alg: selectedJwk.alg ?? null,
        use: selectedJwk.use ?? null,
        modulusBits
      }
    : null;

  const jwksKeys = Array.isArray(jwks?.keys)
    ? jwks.keys.map((key) => ({
        kid: key?.kid ?? null,
        kty: key?.kty ?? null,
        alg: key?.alg ?? null,
        use: key?.use ?? null
      }))
    : [];

  return {
    valid: checks.every((check) => check.status !== "fail"),
    checks,
    header,
    payload,
    jwk,
    jwksKeys,
    expectedIssuer,
    expectedAudience
  };
}

export class JwksCache {
  #url;
  #ttlMs;
  #timeoutMs;
  #fetchImpl;
  #now;
  #cached;
  #expiresAt;
  #inflight;

  constructor({ url, ttlMs = 60 * 60 * 1000, timeoutMs = 15000, fetchImpl = fetch, now = () => Date.now() }) {
    this.#url = validateEndpointUrl(url, "jwks_uri");
    this.#ttlMs = ttlMs;
    this.#timeoutMs = timeoutMs;
    this.#fetchImpl = fetchImpl;
    this.#now = now;
    this.#cached = null;
    this.#expiresAt = 0;
    this.#inflight = null;
  }

  get url() {
    return this.#url;
  }

  inject(jwks) {
    if (!jwks || !Array.isArray(jwks.keys)) throw new Error("JWKS must contain a keys array");
    this.#cached = jwks;
    this.#expiresAt = this.#now() + this.#ttlMs;
  }

  clear() {
    this.#cached = null;
    this.#expiresAt = 0;
  }

  async get(force = false) {
    if (!force && this.#cached && this.#now() < this.#expiresAt) {
      return this.#cached;
    }
    if (this.#inflight) return this.#inflight;

    this.#inflight = (async () => {
      let response;
      try {
        response = await this.#fetchImpl(this.#url, {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(this.#timeoutMs)
        });
      } catch (error) {
        throw new Error(`JWKS request failed: ${error.message}`, { cause: error });
      }
      if (!response.ok) {
        throw new Error(`JWKS request failed: HTTP ${response.status}`);
      }
      let jwks;
      try {
        jwks = await response.json();
      } catch (error) {
        throw new Error("JWKS response was not valid JSON", { cause: error });
      }
      if (!jwks || !Array.isArray(jwks.keys)) {
        throw new Error("JWKS response does not contain a keys array");
      }
      this.#cached = jwks;
      this.#expiresAt = this.#now() + this.#ttlMs;
      return jwks;
    })().finally(() => {
      this.#inflight = null;
    });

    return this.#inflight;
  }
}
