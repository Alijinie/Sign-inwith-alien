import { ApiError } from "./api.js";
import { STATIC_CONFIG } from "./static-config.js";
import { verifyIdToken } from "./verify-client.js";

const DEFAULT_TIMEOUT_MS = 20000;
const DEFAULT_JWKS_TTL_MS = 60 * 60 * 1000;

function networkMessage(error) {
  if (error?.name === "TimeoutError") return "The request timed out";
  return error?.message || "Network request failed";
}

export function createStaticApi({
  config = STATIC_CONFIG,
  fetchImpl = fetch,
  now = () => Date.now(),
  timeoutMs = DEFAULT_TIMEOUT_MS,
  jwksTtlMs = DEFAULT_JWKS_TTL_MS,
  cryptoImpl = globalThis.crypto
} = {}) {
  let cachedJwks = null;
  let cacheExpiresAt = 0;
  let inflightJwks = null;

  async function requestJson(url, options, { label, fallbackCode }) {
    let response;
    try {
      response = await fetchImpl(url, {
        ...options,
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          Accept: "application/json",
          ...options.headers
        }
      });
    } catch (error) {
      throw new ApiError(0, "network_error", `${label} request failed: ${networkMessage(error)}`);
    }

    const text = await response.text();
    let data = null;
    if (text.length > 0) {
      try {
        data = JSON.parse(text);
      } catch {
        if (response.ok) {
          throw new ApiError(502, "invalid_response", `${label} returned invalid JSON`);
        }
      }
    }

    if (!response.ok) {
      throw new ApiError(
        response.status,
        typeof data?.error === "string" ? data.error : fallbackCode,
        typeof data?.error_description === "string"
          ? data.error_description
          : typeof data?.error === "string"
            ? data.error
            : `${label} request failed with HTTP ${response.status}`
      );
    }

    return data;
  }

  async function getJwks(force = false) {
    if (!force && cachedJwks && now() < cacheExpiresAt) {
      return cachedJwks;
    }
    if (inflightJwks) return inflightJwks;

    inflightJwks = (async () => {
      const jwks = await requestJson(
        config.endpoints.jwks,
        { method: "GET", headers: { Accept: "application/json" } },
        { label: "JWKS", fallbackCode: "jwks_failed" }
      );
      if (!jwks || !Array.isArray(jwks.keys)) {
        throw new ApiError(502, "invalid_jwks", "JWKS response does not contain a keys array");
      }
      cachedJwks = jwks;
      cacheExpiresAt = now() + jwksTtlMs;
      return jwks;
    })().finally(() => {
      inflightJwks = null;
    });

    return inflightJwks;
  }

  async function exchange({ code, codeVerifier, providerAddress, redirectUri }) {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: providerAddress,
      code_verifier: codeVerifier
    });
    if (redirectUri) body.set("redirect_uri", redirectUri);

    const data = await requestJson(
      config.endpoints.token,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString()
      },
      { label: "Token", fallbackCode: "token_exchange_failed" }
    );

    if (!data || typeof data !== "object") {
      throw new ApiError(502, "invalid_response", "Token endpoint returned an empty response");
    }
    if (typeof data.access_token !== "string" || data.access_token.length === 0) {
      throw new ApiError(502, "invalid_response", "Token response is missing access_token");
    }
    if (data.token_type !== undefined && String(data.token_type).toLowerCase() !== "bearer") {
      throw new ApiError(
        502,
        "unsupported_token_type",
        `Unexpected token_type: ${String(data.token_type)}. DPoP is not supported by this app.`
      );
    }
    return data;
  }

  async function verify({ idToken, providerAddress, nonce }) {
    let jwks = await getJwks();
    let result = await verifyIdToken({
      token: idToken,
      jwks,
      expectedIssuer: config.issuer,
      expectedAudience: providerAddress,
      expectedNonce: nonce,
      cryptoImpl
    });

    const keyWasMissing = result.checks.some(
      (check) => check.id === "key" && check.status === "fail"
    );
    if (keyWasMissing) {
      try {
        jwks = await getJwks(true);
        result = await verifyIdToken({
          token: idToken,
          jwks,
          expectedIssuer: config.issuer,
          expectedAudience: providerAddress,
          expectedNonce: nonce,
          cryptoImpl
        });
      } catch {
        cachedJwks = null;
        cacheExpiresAt = 0;
      }
    }

    return {
      ...result,
      issuer: config.issuer,
      expectedAudience: providerAddress
    };
  }

  async function userinfo({ accessToken, providerAddress }) {
    const data = await requestJson(
      config.endpoints.userinfo,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${accessToken}`
        }
      },
      { label: "UserInfo", fallbackCode: "userinfo_failed" }
    );

    if (!data || typeof data.sub !== "string" || data.sub.length === 0) {
      throw new ApiError(502, "invalid_response", "UserInfo response is missing sub");
    }
    return {
      sub: data.sub,
      aud: data.aud ?? null,
      providerAddress
    };
  }

  return { config, exchange, verify, userinfo };
}
