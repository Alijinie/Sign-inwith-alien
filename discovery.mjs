import { validateEndpointUrl } from "./url.mjs";

function fallbackDocument(ssoBaseUrl) {
  return {
    issuer: ssoBaseUrl,
    authorization_endpoint: `${ssoBaseUrl}/oauth/authorize`,
    token_endpoint: `${ssoBaseUrl}/oauth/token`,
    userinfo_endpoint: `${ssoBaseUrl}/oauth/userinfo`,
    jwks_uri: `${ssoBaseUrl}/oauth/jwks`
  };
}

function normalizeDocument(document, ssoBaseUrl) {
  if (!document || typeof document !== "object") {
    throw new Error("Discovery response is not a JSON object");
  }
  const issuer = validateEndpointUrl(document.issuer, "issuer").replace(/\/+$/, "");
  if (issuer !== ssoBaseUrl) {
    throw new Error(`Discovery issuer ${issuer} does not match configured SSO_BASE_URL ${ssoBaseUrl}`);
  }
  return {
    ...document,
    issuer,
    authorization_endpoint: validateEndpointUrl(document.authorization_endpoint, "authorization_endpoint"),
    token_endpoint: validateEndpointUrl(document.token_endpoint, "token_endpoint"),
    userinfo_endpoint: validateEndpointUrl(document.userinfo_endpoint, "userinfo_endpoint"),
    jwks_uri: validateEndpointUrl(document.jwks_uri, "jwks_uri")
  };
}

export class DiscoveryCache {
  #ssoBaseUrl;
  #ttlMs;
  #timeoutMs;
  #fetchImpl;
  #now;
  #cached;
  #expiresAt;
  #inflight;

  constructor({ ssoBaseUrl, ttlMs = 60 * 60 * 1000, timeoutMs = 15000, fetchImpl = fetch, now = () => Date.now() }) {
    this.#ssoBaseUrl = ssoBaseUrl;
    this.#ttlMs = ttlMs;
    this.#timeoutMs = timeoutMs;
    this.#fetchImpl = fetchImpl;
    this.#now = now;
    this.#cached = null;
    this.#expiresAt = 0;
    this.#inflight = null;
  }

  get ssoBaseUrl() {
    return this.#ssoBaseUrl;
  }

  inject(document) {
    this.#cached = normalizeDocument(document, this.#ssoBaseUrl);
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
      const discoveryUrl = `${this.#ssoBaseUrl}/.well-known/openid-configuration`;
      let response;
      try {
        response = await this.#fetchImpl(discoveryUrl, {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(this.#timeoutMs)
        });
      } catch (error) {
        throw new Error(`Discovery request failed: ${error.message}`, { cause: error });
      }
      if (!response.ok) {
        throw new Error(`Discovery request failed: HTTP ${response.status}`);
      }
      let document;
      try {
        document = await response.json();
      } catch (error) {
        throw new Error("Discovery response was not valid JSON", { cause: error });
      }
      const normalized = normalizeDocument(document, this.#ssoBaseUrl);
      this.#cached = normalized;
      this.#expiresAt = this.#now() + this.#ttlMs;
      return normalized;
    })().finally(() => {
      this.#inflight = null;
    });

    return this.#inflight;
  }

  async resolve() {
    try {
      return { ok: true, doc: await this.get(), error: undefined };
    } catch (error) {
      return { ok: false, doc: fallbackDocument(this.#ssoBaseUrl), error: error.message };
    }
  }
}
