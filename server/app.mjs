import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { loadConfig, isProviderAllowed } from "./config.mjs";
import { DiscoveryCache } from "./discovery.mjs";
import { AlienClient } from "./token.mjs";
import { JwksCache, verifyIdToken } from "./verify.mjs";
import {
  HttpError,
  applySecurityHeaders,
  isSameOrigin,
  readJsonBody,
  sendJson,
  serveStatic
} from "./http.mjs";

const DEFAULT_PUBLIC_DIR = fileURLToPath(new URL("../public", import.meta.url));

function buildCsp(ssoBaseUrl) {
  const ssoOrigin = new URL(ssoBaseUrl).origin;
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${ssoOrigin}`,
    "font-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'"
  ].join("; ");
}

function requireString(value, name, maxLength) {
  if (typeof value !== "string" || value.length === 0) {
    throw new HttpError(400, "invalid_request", `${name} is required`);
  }
  if (value.length > maxLength) {
    throw new HttpError(400, "invalid_request", `${name} is too long`);
  }
  return value;
}

function requireProviderAddress(value) {
  const provider = requireString(value, "providerAddress", 128);
  if (!/^[\x21-\x7E]+$/.test(provider)) {
    throw new HttpError(400, "invalid_request", "providerAddress must contain printable ASCII only");
  }
  return provider;
}

function requireCodeVerifier(value) {
  const verifier = requireString(value, "codeVerifier", 128);
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) {
    throw new HttpError(
      400,
      "invalid_code_verifier",
      "codeVerifier must be 43-128 characters from [A-Za-z0-9-._~]"
    );
  }
  return verifier;
}

export function createApp(options = {}) {
  const config = options.config ?? loadConfig();
  const fetchImpl = options.fetchImpl ?? fetch;
  const publicDir = options.publicDir ?? DEFAULT_PUBLIC_DIR;
  const csp = buildCsp(config.ssoBaseUrl);
  const discovery = new DiscoveryCache({
    ssoBaseUrl: config.ssoBaseUrl,
    ttlMs: config.discoveryTtlMs,
    timeoutMs: config.upstreamTimeoutMs,
    fetchImpl
  });
  const alien = new AlienClient({ config, discovery, fetchImpl });
  const jwksCaches = new Map();

  function getJwksCache(url) {
    let cache = jwksCaches.get(url);
    if (!cache) {
      cache = new JwksCache({
        url,
        ttlMs: config.jwksTtlMs,
        timeoutMs: config.upstreamTimeoutMs,
        fetchImpl
      });
      jwksCaches.set(url, cache);
    }
    return cache;
  }

  async function handleApi(req, res, pathname) {
    if (pathname === "/api/health" && req.method === "GET") {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (pathname === "/api/config" && req.method === "GET") {
      const { ok, doc, error } = await discovery.resolve();
      sendJson(res, 200, {
        ssoBaseUrl: config.ssoBaseUrl,
        issuer: doc.issuer,
        endpoints: {
          authorization: doc.authorization_endpoint,
          token: doc.token_endpoint,
          userinfo: doc.userinfo_endpoint,
          jwks: doc.jwks_uri,
          discovery: `${config.ssoBaseUrl}/.well-known/openid-configuration`
        },
        demoProviderAddress: config.demoProviderAddress,
        discoveryOk: ok,
        discoveryError: ok ? null : error,
        providerRestricted: config.allowedProviderAddresses.length > 0
      });
      return;
    }

    if (pathname === "/api/exchange" && req.method === "POST") {
      const body = await readJsonBody(req, config.requestBodyLimit);
      const code = requireString(body.code, "code", 8192);
      const codeVerifier = requireCodeVerifier(body.codeVerifier);
      const providerAddress = requireProviderAddress(body.providerAddress);
      if (!isProviderAllowed(config, providerAddress)) {
        throw new HttpError(403, "provider_not_allowed", "This provider address is not allowed by server policy");
      }
      const tokens = await alien.exchange({ code, codeVerifier, providerAddress });
      sendJson(res, 200, tokens);
      return;
    }

    if (pathname === "/api/verify" && req.method === "POST") {
      const body = await readJsonBody(req, config.requestBodyLimit);
      const idToken = requireString(body.idToken, "idToken", 200000);
      const providerAddress = requireProviderAddress(body.providerAddress);
      const nonce = requireString(body.nonce, "nonce", 1024);
      if (!isProviderAllowed(config, providerAddress)) {
        throw new HttpError(403, "provider_not_allowed", "This provider address is not allowed by server policy");
      }

      const { doc } = await discovery.resolve();
      const jwksCache = getJwksCache(doc.jwks_uri);
      let jwks = await jwksCache.get();
      let result = verifyIdToken({
        token: idToken,
        jwks,
        expectedIssuer: doc.issuer,
        expectedAudience: providerAddress,
        expectedNonce: nonce,
        clockSkewSec: config.clockSkewSec
      });

      const keyWasMissing = result.checks.some((check) => check.id === "key" && check.status === "fail");
      if (keyWasMissing) {
        try {
          jwks = await jwksCache.get(true);
          result = verifyIdToken({
            token: idToken,
            jwks,
            expectedIssuer: doc.issuer,
            expectedAudience: providerAddress,
            expectedNonce: nonce,
            clockSkewSec: config.clockSkewSec
          });
        } catch {
          jwksCache.clear();
        }
      }

      sendJson(res, 200, {
        ...result,
        issuer: doc.issuer,
        expectedAudience: providerAddress
      });
      return;
    }

    if (pathname === "/api/userinfo" && req.method === "POST") {
      const body = await readJsonBody(req, config.requestBodyLimit);
      const accessToken = requireString(body.accessToken, "accessToken", 200000);
      const providerAddress = requireProviderAddress(body.providerAddress);
      if (!isProviderAllowed(config, providerAddress)) {
        throw new HttpError(403, "provider_not_allowed", "This provider address is not allowed by server policy");
      }
      const userinfo = await alien.userinfo({ accessToken });
      sendJson(res, 200, {
        sub: userinfo.sub,
        aud: userinfo.aud ?? null,
        providerAddress
      });
      return;
    }

    if (
      ["/api/health", "/api/config", "/api/exchange", "/api/verify", "/api/userinfo"].includes(pathname)
    ) {
      throw new HttpError(405, "method_not_allowed", "Method not allowed for this endpoint");
    }

    throw new HttpError(404, "not_found", "API endpoint not found");
  }

  async function handleRequest(req, res) {
    applySecurityHeaders(res, csp);
    const url = new URL(req.url ?? "/", "http://localhost");
    const pathname = url.pathname;
    const normalizedPathname = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;

    if (normalizedPathname === "/api" || normalizedPathname.startsWith("/api/")) {
      if (!isSameOrigin(req)) {
        throw new HttpError(403, "forbidden_origin", "Cross-origin API requests are not allowed");
      }
      await handleApi(req, res, normalizedPathname);
      return;
    }

    await serveStatic(req, res, publicDir, pathname);
  }

  const server = createServer((req, res) => {
    handleRequest(req, res).catch((error) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (error instanceof HttpError) {
        sendJson(res, error.status, {
          error: error.code,
          error_description: error.message
        });
        return;
      }
      console.error(`[alien-signin-lab] ${error?.stack ?? error}`);
      sendJson(res, 500, {
        error: "internal_error",
        error_description: "Unexpected server error"
      });
    });
  });

  return { server, config, discovery, alien, publicDir };
}
