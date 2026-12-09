import { normalizeBaseUrl } from "./url.mjs";

export const DEMO_PROVIDER_ADDRESS = "000000010400000000000f83df01dea4";

const DEFAULTS = Object.freeze({
  port: 8000,
  host: "127.0.0.1",
  ssoBaseUrl: "https://sso.alien-api.com",
  demoProviderAddress: DEMO_PROVIDER_ADDRESS,
  allowedProviderAddresses: [],
  discoveryTtlMs: 60 * 60 * 1000,
  jwksTtlMs: 60 * 60 * 1000,
  upstreamTimeoutMs: 15 * 1000,
  clockSkewSec: 30,
  requestBodyLimit: 1024 * 1024
});

function parseInteger(value, fallback, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function parseList(value) {
  if (typeof value !== "string" || value.trim() === "") return [];
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function loadConfig(env = process.env) {
  const port = parseInteger(env.PORT, DEFAULTS.port, "PORT", { min: 0, max: 65535 });
  const host = env.HOST === undefined || env.HOST === "" ? DEFAULTS.host : String(env.HOST).trim();
  if (host === "" || /\s/.test(host)) throw new Error("HOST must be a non-empty hostname");

  const ssoBaseUrl = normalizeBaseUrl(env.SSO_BASE_URL ?? DEFAULTS.ssoBaseUrl, "SSO_BASE_URL");
  const demoProviderAddress =
    env.DEMO_PROVIDER_ADDRESS === undefined || env.DEMO_PROVIDER_ADDRESS === ""
      ? DEFAULTS.demoProviderAddress
      : String(env.DEMO_PROVIDER_ADDRESS).trim();

  const allowedProviderAddresses = parseList(env.ALLOWED_PROVIDER_ADDRESS);
  const discoveryTtlMs = parseInteger(env.DISCOVERY_TTL_MS, DEFAULTS.discoveryTtlMs, "DISCOVERY_TTL_MS", {
    min: 1000
  });
  const jwksTtlMs = parseInteger(env.JWKS_TTL_MS, DEFAULTS.jwksTtlMs, "JWKS_TTL_MS", { min: 1000 });
  const upstreamTimeoutMs = parseInteger(env.UPSTREAM_TIMEOUT_MS, DEFAULTS.upstreamTimeoutMs, "UPSTREAM_TIMEOUT_MS", {
    min: 1000,
    max: 120000
  });
  const clockSkewSec = parseInteger(env.CLOCK_SKEW_SEC, DEFAULTS.clockSkewSec, "CLOCK_SKEW_SEC", {
    min: 0,
    max: 300
  });
  const requestBodyLimit = parseInteger(env.REQUEST_BODY_LIMIT, DEFAULTS.requestBodyLimit, "REQUEST_BODY_LIMIT", {
    min: 1024,
    max: 10 * 1024 * 1024
  });

  return Object.freeze({
    port,
    host,
    ssoBaseUrl,
    demoProviderAddress,
    allowedProviderAddresses: Object.freeze(allowedProviderAddresses),
    discoveryTtlMs,
    jwksTtlMs,
    upstreamTimeoutMs,
    clockSkewSec,
    requestBodyLimit
  });
}

export function isProviderAllowed(config, providerAddress) {
  if (config.allowedProviderAddresses.length === 0) return true;
  return config.allowedProviderAddresses.includes(providerAddress);
}
