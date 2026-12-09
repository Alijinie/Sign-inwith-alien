export function isLoopbackHost(hostname) {
  const host = String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

export function normalizeBaseUrl(value, name = "base URL") {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${name} is required`);
  }
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error(`${name} is not a valid URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`${name} must use http or https`);
  }
  if (url.protocol === "http:" && !isLoopbackHost(url.hostname)) {
    throw new Error(`${name} must use https unless it points at localhost`);
  }
  return url.origin;
}

export function validateEndpointUrl(value, name) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`Discovery document is missing ${name}`);
  }
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error(`Discovery document has an invalid ${name}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Discovery document ${name} must use http or https`);
  }
  if (url.protocol === "http:" && !isLoopbackHost(url.hostname)) {
    throw new Error(`Discovery document ${name} must use https unless it points at localhost`);
  }
  return url.toString();
}
