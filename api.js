export class ApiError extends Error {
  constructor(status, code, description) {
    super(description || code || "Request failed");
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.description = description;
  }
}

export function isStaticFallbackError(error) {
  return error instanceof ApiError && (error.status === 404 || error.status === 405);
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      ...options,
      signal: AbortSignal.timeout(20000),
      headers: {
        Accept: "application/json",
        ...options.headers
      }
    });
  } catch (error) {
    const description =
      error?.name === "TimeoutError"
        ? "The request timed out"
        : error?.message || "Network request failed";
    throw new ApiError(0, "network_error", description);
  }

  const text = await response.text();
  let data = null;
  if (text.length > 0) {
    try {
      data = JSON.parse(text);
    } catch {
      if (response.ok) {
        throw new ApiError(502, "invalid_response", "Server returned invalid JSON");
      }
    }
  }

  if (!response.ok) {
    throw new ApiError(
      response.status,
      typeof data?.error === "string" ? data.error : "http_error",
      typeof data?.error_description === "string"
        ? data.error_description
        : `Request failed with HTTP ${response.status}`
    );
  }
  return data;
}

export function getConfig() {
  return request("/api/config", { method: "GET" });
}

export function exchangeCode(payload) {
  return request("/api/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
}

export function verifyJwt(payload) {
  return request("/api/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
}

export function getUserInfo(payload) {
  return request("/api/userinfo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
}
