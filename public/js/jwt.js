function decodeSegment(segment, label) {
  if (typeof segment !== "string" || segment.length === 0) {
    throw new Error(`${label} is missing`);
  }
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error(`${label} is not base64url`);
  }
  const remainder = segment.length % 4;
  if (remainder === 1) throw new Error(`${label} has an invalid length`);
  const base64 =
    segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - remainder) % 4);
  let binary;
  try {
    binary = atob(base64);
  } catch {
    throw new Error(`${label} is not valid base64`);
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
}

export function decodeJwt(token) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  const segments = token.split(".");
  if (segments.length !== 3) throw new Error("JWT must have exactly three segments");
  return {
    header: decodeSegment(segments[0], "JWT header"),
    payload: decodeSegment(segments[1], "JWT payload"),
    signature: segments[2],
    segments
  };
}

export function formatJson(value) {
  return JSON.stringify(value, null, 2);
}

export function formatTimestamp(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "unknown";
  return new Date(seconds * 1000).toLocaleString();
}

export function formatExpiry(seconds, now = Date.now()) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "unknown";
  const remaining = Math.max(0, Math.floor(seconds - now / 1000));
  const minutes = Math.floor(remaining / 60);
  const secs = remaining % 60;
  return `${minutes}:${String(secs).padStart(2, "0")}`;
}
