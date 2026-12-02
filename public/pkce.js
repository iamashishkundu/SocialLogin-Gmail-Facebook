const PKCE_CHARSET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/**
 * Encode raw bytes to unpadded base64url (RFC 7636).
 */
export const base64UrlEncode = (bytes) => {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};

/**
 * Generate a cryptographically random PKCE verifier or OAuth state string.
 */
export const generateRandomString = (length = 64) => {
  const randomBytes = new Uint8Array(length);
  crypto.getRandomValues(randomBytes);
  let output = "";
  for (const byte of randomBytes) {
    output += PKCE_CHARSET[byte % PKCE_CHARSET.length];
  }
  return output;
};

/**
 * Derive an S256 PKCE code_challenge from a code_verifier.
 */
export const createCodeChallenge = async (codeVerifier) => {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
};

/**
 * Normalize a user-supplied base URL by trimming whitespace and trailing slashes.
 */
export const normalizeBaseUrl = (value) => {
  if (typeof value !== "string") {
    return "";
  }
  const trimmed = value.trim().replace(/\/+$/g, "");
  if (!trimmed) {
    return "";
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    return `https://${trimmed}`;
  }
  return trimmed;
};

/**
 * Decode header and payload of a JWT for client-side debugging (no signature check).
 */
export const decodeJwt = (token) => {
  if (typeof token !== "string") {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }

  const decodePart = (segment) => {
    const padded = segment.replace(/-/g, "+").replace(/_/g, "/");
    const mod = padded.length % 4;
    const normalized = mod === 0 ? padded : padded + "=".repeat(4 - mod);
    const binary = atob(normalized);
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  };

  try {
    return {
      header: decodePart(parts[0]),
      payload: decodePart(parts[1]),
    };
  } catch {
    return null;
  }
};

/**
 * Extract an avatar URL from either a Google URL string or Facebook JSON string/object.
 */
export const parsePictureUrl = (picture) => {
  if (!picture) {
    return null;
  }
  if (typeof picture === "object") {
    return picture?.data?.url ?? picture?.url ?? null;
  }
  if (typeof picture !== "string") {
    return null;
  }
  const trimmed = picture.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed;
  }
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      return parsed?.data?.url ?? parsed?.url ?? null;
    } catch {
      return null;
    }
  }
  return null;
};
