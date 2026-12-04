const rsa = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();
const compactToken = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i;
const principal = /^[A-Za-z0-9:@._|+/-]{1,200}$/;
const keyIdentifier = /^[\x21-\x7e]{1,128}$/;
const oauthScopes = /^[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*$/;
const maxJwksBytes = 65_536;
let cachedJwks;

function approvedHttps(value) {
  if (typeof value !== "string" || !value.startsWith("https://") || /[\s\\]/.test(value)) return false;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function bytes(segment) {
  return Uint8Array.from(atob(segment.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0));
}

function object(segment) {
  const value = JSON.parse(decoder.decode(bytes(segment)));
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid token object");
  return value;
}

async function fetchKeys(url) {
  if (cachedJwks?.url === url && cachedJwks.expires > Date.now()) return cachedJwks.keys;
  const response = await fetch(url, {
    headers: { Accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error("JWKS unavailable");
  }
  const reader = response.body.getReader();
  let total = 0;
  let text = "";
  const streamingDecoder = new TextDecoder("utf-8", { fatal: true });
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxJwksBytes) throw new Error("oversized JWKS");
      text += streamingDecoder.decode(value, { stream: true });
    }
    const { keys } = JSON.parse(text + streamingDecoder.decode());
    if (!Array.isArray(keys) || keys.length > 32) throw new Error("invalid JWKS");
    cachedJwks = { url, keys, expires: Date.now() + 60_000 };
    return keys;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function eligibleKey(key) {
  return key.kty === "RSA" && (!key.alg || key.alg === "RS256") && (!key.use || key.use === "sig") &&
    (key.key_ops === undefined || Array.isArray(key.key_ops) && key.key_ops.includes("verify")) &&
    typeof key.n === "string" && /^[A-Za-z0-9_-]{342,683}$/.test(key.n) && key.e === "AQAB";
}

function audienceMatches(aud, expected) {
  return aud === expected || Array.isArray(aud) && aud.length === 1 && aud[0] === expected;
}

export function oauthAccessToken({ issuer, jwksUrl, audience, tenantId }) {
  if (![issuer, jwksUrl, audience].every(approvedHttps) || typeof tenantId !== "string" ||
      !principal.test(tenantId) || tenantId.endsWith("\n")) {
    throw new Error("OAuth configuration unavailable");
  }
  return async request => {
    const authorization = request.headers.get("Authorization") ?? "";
    if (authorization.length > 8192) return null;
    const match = compactToken.exec(authorization);
    if (!match) return null;
    let header, claims, signature;
    try {
      header = object(match[1]);
      claims = object(match[2]);
      signature = bytes(match[3]);
    } catch {
      return null;
    }
    const timestamp = Math.floor(Date.now() / 1000);
    const type = typeof header.typ === "string" ? header.typ.toLowerCase() : "";
    if (header.alg !== "RS256" || !["at+jwt", "application/at+jwt"].includes(type) || header.crit !== undefined ||
        typeof header.kid !== "string" || !keyIdentifier.test(header.kid) ||
        claims.iss !== issuer || !audienceMatches(claims.aud, audience) || claims.tenant_id !== tenantId ||
        typeof claims.sub !== "string" || !principal.test(claims.sub) || claims.sub.endsWith("\n") ||
        typeof claims.scope !== "string" || claims.scope.length > 1024 || !oauthScopes.test(claims.scope) ||
        !Number.isSafeInteger(claims.exp) || claims.exp <= timestamp ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > timestamp)) ||
        (claims.iat !== undefined && (!Number.isSafeInteger(claims.iat) || claims.iat > timestamp))) return null;

    const matches = (await fetchKeys(jwksUrl)).filter(key => key?.kid === header.kid);
    if (matches.length !== 1 || !eligibleKey(matches[0])) return null;
    const { n, e } = matches[0];
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n, e }, rsa, false, ["verify"]);
    if (key.algorithm.modulusLength < 2048 || key.algorithm.modulusLength > 4096) return null;
    const verified = await crypto.subtle.verify(rsa, key, signature, encoder.encode(match[1] + "." + match[2]));
    if (!verified || claims.exp <= Math.floor(Date.now() / 1000)) return null;
    return { subject: claims.sub, scopes: claims.scope.split(" "), tenant_id: tenantId };
  };
}
