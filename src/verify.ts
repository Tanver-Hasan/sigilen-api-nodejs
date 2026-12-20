import { createRemoteJWKSet, customFetch, errors, jwtVerify } from "jose";
import type { JWTVerifyGetKey, JWTPayload } from "jose";
import { SigilenAuthError } from "./errors.js";
import type { NormalizedOptions } from "./config.js";


export interface VerifiedToken {
  readonly payload: JWTPayload;
  /** `cnf.jkt` when the token is DPoP-bound; null when unbound. */
  readonly jkt: string | null;
}

const REQUIRED_CLAIMS = ["iss", "aud", "exp", "iat", "jti", "sub", "client_id"];

/**
 * Token `aud` names one configured audience and nothing else, except the
 * issuer's userinfo audience (`{issuer}/userinfo`): a sign-in that names a
 * resource (RFC 8707) also receives that audience. `allowAdditionalAudiences`
 * turns the extra-audience check off.
 */
export function audienceAllowed(aud: readonly string[], options: NormalizedOptions): boolean {
  const matches = options.audiences.filter((a) => aud.includes(a));
  if (matches.length === 0) return false;
  if (options.allowAdditionalAudiences) return true;
  const userinfo = `${options.issuer}/userinfo`;
  return aud.every((value) => options.audiences.includes(value) || (value === userinfo && !options.audiences.includes(userinfo)));
}

export function mapJoseError(error: unknown, challengeHeader: string): SigilenAuthError {
  const code = error instanceof errors.JOSEError ? error.code : "";
  // ERR_JOSE_GENERIC is how jose reports a non-200 JWKS response.
  if (code === "ERR_JOSE_GENERIC" || (code.startsWith("ERR_JWKS") && code !== "ERR_JWKS_NO_MATCHING_KEY")) {
    return new SigilenAuthError({ code: "jwks_unavailable", status: 503, reason: "jwks_unavailable" });
  }
  let reason: SigilenAuthError["reason"] = "verification_failed";
  if (code === "ERR_JWT_EXPIRED") reason = "expired";
  else if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED") reason = "missing_claims";
  else if (code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED") reason = "verification_failed";
  else if (code === "ERR_JWKS_NO_MATCHING_KEY") reason = "unknown_kid";
  else if (code === "ERR_JWT_INVALID") reason = "invalid_claims";
  else if (code === "ERR_JOSE_ALG_NOT_ALLOWED") reason = "invalid_algorithm";
  return new SigilenAuthError({
    code: "invalid_token",
    status: 401,
    reason,
    headers: { "www-authenticate": challengeHeader },
  });
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** cnf absent → null; exactly {jkt} → thumbprint; anything else → unsupported_binding. */
export function confirmationJkt(payload: JWTPayload, challengeHeader: string): string | null {
  const cnf = payload["cnf"];
  if (cnf === undefined) return null;
  if (isRecord(cnf) && typeof cnf["jkt"] === "string" && cnf["jkt"].length > 0 && Object.keys(cnf).length === 1) {
    return cnf["jkt"];
  }
  throw new SigilenAuthError({
    code: "invalid_token",
    status: 401,
    reason: "unsupported_binding",
    headers: { "www-authenticate": challengeHeader },
  });
}

export function createKeyResolver(options: NormalizedOptions, jwksUri: string): JWTVerifyGetKey {
  return createRemoteJWKSet(new URL(jwksUri), {
    timeoutDuration: options.timeoutMs,
    cooldownDuration: 30_000,
    cacheMaxAge: 300_000,
    [customFetch]: options.fetch,
  });
}

/** Validates claim types that jose does not: non-empty sub/client_id/jti, string scope. */
export function checkClaimTypes(payload: JWTPayload, challengeHeader: string): void {
  const clientId = payload["client_id"];
  const bad =
    typeof payload.sub !== "string" ||
    payload.sub.length === 0 ||
    typeof clientId !== "string" ||
    clientId.length === 0 ||
    typeof payload.jti !== "string" ||
    payload.jti.length === 0 ||
    (payload["scope"] !== undefined && typeof payload["scope"] !== "string");
  if (bad) {
    throw new SigilenAuthError({
      code: "invalid_token",
      status: 401,
      reason: "invalid_claims",
      headers: { "www-authenticate": challengeHeader },
    });
  }
}

export async function verifyJwt(
  token: string,
  keys: JWTVerifyGetKey,
  options: NormalizedOptions,
  challengeHeader: string,
): Promise<JWTPayload> {
  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, keys, {
      issuer: options.issuer,
      typ: "at+jwt",
      algorithms: [...options.algorithms],
      clockTolerance: options.clockToleranceSeconds,
      requiredClaims: REQUIRED_CLAIMS,
    }));
  } catch (error) {
    // Non-JOSE failures here come from key resolution (fetch errors/timeouts).
    if (!(error instanceof errors.JOSEError)) {
      throw new SigilenAuthError({ code: "jwks_unavailable", status: 503, reason: "jwks_unavailable" });
    }
    throw mapJoseError(error, challengeHeader);
  }
  const aud = payload.aud === undefined ? [] : Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audienceAllowed(aud, options)) {
    throw new SigilenAuthError({
      code: "invalid_token",
      status: 401,
      reason: "audience_mismatch",
      headers: { "www-authenticate": challengeHeader },
    });
  }
  checkClaimTypes(payload, challengeHeader);
  return payload;
}
