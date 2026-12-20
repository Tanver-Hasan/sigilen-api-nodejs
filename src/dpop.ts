import { EmbeddedJWK, base64url, calculateJwkThumbprint, decodeProtectedHeader, jwtVerify } from "jose";
import { SigilenAuthError, buildChallenge } from "./errors.js";
import type { ChallengeInput } from "./errors.js";
import type { NormalizedOptions } from "./config.js";
import { normalizeHtu } from "./header.js";

const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k"] as const;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

async function sha256B64u(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return base64url.encode(new Uint8Array(digest));
}

function dpopError(
  challenge: ChallengeInput,
  reason: "dpop_proof_invalid" | "dpop_proof_replay",
  extraHeaders: Record<string, string> = {},
): SigilenAuthError {
  return new SigilenAuthError({
    code: "invalid_dpop_proof",
    status: 401,
    reason,
    headers: { "www-authenticate": buildChallenge({ ...challenge, error: "invalid_dpop_proof" }), ...extraHeaders },
  });
}

export interface VerifiedProof {
  readonly jkt: string;
}

/**
 * RFC 9449 §4.3 proof check against an access token whose `cnf.jkt` binds it.
 * Throws SigilenAuthError (invalid_dpop_proof / use_dpop_nonce); never writes signature code.
 */
export async function verifyDpopProof(
  proof: string,
  input: {
    accessToken: string;
    expectedJkt: string;
    method: string;
    url: string;
  },
  options: NormalizedOptions,
  challenge: ChallengeInput,
): Promise<VerifiedProof> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(proof);
  } catch {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  const jwk: unknown = header.jwk;
  if (!isRecord(jwk) || PRIVATE_JWK_MEMBERS.some((m) => jwk[m] !== undefined)) {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  let embeddedKey: CryptoKey;
  try {
    embeddedKey = await EmbeddedJWK(header);
  } catch {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  let payload: Record<string, unknown>;
  try {
    ({ payload } = await jwtVerify(proof, embeddedKey, {
      typ: "dpop+jwt",
      algorithms: [...options.dpop.algorithms],
    }));
  } catch {
    throw dpopError(challenge, "dpop_proof_invalid");
  }

  const jti = payload["jti"];
  const htm = payload["htm"];
  const htu = payload["htu"];
  const iat = payload["iat"];
  const ath = payload["ath"];
  if (typeof jti !== "string" || jti.length === 0 || jti.length > 256) {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  if (typeof htm !== "string" || htm.toUpperCase() !== input.method.toUpperCase()) {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  if (typeof htu !== "string") throw dpopError(challenge, "dpop_proof_invalid");
  try {
    if (normalizeHtu(htu) !== normalizeHtu(input.url)) throw dpopError(challenge, "dpop_proof_invalid");
  } catch (e) {
    if (e instanceof SigilenAuthError) throw e;
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  if (typeof iat !== "number") throw dpopError(challenge, "dpop_proof_invalid");
  const now = Date.now() / 1000;
  const tol = options.clockToleranceSeconds;
  if (iat < now - options.dpop.proofMaxAgeSeconds - tol || iat > now + tol) {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  if (typeof ath !== "string" || ath !== (await sha256B64u(input.accessToken))) {
    throw dpopError(challenge, "dpop_proof_invalid");
  }
  const jkt = await calculateJwkThumbprint(jwk as Parameters<typeof calculateJwkThumbprint>[0], "sha256");
  if (jkt !== input.expectedJkt) throw dpopError(challenge, "dpop_proof_invalid");

  if (options.dpop.nonce !== null) {
    // RFC 9449 §8/§9: the server nonce travels as a claim inside the proof;
    // DPoP-Nonce is only ever a response header.
    const supplied = payload["nonce"];
    if (typeof supplied !== "string" || !(await options.dpop.nonce.verify(supplied))) {
      const nonce = await options.dpop.nonce.issue();
      throw new SigilenAuthError({
        code: "use_dpop_nonce",
        status: 401,
        reason: "dpop_nonce_required",
        headers: {
          "www-authenticate": buildChallenge({ ...challenge, error: "use_dpop_nonce" }),
          "dpop-nonce": nonce,
        },
      });
    }
  }

  const replayKey = `${jkt}:${jti}`;
  const fresh = await options.dpop.replayCache.checkAndStore(replayKey, Math.ceil(iat + options.dpop.proofMaxAgeSeconds + tol));
  if (!fresh) throw dpopError(challenge, "dpop_proof_replay");
  return { jkt };
}
