import { SigilenAuthError, buildChallenge } from "./errors.js";
import type { ChallengeInput } from "./errors.js";

export type RequestLike =
  | Request
  | { method: string; url: string; headers: Headers | Record<string, string | string[] | undefined> };

export interface NormalizedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  /** True when an array-valued header had more than one entry. */
  readonly headerArrays: ReadonlySet<string>;
}

const TOKEN68 = /^[A-Za-z0-9\-._~+/]+=*$/;
const MAX_TOKEN_LENGTH = 8192;

export function normalizeRequest(request: RequestLike): NormalizedRequest {
  const headerArrays = new Set<string>();
  let headers: Headers;
  if (request instanceof Request) {
    headers = request.headers;
  } else {
    headers = new Headers();
    const raw = request.headers;
    if (raw instanceof Headers) {
      headers = raw;
    } else {
      for (const [name, value] of Object.entries(raw)) {
        if (value === undefined) continue;
        if (Array.isArray(value)) {
          if (value.length > 1) headerArrays.add(name.toLowerCase());
          for (const entry of value) headers.append(name, entry);
        } else {
          headers.append(name, value);
        }
      }
    }
  }
  return { method: request.method.toUpperCase(), url: request.url, headers, headerArrays };
}

export interface Credentials {
  readonly scheme: "bearer" | "dpop";
  readonly token: string;
}

/**
 * Reads exactly one `Authorization: <scheme> <token>` credential.
 * Missing → null. Malformed, duplicated or oversized → SigilenAuthError (400).
 */
export function readAuthorization(request: NormalizedRequest, challenge: ChallengeInput): Credentials | null {
  if (request.headerArrays.has("authorization")) {
    throw new SigilenAuthError({
      code: "invalid_request",
      status: 400,
      reason: "multiple_credentials",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_request") },
    });
  }
  const raw = request.headers.get("authorization");
  if (raw === null) return null;
  const match = /^([A-Za-z]+) ([^ ]+)$/.exec(raw);
  if (match === null) {
    throw new SigilenAuthError({
      code: "invalid_request",
      status: 400,
      reason: "malformed_header",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_request") },
    });
  }
  const schemeWord = (match[1] ?? "").toLowerCase();
  const token = match[2] ?? "";
  if ((schemeWord !== "bearer" && schemeWord !== "dpop") || !TOKEN68.test(token)) {
    throw new SigilenAuthError({
      code: "invalid_request",
      status: 400,
      reason: "malformed_header",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_request") },
    });
  }
  if (token.length > MAX_TOKEN_LENGTH) {
    throw new SigilenAuthError({
      code: "invalid_request",
      status: 400,
      reason: "token_too_long",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_request") },
    });
  }
  return { scheme: schemeWord === "bearer" ? "bearer" : "dpop", token };
}

/** Exactly one DPoP proof header; a comma means more than one proof was folded. */
export function readDpopProof(request: NormalizedRequest, challenge: ChallengeInput): string | null {
  if (request.headerArrays.has("dpop")) {
    throw new SigilenAuthError({
      code: "invalid_dpop_proof",
      status: 401,
      reason: "dpop_proof_invalid",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_dpop_proof") },
    });
  }
  const raw = request.headers.get("dpop");
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.includes(",")) {
    throw new SigilenAuthError({
      code: "invalid_dpop_proof",
      status: 401,
      reason: "dpop_proof_invalid",
      headers: { "www-authenticate": buildChallengeForError(challenge, "invalid_dpop_proof") },
    });
  }
  return trimmed;
}

function buildChallengeForError(base: ChallengeInput, error: string): string {
  return buildChallenge({ ...base, error });
}

/**
 * Normalizes a URL for `htu` comparison: lowercase scheme and host,
 * default port dropped, query and fragment removed.
 */
export function normalizeHtu(raw: string): string {
  const url = new URL(raw);
  const defaultPort = url.protocol === "https:" ? "443" : url.protocol === "http:" ? "80" : "";
  const port = url.port === defaultPort ? "" : url.port;
  return `${url.protocol.toLowerCase()}//${url.hostname.toLowerCase()}${port === "" ? "" : `:${port}`}${url.pathname}`;
}
