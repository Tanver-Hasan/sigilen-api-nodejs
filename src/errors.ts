/** Machine-readable detail for logs. Never carries token or proof material. */
export type AuthErrorReason =
  | "no_credentials"
  | "malformed_header"
  | "multiple_credentials"
  | "token_too_long"
  | "verification_failed"
  | "invalid_typ"
  | "invalid_algorithm"
  | "issuer_mismatch"
  | "audience_mismatch"
  | "audience_not_exclusive"
  | "expired"
  | "not_before"
  | "missing_claims"
  | "invalid_claims"
  | "unknown_kid"
  | "unsupported_binding"
  | "dpop_bound_token_as_bearer"
  | "dpop_scheme_requires_bound_token"
  | "bearer_scheme_refused"
  | "dpop_scheme_refused"
  | "dpop_proof_invalid"
  | "dpop_proof_replay"
  | "dpop_nonce_required"
  | "missing_scope"
  | "step_up_required"
  | "inactive"
  | "discovery_failed"
  | "jwks_unavailable"
  | "network_error"
  | "config_error";

export type AuthEvent = { readonly event: string; readonly code?: string; readonly reason?: string };

const GENERIC: Record<string, string> = {
  invalid_request: "The request is missing or has malformed credentials.",
  invalid_token: "The access token is invalid or expired.",
  invalid_dpop_proof: "The DPoP proof is invalid.",
  use_dpop_nonce: "A fresh DPoP nonce is required.",
  insufficient_scope: "The token does not carry the required scope.",
  insufficient_user_authentication: "A stronger or more recent authentication is required.",
  discovery_failed: "The authorization server metadata could not be loaded.",
  jwks_unavailable: "The signing keys could not be loaded.",
  network_error: "The authorization server could not be reached.",
};

/** Quote one challenge parameter value; refuses characters that break quoting. */
export function quoteParam(value: string): string {
  if (value.includes('"') || value.includes("\\") || value.includes("\n") || value.includes("\r")) {
    throw new TypeError("WWW-Authenticate parameter cannot be quoted safely");
  }
  return `"${value}"`;
}

export interface ChallengeInput {
  /** The scheme the client used, or null when no credentials were sent. */
  readonly usedScheme: "bearer" | "dpop" | null;
  readonly dpopMode: "allowed" | "required" | "disabled";
  readonly dpopAlgorithms: readonly string[];
  /** RFC 6750/9449 error code for the scheme the client used. Omit for a bare challenge. */
  readonly error?: string;
  readonly errorDescription?: string;
  readonly scope?: string;
  readonly acrValues?: string;
  readonly maxAge?: number;
  readonly resourceMetadataUrl?: string;
}

function schemeParams(input: ChallengeInput, forScheme: "bearer" | "dpop"): string[] {
  const params: string[] = [];
  if (input.error !== undefined && (input.usedScheme === forScheme || (input.usedScheme === null && forScheme === "bearer"))) {
    params.push(`error=${quoteParam(input.error)}`);
    if (input.errorDescription !== undefined) params.push(`error_description=${quoteParam(input.errorDescription)}`);
  }
  if (forScheme === "dpop") params.push(`algs=${quoteParam(input.dpopAlgorithms.join(" "))}`);
  if (input.scope !== undefined) params.push(`scope=${quoteParam(input.scope)}`);
  if (input.acrValues !== undefined) params.push(`acr_values=${quoteParam(input.acrValues)}`);
  if (input.maxAge !== undefined) params.push(`max_age=${quoteParam(String(input.maxAge))}`);
  if (input.resourceMetadataUrl !== undefined) params.push(`resource_metadata=${quoteParam(input.resourceMetadataUrl)}`);
  return params;
}

/**
 * One `WWW-Authenticate` header value. In `allowed` mode both challenges share one
 * value, comma-separated (RFC 9110 §11.3); error parameters attach to the scheme the
 * client used, Bearer when it sent nothing.
 */
export function buildChallenge(input: ChallengeInput): string {
  const challenges: string[] = [];
  if (input.dpopMode !== "required") {
    challenges.push(`Bearer ${schemeParams(input, "bearer").join(", ")}`.trimEnd());
  }
  if (input.dpopMode !== "disabled") {
    challenges.push(`DPoP ${schemeParams(input, "dpop").join(", ")}`.trimEnd());
  }
  return challenges.join(", ");
}

export class SigilenAuthError extends Error {
  readonly code: string;
  readonly status: number;
  readonly reason: AuthErrorReason;
  readonly headers: Record<string, string>;
  readonly description: string;

  constructor(input: {
    code: string;
    status: number;
    reason: AuthErrorReason;
    headers?: Record<string, string>;
    description?: string;
  }) {
    super(GENERIC[input.code] ?? "Authentication failed.");
    this.name = "SigilenAuthError";
    this.code = input.code;
    this.status = input.status;
    this.reason = input.reason;
    this.headers = input.headers ?? {};
    this.description = input.description ?? this.message;
  }

  toJSON(): { error: string; error_description: string } {
    return { error: this.code, error_description: this.description };
  }

  toResponse(): Response {
    return new Response(JSON.stringify(this.toJSON()), {
      status: this.status,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
        ...this.headers,
      },
    });
  }
}
