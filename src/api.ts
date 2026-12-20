import type { JWTPayload, JWTVerifyGetKey } from "jose";
import { SigilenAuthError, buildChallenge } from "./errors.js";
import type { ChallengeInput } from "./errors.js";
import { normalizeOptions, checkEndpointUrl, DEFAULT_DPOP_ALGORITHMS } from "./config.js";
import type { NormalizedOptions, SigilenApiOptions } from "./config.js";
import { Discovery } from "./discovery.js";
import { normalizeRequest, readAuthorization, readDpopProof } from "./header.js";
import type { RequestLike } from "./header.js";
import { createKeyResolver, verifyJwt, confirmationJkt } from "./verify.js";
import { verifyDpopProof } from "./dpop.js";
import { introspectToken, introspectionActive } from "./introspect.js";
import { buildAuthContext } from "./context.js";
import type { AuthContext } from "./context.js";
import { buildProtectedResourceMetadata } from "./metadata.js";

export interface AuthenticateOptions {
  optional?: boolean;
  scopes?: string | readonly string[];
  scopeMatch?: "all" | "any";
  acrValues?: readonly string[];
  maxAgeSeconds?: number;
  introspect?: boolean;
}

export type AuthResult = { ok: true; auth: AuthContext | null } | { ok: false; error: SigilenAuthError };

export interface SigilenApi {
  authenticate(request: RequestLike, options?: AuthenticateOptions): Promise<AuthResult>;
  verifyAccessToken(
    token: string,
    options?: { scheme?: "Bearer" | "DPoP"; dpop?: { proof: string; method: string; url: string } },
  ): Promise<AuthContext>;
  introspect(token: string): Promise<{ active: boolean }>;
  protectedResourceMetadata(input: {
    resource: string;
    scopesSupported?: readonly string[];
    resourceName?: string;
    resourceDocumentation?: string;
  }): Record<string, unknown>;
  readonly options: NormalizedOptions;
}

export function createSigilenApi(options: SigilenApiOptions): SigilenApi {
  const normalized = normalizeOptions(options);
  const discovery = new Discovery(normalized);
  let keys: JWTVerifyGetKey | null = null;

  const emit = (e: { event: string; code?: string; reason?: string }): void => {
    try {
      normalized.onEvent?.(e);
    } catch {
      // An event sink must never break authentication.
    }
  };

  const challengeBase = (usedScheme: "bearer" | "dpop" | null): ChallengeInput => ({
    usedScheme,
    dpopMode: normalized.dpop.mode,
    dpopAlgorithms: normalized.dpop.algorithms,
    resourceMetadataUrl: normalized.resourceMetadataUrl ?? undefined,
  });

  async function resolveKeys(): Promise<JWTVerifyGetKey> {
    if (keys === null) {
      keys = createKeyResolver(normalized, await discovery.jwksUri());
    }
    return keys;
  }

  async function verifyPayload(token: string, challengeHeader: string): Promise<JWTPayload> {
    const resolver = await resolveKeys();
    try {
      return await verifyJwt(token, resolver, normalized, challengeHeader);
    } catch (e) {
      if (e instanceof SigilenAuthError) throw e;
      throw new SigilenAuthError({ code: "jwks_unavailable", status: 503, reason: "jwks_unavailable" });
    }
  }

  async function verifyTokenFull(
    token: string,
    scheme: "bearer" | "dpop",
    dpopInput: { proof: string | null; method: string; url: string } | null,
  ): Promise<AuthContext> {
    const challengeHeader = buildChallenge({ ...challengeBase(scheme), error: "invalid_token" });
    const payload = await verifyPayload(token, challengeHeader);
    const jkt = confirmationJkt(payload, challengeHeader);

    if (scheme === "bearer") {
      if (normalized.dpop.mode === "required") {
        throw new SigilenAuthError({
          code: "invalid_token",
          status: 401,
          reason: "bearer_scheme_refused",
          headers: { "www-authenticate": challengeHeader },
        });
      }
      if (jkt !== null) {
        throw new SigilenAuthError({
          code: "invalid_token",
          status: 401,
          reason: "dpop_bound_token_as_bearer",
          headers: { "www-authenticate": challengeHeader },
        });
      }
    } else {
      if (normalized.dpop.mode === "disabled") {
        throw new SigilenAuthError({
          code: "invalid_token",
          status: 401,
          reason: "dpop_scheme_refused",
          headers: { "www-authenticate": challengeHeader },
        });
      }
      if (jkt === null) {
        throw new SigilenAuthError({
          code: "invalid_token",
          status: 401,
          reason: "dpop_scheme_requires_bound_token",
          headers: { "www-authenticate": challengeHeader },
        });
      }
      if (dpopInput === null || dpopInput.proof === null) {
        throw new SigilenAuthError({
          code: "invalid_dpop_proof",
          status: 401,
          reason: "dpop_proof_invalid",
          headers: {
            "www-authenticate": buildChallenge({ ...challengeBase("dpop"), error: "invalid_dpop_proof" }),
          },
        });
      }
      await verifyDpopProof(
        dpopInput.proof,
        {
          accessToken: token,
          expectedJkt: jkt,
          method: dpopInput.method,
          url: dpopInput.url,
        },
        normalized,
        challengeBase("dpop"),
      );
    }
    return buildAuthContext(payload, jkt === null ? { type: "bearer" } : { type: "dpop", jkt });
  }

  function configError(): SigilenAuthError {
    return new SigilenAuthError({ code: "network_error", status: 503, reason: "config_error" });
  }

  async function runIntrospection(token: string, payload: JWTPayload, usedScheme: "bearer" | "dpop"): Promise<void> {
    const endpoint = await discovery.introspectionEndpoint();
    if (endpoint === null) throw configError();
    const body = await introspectToken(endpoint, token, normalized);
    if (!introspectionActive(body, payload)) {
      throw new SigilenAuthError({
        code: "invalid_token",
        status: 401,
        reason: "inactive",
        headers: {
          "www-authenticate": buildChallenge({ ...challengeBase("bearer"), error: "invalid_token" }),
        },
      });
    }
  }

  function checkStepUp(auth: AuthContext, options: AuthenticateOptions, usedScheme: "bearer" | "dpop"): void {
    const needsAcr = options.acrValues !== undefined && options.acrValues.length > 0;
    const acrOk = !needsAcr || (auth.acr !== null && (options.acrValues ?? []).includes(auth.acr));
    const needsMaxAge = options.maxAgeSeconds !== undefined;
    const maxAgeOk =
      !needsMaxAge ||
      (auth.authTime !== null &&
        Date.now() / 1000 - auth.authTime <= (options.maxAgeSeconds ?? 0) + normalized.clockToleranceSeconds);
    if (acrOk && maxAgeOk) return;
    throw new SigilenAuthError({
      code: "insufficient_user_authentication",
      status: 401,
      reason: "step_up_required",
      headers: {
        "www-authenticate": buildChallenge({
          ...challengeBase(usedScheme),
          error: "insufficient_user_authentication",
          acrValues: needsAcr && !acrOk ? (options.acrValues ?? []).join(" ") : undefined,
          maxAge: needsMaxAge && !maxAgeOk ? options.maxAgeSeconds : undefined,
        }),
      },
    });
  }

  const api: SigilenApi = {
    options: normalized,

    async authenticate(request: RequestLike, authOptions: AuthenticateOptions = {}): Promise<AuthResult> {
      if (authOptions.introspect === true && normalized.introspection === null) {
        return { ok: false, error: configError() };
      }
      let normalizedRequest;
      try {
        normalizedRequest = normalizeRequest(request);
      } catch {
        return {
          ok: false,
          error: new SigilenAuthError({ code: "invalid_request", status: 400, reason: "malformed_header" }),
        };
      }
      try {
        const creds = readAuthorization(normalizedRequest, challengeBase(null));
        if (creds === null) {
          if (authOptions.optional === true) {
            emit({ event: "auth_succeeded" });
            return { ok: true, auth: null };
          }
          throw new SigilenAuthError({
            code: "invalid_request",
            status: 401,
            reason: "no_credentials",
            headers: { "www-authenticate": buildChallenge(challengeBase(null)) },
          });
        }
        const proof = creds.scheme === "dpop" ? readDpopProof(normalizedRequest, challengeBase("dpop")) : null;
        const auth = await verifyTokenFull(creds.token, creds.scheme, {
          proof,
          method: normalizedRequest.method,
          url: normalizedRequest.url,
        });
        if (authOptions.introspect === true) {
          await runIntrospection(creds.token, auth.claims, creds.scheme);
        }
        const wanted =
          authOptions.scopes === undefined
            ? []
            : typeof authOptions.scopes === "string"
              ? authOptions.scopes.split(" ").filter((s) => s.length > 0)
              : [...authOptions.scopes];
        if (wanted.length > 0 && !auth.hasScope(wanted, authOptions.scopeMatch ?? "all")) {
          throw new SigilenAuthError({
            code: "insufficient_scope",
            status: 403,
            reason: "missing_scope",
            headers: {
              "www-authenticate": buildChallenge({
                ...challengeBase(creds.scheme),
                error: "insufficient_scope",
                scope: wanted.join(" "),
              }),
            },
          });
        }
        checkStepUp(auth, authOptions, creds.scheme);
        emit({ event: "auth_succeeded" });
        return { ok: true, auth };
      } catch (e) {
        if (e instanceof SigilenAuthError) {
          emit({ event: "auth_failed", code: e.code, reason: e.reason });
          return { ok: false, error: e };
        }
        throw e;
      }
    },

    async verifyAccessToken(token, opts = {}): Promise<AuthContext> {
      const scheme = (opts.scheme ?? "Bearer").toLowerCase() === "dpop" ? "dpop" : "bearer";
      return verifyTokenFull(
        token,
        scheme,
        opts.dpop === undefined
          ? null
          : { proof: opts.dpop.proof, method: opts.dpop.method, url: opts.dpop.url },
      );
    },

    async introspect(token: string): Promise<{ active: boolean }> {
      if (normalized.introspection === null) throw configError();
      const endpoint = await discovery.introspectionEndpoint();
      if (endpoint === null) throw configError();
      const body = await introspectToken(endpoint, token, normalized);
      return { active: body["active"] === true };
    },

    protectedResourceMetadata(input) {
      const resource = checkEndpointUrl(input.resource, "resource").toString();
      return buildProtectedResourceMetadata({
        resource,
        issuer: normalized.issuer,
        scopesSupported: input.scopesSupported,
        resourceName: input.resourceName,
        resourceDocumentation: input.resourceDocumentation,
        ...(normalized.dpop.mode === "disabled"
          ? {}
          : { dpopSigningAlgValuesSupported: normalized.dpop.algorithms }),
        ...(normalized.dpop.mode === "required" ? { dpopBoundAccessTokensRequired: true } : {}),
      });
    },
  };
  return api;
}

/** Standalone scope check; returns the error instead of throwing. */
export function checkScopes(
  auth: AuthContext,
  scopes: string | readonly string[],
  match: "all" | "any" = "all",
  dpopAlgorithms: readonly string[] = DEFAULT_DPOP_ALGORITHMS,
): SigilenAuthError | null {
  const wanted = typeof scopes === "string" ? scopes.split(" ").filter((s) => s.length > 0) : [...scopes];
  if (wanted.length === 0 || auth.hasScope(wanted, match)) return null;
  const usedScheme = auth.binding.type;
  return new SigilenAuthError({
    code: "insufficient_scope",
    status: 403,
    reason: "missing_scope",
    headers: {
      "www-authenticate": buildChallenge({
        usedScheme,
        dpopMode: usedScheme === "dpop" ? "required" : "disabled",
        dpopAlgorithms,
        error: "insufficient_scope",
        scope: wanted.join(" "),
      }),
    },
  });
}
