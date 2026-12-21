import type { ReplayCache } from "./replay-cache.js";
import { InMemoryReplayCache } from "./replay-cache.js";
import { quoteParam } from "./errors.js";
import type { AuthEvent } from "./errors.js";

export type TokenAlgorithm = "ES256" | "RS256" | "PS256";

export const DEFAULT_TOKEN_ALGORITHMS: readonly TokenAlgorithm[] = ["ES256", "RS256", "PS256"];
export const DEFAULT_DPOP_ALGORITHMS: readonly string[] = ["ES256", "ES384", "ES512", "RS256", "RS384", "RS512"];

export interface DpopNonceProvider {
  issue(): string | Promise<string>;
  verify(nonce: string): boolean | Promise<boolean>;
}

export interface SigilenApiOptions {
  issuer: string;
  audience: string | readonly string[];
  jwksUri?: string;
  algorithms?: readonly TokenAlgorithm[];
  clockToleranceSeconds?: number;
  allowAdditionalAudiences?: boolean;
  dpop?: {
    mode?: "allowed" | "required" | "disabled";
    proofMaxAgeSeconds?: number;
    algorithms?: readonly string[];
    replayCache?: ReplayCache;
    nonce?: DpopNonceProvider;
  };
  introspection?: { clientId: string; clientSecret: string };
  resourceMetadataUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  onEvent?: (e: AuthEvent) => void;
}

export interface NormalizedOptions {
  readonly issuer: string;
  readonly audiences: readonly string[];
  readonly jwksUri: string | null;
  readonly algorithms: readonly TokenAlgorithm[];
  readonly clockToleranceSeconds: number;
  readonly allowAdditionalAudiences: boolean;
  readonly dpop: {
    readonly mode: "allowed" | "required" | "disabled";
    readonly proofMaxAgeSeconds: number;
    readonly algorithms: readonly string[];
    readonly replayCache: ReplayCache;
    readonly nonce: DpopNonceProvider | null;
  };
  readonly introspection: { readonly clientId: string; readonly clientSecret: string } | null;
  readonly resourceMetadataUrl: string | null;
  readonly fetch: typeof fetch;
  readonly timeoutMs: number;
  readonly onEvent: ((e: AuthEvent) => void) | null;
}

export function isLoopback(host: string): boolean {
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

/** https, or http only on a loopback address; no userinfo, query or fragment. */
export function checkEndpointUrl(raw: string, what: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TypeError(`${what} must be a valid URL`);
  }
  if (url.protocol === "http:" && !isLoopback(url.hostname)) {
    throw new TypeError(`${what} must use https (http is allowed only on localhost)`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError(`${what} must use https`);
  }
  if (url.username !== "" || url.password !== "") throw new TypeError(`${what} must not contain userinfo`);
  if (url.search !== "" || url.hash !== "") throw new TypeError(`${what} must not contain a query or fragment`);
  return url;
}

/** Like checkEndpointUrl, but a query is allowed — metadata URLs may carry one. */
function checkResourceMetadataUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TypeError("resourceMetadataUrl must be a valid URL");
  }
  if (url.protocol === "http:" && !isLoopback(url.hostname)) {
    throw new TypeError("resourceMetadataUrl must use https (http is allowed only on localhost)");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError("resourceMetadataUrl must use https");
  }
  if (url.username !== "" || url.password !== "") throw new TypeError("resourceMetadataUrl must not contain userinfo");
  if (url.hash !== "") throw new TypeError("resourceMetadataUrl must not contain a fragment");
  return url;
}

function assertDpopAlgorithms(algs: readonly string[]): void {
  if (algs.length === 0) throw new TypeError("dpop.algorithms must not be empty");
  for (const alg of algs) {
    if (alg === "none" || alg.startsWith("HS")) {
      throw new TypeError(`dpop.algorithms must not include "${alg}"`);
    }
  }
}

export function normalizeOptions(options: SigilenApiOptions): NormalizedOptions {
  if (typeof options !== "object" || options === null) throw new TypeError("options are required");
  if (typeof options.issuer !== "string" || options.issuer.length === 0) {
    throw new TypeError("issuer is required");
  }
  const issuer = checkEndpointUrl(options.issuer, "issuer").toString().replace(/\/+$/, "");

  const audiences = typeof options.audience === "string" ? [options.audience] : [...(options.audience ?? [])];
  if (audiences.length === 0 || audiences.some((a) => typeof a !== "string" || a.length === 0)) {
    throw new TypeError("audience must be a non-empty string or a non-empty list of strings");
  }

  let jwksUri: string | null = null;
  if (options.jwksUri !== undefined) {
    jwksUri = checkEndpointUrl(options.jwksUri, "jwksUri").toString();
  }

  const algorithms = options.algorithms ?? DEFAULT_TOKEN_ALGORITHMS;
  for (const alg of algorithms) {
    if (alg !== "ES256" && alg !== "RS256" && alg !== "PS256") {
      throw new TypeError(`algorithms must only contain ES256, RS256 or PS256, got "${String(alg)}"`);
    }
  }

  const tolerance = options.clockToleranceSeconds ?? 30;
  if (!Number.isFinite(tolerance) || tolerance < 0 || tolerance > 120) {
    throw new TypeError("clockToleranceSeconds must be between 0 and 120");
  }

  const dpop = options.dpop ?? {};
  const mode = dpop.mode ?? "allowed";
  if (mode !== "allowed" && mode !== "required" && mode !== "disabled") {
    throw new TypeError('dpop.mode must be "allowed", "required" or "disabled"');
  }
  const proofMaxAge = dpop.proofMaxAgeSeconds ?? 300;
  if (!Number.isFinite(proofMaxAge) || proofMaxAge <= 0) {
    throw new TypeError("dpop.proofMaxAgeSeconds must be positive");
  }
  const dpopAlgorithms = dpop.algorithms ?? DEFAULT_DPOP_ALGORITHMS;
  assertDpopAlgorithms(dpopAlgorithms);

  let resourceMetadataUrl: string | null = null;
  if (options.resourceMetadataUrl !== undefined) {
    const url = checkResourceMetadataUrl(options.resourceMetadataUrl);
    resourceMetadataUrl = url.toString();
    quoteParam(resourceMetadataUrl); // refuse unquotable values up front
  }

  const timeoutMs = options.timeoutMs ?? 5000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError("timeoutMs must be positive");
  }

  let introspection: NormalizedOptions["introspection"] = null;
  if (options.introspection !== undefined) {
    const { clientId, clientSecret } = options.introspection;
    if (typeof clientId !== "string" || clientId.length === 0) throw new TypeError("introspection.clientId is required");
    if (typeof clientSecret !== "string" || clientSecret.length === 0) {
      throw new TypeError("introspection.clientSecret is required");
    }
    introspection = { clientId, clientSecret };
  }

  return {
    issuer,
    audiences,
    jwksUri,
    algorithms: [...algorithms],
    clockToleranceSeconds: tolerance,
    allowAdditionalAudiences: options.allowAdditionalAudiences === true,
    dpop: {
      mode,
      proofMaxAgeSeconds: proofMaxAge,
      algorithms: [...dpopAlgorithms],
      replayCache: dpop.replayCache ?? new InMemoryReplayCache(),
      nonce: dpop.nonce ?? null,
    },
    introspection,
    resourceMetadataUrl,
    // Keep the call bound to globalThis: workerd's fetch throws "Illegal
    // invocation" when invoked as an unbound reference.
    fetch: options.fetch ?? ((input, init) => fetch(input, init)),
    timeoutMs,
    onEvent: options.onEvent ?? null,
  };
}
