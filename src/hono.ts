import type { Context, Env, MiddlewareHandler } from "hono";
import { createSigilenApi, checkScopes } from "./api.js";
import type { AuthenticateOptions, SigilenApi } from "./api.js";
import type { SigilenApiOptions } from "./config.js";
import type { AuthContext } from "./context.js";
import { SigilenAuthError } from "./errors.js";
import { protectedResourceMetadataUrl } from "./metadata.js";

export type SigilenVariables = { sigilen: AuthContext | null };

type HonoConfig = SigilenApiOptions | SigilenApi | ((c: Context) => SigilenApiOptions);

export interface SigilenHonoOptions extends AuthenticateOptions {
  /** Public origin used for the DPoP `htu` check when behind a proxy. */
  baseUrl?: string;
  onError?: (error: SigilenAuthError, c: Context) => Response | Promise<Response>;
}

// Object configs share one SigilenApi per config object identity, created eagerly
// at sigilenAuth() call time so config errors surface at startup.
const apiByOptions = new WeakMap<SigilenApiOptions, SigilenApi>();

// Function configs (Workers `c.env`) are memoized by a stable JSON of the
// options; function and object-instance values (fetch, onEvent, replayCache,
// nonce) are compared by identity so different instances never collide.
const fnApiCache = new Map<string, SigilenApi>();
const FN_API_CACHE_MAX = 16;
const identityIds = new WeakMap<object, number>();
let nextIdentityId = 0;

function cacheKey(options: SigilenApiOptions): string {
  return JSON.stringify(options, (_key, value: unknown) => {
    if (typeof value === "function" || (typeof value === "object" && value !== null)) {
      let id = identityIds.get(value);
      if (id === undefined) {
        id = ++nextIdentityId;
        identityIds.set(value, id);
      }
      return `identity:${id}`;
    }
    return value;
  });
}

function apiFromOptions(options: SigilenApiOptions): SigilenApi {
  let api = apiByOptions.get(options);
  if (api === undefined) {
    api = createSigilenApi(options);
    apiByOptions.set(options, api);
  }
  return api;
}

function apiForConfig(config: HonoConfig, c: Context): SigilenApi {
  if (typeof config === "function") {
    const options = config(c);
    const key = cacheKey(options);
    let api = fnApiCache.get(key);
    if (api === undefined) {
      api = createSigilenApi(options);
      if (fnApiCache.size >= FN_API_CACHE_MAX) {
        const oldest = fnApiCache.keys().next();
        if (!oldest.done) fnApiCache.delete(oldest.value);
      }
      fnApiCache.set(key, api);
    }
    return api;
  }
  if ("authenticate" in config) return config;
  return apiFromOptions(config);
}

function assertIntrospectionConfigured(config: HonoConfig, options: SigilenHonoOptions): void {
  if (options.introspect !== true) return;
  if (typeof config === "function") return; // checked per request (config_error)
  const has =
    "authenticate" in config ? config.options.introspection !== null : config.introspection !== undefined;
  if (!has) {
    throw new TypeError("introspect: true requires introspection credentials in the config");
  }
}

/**
 * Hono middleware: authenticates the request and stores the AuthContext
 * (or null for optional auth) on `c.get("sigilen")`.
 */
export function sigilenAuth<E extends Env = Env>(
  config: HonoConfig,
  options: SigilenHonoOptions = {},
): MiddlewareHandler<{ Bindings: E["Bindings"]; Variables: SigilenVariables }> {
  assertIntrospectionConfigured(config, options);
  // Eager creation for object configs: invalid options throw here, not per request.
  if (typeof config !== "function" && !("authenticate" in config)) apiFromOptions(config);
  const { baseUrl, onError, ...authOptions } = options;
  return async (c, next) => {
    const api = apiForConfig(config, c);
    let url = c.req.url;
    if (baseUrl !== undefined) {
      const request = new URL(c.req.url);
      url = `${new URL(baseUrl).origin}${request.pathname}${request.search}`;
    }
    const result = await api.authenticate(
      { method: c.req.method, url, headers: c.req.raw.headers },
      authOptions,
    );
    if (!result.ok) {
      if (onError !== undefined) return onError(result.error, c);
      return result.error.toResponse();
    }
    c.set("sigilen", result.auth);
    await next();
  };
}

/** Requires scopes on the already-authenticated context. Without sigilenAuth first → 401. */
export function requireScopes(
  scopes: string | readonly string[],
  options: { match?: "all" | "any" } = {},
): MiddlewareHandler<{ Variables: SigilenVariables }> {
  return async (c, next) => {
    const auth = getAuth(c);
    if (auth === null) {
      const error = new SigilenAuthError({
        code: "invalid_request",
        status: 401,
        reason: "no_credentials",
        headers: { "www-authenticate": "Bearer" },
      });
      return error.toResponse();
    }
    const error = checkScopes(auth, scopes, options.match ?? "all");
    if (error !== null) {
      return error.toResponse();
    }
    await next();
  };
}

export interface SigilenMetadataOptions {
  /** Defaults to the first configured audience. */
  resource?: string;
  scopesSupported?: readonly string[];
  resourceName?: string;
  resourceDocumentation?: string;
}

/**
 * Serves this API's RFC 9728 document. Mount on the well-known path or a
 * wildcard; answers 404 unless the request's path and query are the resource's
 * metadata URL (a non-URL audience such as a URN can never match, so it 404s).
 * Reuses the same SigilenApi instance as `sigilenAuth` for the same config.
 */
export function protectedResourceMetadata(
  config: HonoConfig,
  options: SigilenMetadataOptions = {},
): MiddlewareHandler {
  // Eager creation for object configs: invalid options throw here, not per request.
  if (typeof config !== "function" && !("authenticate" in config)) apiFromOptions(config);
  return async (c) => {
    const api = apiForConfig(config, c);
    const resource = options.resource ?? api.options.audiences[0];
    if (resource === undefined) return c.notFound();
    let expected: URL;
    try {
      expected = new URL(protectedResourceMetadataUrl(resource));
    } catch (e) {
      if (e instanceof TypeError) return c.notFound();
      throw e;
    }
    const actual = new URL(c.req.url);
    if (actual.pathname !== expected.pathname || actual.search !== expected.search) return c.notFound();
    c.header("cache-control", "public, max-age=300");
    return c.json(
      api.protectedResourceMetadata({
        resource,
        ...(options.scopesSupported !== undefined ? { scopesSupported: options.scopesSupported } : {}),
        ...(options.resourceName !== undefined ? { resourceName: options.resourceName } : {}),
        ...(options.resourceDocumentation !== undefined
          ? { resourceDocumentation: options.resourceDocumentation }
          : {}),
      }),
    );
  };
}

export function getAuth(c: Context): AuthContext | null {
  const value = (c.get("sigilen") ?? null) as AuthContext | null;
  return value;
}
