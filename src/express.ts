import type { NextFunction, Request, RequestHandler, Response } from "express";
import { createSigilenApi, checkScopes } from "./api.js";
import type { AuthenticateOptions, SigilenApi } from "./api.js";
import type { SigilenApiOptions } from "./config.js";
import type { AuthContext } from "./context.js";
import { SigilenAuthError } from "./errors.js";
import type { IncomingHttpHeaders } from "node:http";

declare module "express-serve-static-core" {
  interface Request {
    sigilen?: AuthContext | null;
  }
}

type ExpressConfig = SigilenApiOptions | SigilenApi;

export interface SigilenExpressOptions extends AuthenticateOptions {
  /**
   * Public origin used for the DPoP `htu` check. Behind a reverse proxy prefer
   * this over `trust proxy` so the URL matches what the client signed.
   */
  baseUrl?: string;
  onError?: (error: SigilenAuthError, req: Request, res: Response, next: NextFunction) => void;
}

function sendError(res: Response, error: SigilenAuthError): void {
  res.status(error.status);
  for (const [name, value] of Object.entries(error.headers)) res.setHeader(name, value);
  res.setHeader("cache-control", "no-store");
  res.json(error.toJSON());
}

function assertIntrospectionConfigured(config: ExpressConfig, options: SigilenExpressOptions): void {
  if (options.introspect !== true) return;
  const has =
    "authenticate" in config ? config.options.introspection !== null : config.introspection !== undefined;
  if (!has) {
    throw new TypeError("introspect: true requires introspection credentials in the config");
  }
}

function apiForConfig(config: ExpressConfig): SigilenApi {
  return "authenticate" in config ? config : createSigilenApi(config);
}

function headersFromExpress(raw: IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      // Keep an authorization array as separate entries so normalizeRequest
      // flags it as multiple credentials; join the rest per RFC 9110.
      if (name.toLowerCase() === "authorization") {
        for (const entry of value) headers.append(name, entry);
      } else {
        headers.append(name, value.join(", "));
      }
    } else {
      headers.append(name, value);
    }
  }
  return headers;
}

/**
 * Express middleware: authenticates the request and stores the AuthContext
 * (or null for optional auth) on `req.sigilen`. Works on Express 4 and 5;
 * unexpected errors go to `next(err)`.
 */
export function sigilenAuth(config: ExpressConfig, options: SigilenExpressOptions = {}): RequestHandler {
  assertIntrospectionConfigured(config, options);
  const api = apiForConfig(config); // config errors surface at startup
  const { baseUrl, onError, ...authOptions } = options;
  return (req: Request, res: Response, next: NextFunction): void => {
    const url =
      baseUrl !== undefined
        ? `${new URL(baseUrl).origin}${req.originalUrl}`
        : `${req.protocol}://${req.get("host") ?? ""}${req.originalUrl}`;
    api
      .authenticate({ method: req.method, url, headers: headersFromExpress(req.headers) }, authOptions)
      .then((result) => {
        if (!result.ok) {
          if (onError !== undefined) {
            onError(result.error, req, res, next);
            return;
          }
          sendError(res, result.error);
          return;
        }
        req.sigilen = result.auth;
        next();
      })
      .catch((err: unknown) => {
        next(err instanceof Error ? err : new Error("authentication failed"));
      });
  };
}

/** Requires scopes on `req.sigilen`. Without sigilenAuth first → 401. */
export function requireScopes(
  scopes: string | readonly string[],
  options: { match?: "all" | "any" } = {},
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const auth = req.sigilen ?? null;
    if (auth === null) {
      sendError(
        res,
        new SigilenAuthError({
          code: "invalid_request",
          status: 401,
          reason: "no_credentials",
          headers: { "www-authenticate": "Bearer" },
        }),
      );
      return;
    }
    const error = checkScopes(auth, scopes, options.match ?? "all");
    if (error !== null) {
      sendError(res, error);
      return;
    }
    next();
  };
}

export function getAuth(req: Request): AuthContext | null {
  return req.sigilen ?? null;
}
