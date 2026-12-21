import { Hono } from "hono";
import { protectedResourceMetadataUrl } from "@sigilen/api";
import type { SigilenApiOptions } from "@sigilen/api";
import { sigilenAuth, requireScopes, getAuth, protectedResourceMetadata } from "@sigilen/api/hono";
import type { SigilenVariables } from "@sigilen/api/hono";
import type { Context } from "hono";

export interface ExampleConfig {
  issuer: string;
  audience: string;
  dpopMode?: "allowed" | "required" | "disabled";
}

function firstAudience(options: SigilenApiOptions): string {
  return typeof options.audience === "string" ? options.audience : (options.audience[0] ?? "");
}

/**
 * Advertise the RFC 9728 document in every challenge (resource = the API
 * audience). An audience can be any absolute URI — a non-URL audience such as
 * a URN verifies fine but cannot publish a document, so nothing is advertised.
 */
function metadataUrlFor(options: SigilenApiOptions): string | null {
  try {
    return protectedResourceMetadataUrl(firstAudience(options));
  } catch (e) {
    if (e instanceof TypeError) return null;
    throw e;
  }
}

function withResourceMetadata(options: SigilenApiOptions): SigilenApiOptions {
  if (options.resourceMetadataUrl !== undefined) return options;
  const metadataUrl = metadataUrlFor(options);
  if (metadataUrl === null) return options;
  return { ...options, resourceMetadataUrl: metadataUrl };
}

export function createApp(config: SigilenApiOptions | ((c: Context) => SigilenApiOptions)) {
  const wrapped: SigilenApiOptions | ((c: Context) => SigilenApiOptions) =
    typeof config === "function" ? (c) => withResourceMetadata(config(c)) : withResourceMetadata(config);

  const app = new Hono<{ Variables: SigilenVariables }>();
  // One middleware instance (and one SigilenApi) shared by every route.
  const auth = sigilenAuth(wrapped);
  const optionalAuth = sigilenAuth(wrapped, { optional: true });

  app.get("/health", (c) => c.json({ ok: true }));

  // The adapter middleware matches the request's path and query against the
  // audience's metadata URL and 404s otherwise (a non-URL audience such as a
  // URN never matches), so it can be mounted on the well-known prefix.
  const metadata = protectedResourceMetadata(wrapped, {
    scopesSupported: ["orders:read", "orders:write", "admin"],
    resourceName: "Example Orders API",
  });
  app.get("/.well-known/oauth-protected-resource", metadata);
  app.get("/.well-known/oauth-protected-resource/*", metadata);

  app.get("/api/me", auth, (c) => {
    const authCtx = getAuth(c);
    return c.json({
      sub: authCtx?.subject,
      client_id: authCtx?.clientId,
      scopes: [...(authCtx?.scopes ?? [])],
      organization: authCtx?.organization ?? null,
      binding: authCtx?.binding,
    });
  });

  app.get("/api/orders", auth, requireScopes("orders:read"), (c) => {
    return c.json({ orders: [{ id: "ord_1", total: 42 }] });
  });

  app.post("/api/orders", auth, requireScopes("orders:write"), (c) => {
    return c.json({ created: "ord_2" }, 201);
  });

  app.get("/api/feed", optionalAuth, (c) => {
    const authCtx = getAuth(c);
    return c.json(authCtx === null ? { feed: "anonymous" } : { feed: `for ${authCtx.subject}` });
  });

  app.get("/api/admin", auth, requireScopes("admin"), (c) => {
    return c.json({ admin: true });
  });

  return app;
}
