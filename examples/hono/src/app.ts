import { Hono } from "hono";
import { buildProtectedResourceMetadata, protectedResourceMetadataPath, protectedResourceMetadataUrl } from "@sigilen/api";
import type { SigilenApiOptions } from "@sigilen/api";
import { sigilenAuth, requireScopes, getAuth } from "@sigilen/api/hono";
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
  const optionsFor = (c: Context): SigilenApiOptions =>
    typeof wrapped === "function" ? wrapped(c) : wrapped;

  const app = new Hono<{ Variables: SigilenVariables }>();
  // One middleware instance (and one SigilenApi) shared by every route.
  const auth = sigilenAuth(wrapped);
  const optionalAuth = sigilenAuth(wrapped, { optional: true });

  app.get("/health", (c) => c.json({ ok: true }));

  const metadata = (c: Context) => {
    const options = optionsFor(c);
    const audience = firstAudience(options);
    let expectedPath: string;
    let expectedSearch: string;
    try {
      // The route matches any well-known path; the audience decides which one
      // (including its query, which protectedResourceMetadataPath drops).
      expectedPath = protectedResourceMetadataPath(audience);
      expectedSearch = new URL(audience).search;
    } catch {
      return c.notFound();
    }
    const url = new URL(c.req.url);
    if (url.pathname !== expectedPath || url.search !== expectedSearch) return c.notFound();
    return c.json(
      buildProtectedResourceMetadata({
        resource: audience,
        issuer: options.issuer,
        scopesSupported: ["orders:read", "orders:write", "admin"],
        resourceName: "Example Orders API",
      }),
    );
  };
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

export { protectedResourceMetadataPath };
