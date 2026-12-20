import { Hono } from "hono";
import { buildProtectedResourceMetadata, protectedResourceMetadataPath } from "@sigilen/api";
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

/** Advertise the RFC 9728 document in every challenge (resource = the API audience). */
function withResourceMetadata(options: SigilenApiOptions): SigilenApiOptions {
  if (options.resourceMetadataUrl !== undefined) return options;
  const resource = firstAudience(options);
  return {
    ...options,
    resourceMetadataUrl: new URL(protectedResourceMetadataPath(resource), resource).toString(),
  };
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

  app.get("/.well-known/oauth-protected-resource", (c) => {
    const options = optionsFor(c);
    return c.json(
      buildProtectedResourceMetadata({
        resource: firstAudience(options),
        issuer: options.issuer,
        scopesSupported: ["orders:read", "orders:write", "admin"],
        resourceName: "Example Orders API",
      }),
    );
  });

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
