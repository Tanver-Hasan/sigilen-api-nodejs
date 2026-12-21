import express from "express";
import type { SigilenApiOptions } from "@sigilen/api";
import { createSigilenApi, protectedResourceMetadataPath, protectedResourceMetadataUrl } from "@sigilen/api";
import { sigilenAuth, requireScopes, getAuth } from "@sigilen/api/express";

export interface ExampleEnv {
  issuer: string;
  audience: string;
  dpopMode?: "allowed" | "required" | "disabled";
  baseUrl?: string;
}

export function createApp(config: ExampleEnv): express.Express {
  // An audience can be any absolute URI (e.g. urn:orders:api); only an http(s)
  // URL can publish an RFC 9728 document, so check before advertising it.
  let metadataUrl: string | null = null;
  try {
    metadataUrl = protectedResourceMetadataUrl(config.audience);
  } catch (e) {
    if (!(e instanceof TypeError)) throw e;
  }
  const options: SigilenApiOptions = {
    issuer: config.issuer,
    audience: config.audience,
    // Advertise the RFC 9728 document in every challenge (resource = the API audience).
    ...(metadataUrl !== null ? { resourceMetadataUrl: metadataUrl } : {}),
    ...(config.dpopMode !== undefined ? { dpop: { mode: config.dpopMode } } : {}),
  };
  // One SigilenApi shared by every route (and its discovery/JWKS caches).
  const api = createSigilenApi(options);
  const auth = (opts: Parameters<typeof sigilenAuth>[1] = {}) =>
    sigilenAuth(api, { baseUrl: config.baseUrl, ...opts });

  const app = express();

  app.get("/health", (_req, res) => res.json({ ok: true }));

  if (metadataUrl !== null) {
    const audienceSearch = new URL(config.audience).search;
    app.get(protectedResourceMetadataPath(config.audience), (req, res) => {
      // protectedResourceMetadataPath drops the query; match it here.
      if (new URL(req.originalUrl, "http://localhost").search !== audienceSearch) {
        res.status(404).end();
        return;
      }
      res.json(
        api.protectedResourceMetadata({
          resource: config.audience,
          scopesSupported: ["orders:read", "orders:write", "admin"],
          resourceName: "Example Orders API",
        }),
      );
    });
  }

  app.get("/api/me", auth(), (req, res) => {
    const authCtx = getAuth(req);
    res.json({
      sub: authCtx?.subject,
      client_id: authCtx?.clientId,
      scopes: [...(authCtx?.scopes ?? [])],
      organization: authCtx?.organization ?? null,
      binding: authCtx?.binding,
    });
  });

  app.get("/api/orders", auth(), requireScopes("orders:read"), (_req, res) => {
    res.json({ orders: [{ id: "ord_1", total: 42 }] });
  });

  app.post("/api/orders", auth(), requireScopes("orders:write"), (_req, res) => {
    res.status(201).json({ created: "ord_2" });
  });

  app.get("/api/feed", auth({ optional: true }), (req, res) => {
    const authCtx = getAuth(req);
    res.json(authCtx === null ? { feed: "anonymous" } : { feed: `for ${authCtx.subject}` });
  });

  app.get("/api/admin", auth(), requireScopes("admin"), (_req, res) => {
    res.json({ admin: true });
  });

  return app;
}

if (process.env["SIGILEN_EXAMPLE_NO_LISTEN"] !== "1") {
  const issuer = process.env["SIGILEN_ISSUER"] ?? "";
  const audience = process.env["SIGILEN_AUDIENCE"] ?? "";
  if (issuer === "" || audience === "") {
    console.error("Set SIGILEN_ISSUER and SIGILEN_AUDIENCE (see .env.example)");
    process.exit(1);
  }
  const dpopMode = process.env["SIGILEN_DPOP_MODE"];
  const port = Number(process.env["PORT"] ?? 3000);
  const app = createApp({
    issuer,
    audience,
    ...(dpopMode === "allowed" || dpopMode === "required" || dpopMode === "disabled"
      ? { dpopMode }
      : {}),
    ...(process.env["SIGILEN_BASE_URL"] !== undefined ? { baseUrl: process.env["SIGILEN_BASE_URL"] } : {}),
  });
  app.listen(port, () => {
    console.log(`listening on http://localhost:${port}`);
  });
}
