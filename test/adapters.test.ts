import assert from "node:assert/strict";
import { describe, it, before, after } from "node:test";
import { Hono } from "hono";
import express from "express";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { sigilenAuth as honoAuth, requireScopes as honoScopes, getAuth as honoGetAuth, protectedResourceMetadata as honoMetadata } from "../src/hono.js";
import { sigilenAuth as expressAuth, requireScopes as expressScopes, getAuth as expressGetAuth, protectedResourceMetadata as expressMetadata } from "../src/express.js";
import { createSigilenApi } from "../src/index.js";
import { AUDIENCE, ISSUER, createIssuer, signToken, type FakeIssuer } from "./issuer.js";

let issuer: FakeIssuer;

before(async () => {
  issuer = await createIssuer();
});

describe("RS-40 Hono adapter", () => {
  it("RS-40 sets the sigilen variable and serves the context", async () => {
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.use("/api/*", honoAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }));
    app.get("/api/me", (c) => {
      const auth = honoGetAuth(c);
      return c.json({ sub: auth?.subject, binding: auth?.binding });
    });
    const token = await signToken(issuer, {});
    const res = await app.request("http://localhost/api/me", {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body["sub"], "user-1");
    assert.deepEqual(body["binding"], { type: "bearer" });
  });

  it("RS-40 optional auth and requireScopes", async () => {
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.use("/api/*", honoAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }, { optional: true }));
    app.get("/api/feed", (c) => c.json({ user: honoGetAuth(c)?.subject ?? "anonymous" }));
    app.get("/api/orders", honoScopes("orders:read"), (c) => c.json({ ok: true }));
    const anon = await app.request("http://localhost/api/feed");
    assert.equal((await anon.json() as Record<string, unknown>)["user"], "anonymous");
    const token = await signToken(issuer, { scope: "orders:read" });
    const scoped = await app.request("http://localhost/api/orders", {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(scoped.status, 200);
    const forbidden = await app.request("http://localhost/api/orders", {
      headers: { authorization: `Bearer ${await signToken(issuer, { scope: "nothing" })}` },
    });
    assert.equal(forbidden.status, 403);
  });

  it("RS-40 requireScopes without auth returns 401", async () => {
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.get("/api/admin", honoScopes("admin"), (c) => c.json({ ok: true }));
    const res = await app.request("http://localhost/api/admin");
    assert.equal(res.status, 401);
  });

  it("RS-40 memoizes env-function configs", async () => {
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.use(
      "/api/*",
      honoAuth((c) => {
        const env = c.env as Record<string, string>;
        return { issuer: env["ISS"] ?? "", audience: env["AUD"] ?? "", fetch: issuer.fetch };
      }),
    );
    app.get("/api/me", (c) => c.json({ sub: honoGetAuth(c)?.subject }));
    const token = await signToken(issuer, {});
    const env = { ISS: ISSUER, AUD: AUDIENCE };
    const r1 = await app.request("http://localhost/api/me", { headers: { authorization: `Bearer ${token}` } }, env);
    const r2 = await app.request("http://localhost/api/me", { headers: { authorization: `Bearer ${token}` } }, env);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
  });

  it("RS-40 function configs with different fetch identities get different instances", async () => {
    let aCalls = 0;
    let bCalls = 0;
    const fetchA: typeof fetch = (i, init) => {
      aCalls += 1;
      return issuer.fetch(i, init);
    };
    const fetchB: typeof fetch = (i, init) => {
      bCalls += 1;
      return issuer.fetch(i, init);
    };
    const which = { f: fetchA };
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.use(
      "/api/*",
      honoAuth((c) => {
        const env = c.env as Record<string, string>;
        return { issuer: env["ISS"] ?? "", audience: env["AUD"] ?? "", fetch: env["W"] === "b" ? fetchB : which.f };
      }),
    );
    app.get("/api/me", (c) => c.json({ ok: true }));
    const env = { ISS: ISSUER, AUD: AUDIENCE, W: "a" };
    const token = await signToken(issuer, {});
    await app.request("http://localhost/api/me", { headers: { authorization: `Bearer ${token}` } }, env);
    assert.ok(aCalls > 0);
    assert.equal(bCalls, 0);
    await app.request("http://localhost/api/me", { headers: { authorization: `Bearer ${token}` } }, { ...env, W: "b" });
    assert.ok(bCalls > 0);
  });

  it("RS-40 the same object config shares one SigilenApi across middlewares", async () => {
    const shared = await createIssuer();
    const config = { issuer: ISSUER, audience: AUDIENCE, fetch: shared.fetch };
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.get("/a", honoAuth(config), (c) => c.json({}));
    app.get("/b", honoAuth(config), (c) => c.json({}));
    const token = await signToken(shared, {});
    await app.request("http://localhost/a", { headers: { authorization: `Bearer ${token}` } });
    await app.request("http://localhost/b", { headers: { authorization: `Bearer ${token}` } });
    assert.equal(shared.callCounts.get(`${ISSUER}/.well-known/openid-configuration`), 1);
    assert.equal(shared.callCounts.get(`${ISSUER}/.well-known/jwks.json`), 1);
  });

  it("RS-40 sigilenAuth with introspect but no introspection config throws TypeError", () => {
    assert.throws(
      () => honoAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }, { introspect: true }),
      TypeError,
    );
    const api = createSigilenApi({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch });
    assert.throws(() => honoAuth(api, { introspect: true }), TypeError);
  });

  it("RS-40 onError receives the SigilenAuthError", async () => {
    const app = new Hono<{ Variables: { sigilen: unknown } }>();
    app.use(
      "/api/*",
      honoAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }, {
        onError: (error, c) => c.json({ code: error.code }, error.status as 401),
      }),
    );
    app.get("/api/me", (c) => c.json({}));
    const res = await app.request("http://localhost/api/me");
    assert.equal(res.status, 401);
    assert.equal(((await res.json()) as Record<string, unknown>)["code"], "invalid_request");
  });
});

describe("RS-41 Express adapter", () => {
  let server: Server;
  let base: string;

  before(async () => {
    const app = express();
    app.get("/api/me", expressAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }), (req, res) => {
      const auth = expressGetAuth(req);
      res.json({ sub: auth?.subject, same: req.sigilen === auth });
    });
    app.get(
      "/api/orders",
      expressAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }),
      expressScopes("orders:read"),
      (_req, res) => res.json({ ok: true }),
    );
    app.get("/api/feed", expressAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }, { optional: true }), (req, res) => {
      res.json({ user: expressGetAuth(req)?.subject ?? "anonymous" });
    });
    const realApi = createSigilenApi({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch });
    const throwingApi: typeof realApi = {
      ...realApi,
      authenticate: () => Promise.reject(new RangeError("unexpected")),
    };
    app.get("/api/boom", expressAuth(throwingApi), (_req, res) => res.json({}));
    // eslint-disable-next-line
    app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      res.status(500).json({ err: err.name });
    });
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => resolve());
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(() => {
    server?.close();
  });

  it("RS-41 serves a valid token and sets req.sigilen", async () => {
    const token = await signToken(issuer, {});
    const res = await fetch(`${base}/api/me`, { headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body["sub"], "user-1");
    assert.equal(body["same"], true);
  });
  it("RS-41 returns error status and headers", async () => {
    const res = await fetch(`${base}/api/me`);
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer/);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const forbidden = await fetch(`${base}/api/orders`, {
      headers: { authorization: `Bearer ${await signToken(issuer, { scope: "none" })}` },
    });
    assert.equal(forbidden.status, 403);
  });
  it("RS-41 optional route works anonymously and signed-in", async () => {
    assert.equal(((await (await fetch(`${base}/api/feed`)).json()) as Record<string, unknown>)["user"], "anonymous");
    const res = await fetch(`${base}/api/feed`, {
      headers: { authorization: `Bearer ${await signToken(issuer, { subject: "u2" })}` },
    });
    assert.equal(((await res.json()) as Record<string, unknown>)["user"], "u2");
  });
  it("RS-41 sigilenAuth with introspect but no introspection config throws TypeError", () => {
    assert.throws(
      () => expressAuth({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch }, { introspect: true }),
      TypeError,
    );
    const api = createSigilenApi({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch });
    assert.throws(() => expressAuth(api, { introspect: true }), TypeError);
  });
  it("RS-41 passes unexpected errors to next(err)", async () => {
    const res = await fetch(`${base}/api/boom`, { headers: { authorization: "Bearer a.b.c" } });
    assert.equal(res.status, 500);
  });
});

describe("RS-31 adapter protected-resource metadata", () => {
  const metaAudience = "https://api.acme.example";

  function honoMetadataApp(extra: Record<string, unknown> = {}) {
    const app = new Hono();
    const handler = honoMetadata({ issuer: ISSUER, audience: metaAudience, fetch: issuer.fetch, ...extra });
    app.get("/.well-known/oauth-protected-resource", handler);
    app.get("/.well-known/oauth-protected-resource/*", handler);
    return app;
  }

  it("RS-31 Hono serves the document with the configured DPoP fields", async () => {
    const res = await honoMetadataApp().request("http://localhost/.well-known/oauth-protected-resource");
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "public, max-age=300");
    const doc = (await res.json()) as Record<string, unknown>;
    assert.equal(doc["resource"], metaAudience);
    assert.ok(Array.isArray(doc["dpop_signing_alg_values_supported"]));
    assert.equal(doc["dpop_bound_access_tokens_required"], undefined);
    const required = await honoMetadataApp({ dpop: { mode: "required" } }).request(
      "http://localhost/.well-known/oauth-protected-resource",
    );
    assert.equal(((await required.json()) as Record<string, unknown>)["dpop_bound_access_tokens_required"], true);
  });

  it("RS-31 Hono answers 404 off the resource's path and on a query mismatch", async () => {
    assert.equal(
      (await honoMetadataApp().request("http://localhost/.well-known/oauth-protected-resource/elsewhere")).status,
      404,
    );
    const app = new Hono();
    const handler = honoMetadata({ issuer: ISSUER, audience: `${metaAudience}/orders?tenant=a`, fetch: issuer.fetch });
    app.get("/.well-known/oauth-protected-resource", handler);
    app.get("/.well-known/oauth-protected-resource/*", handler);
    assert.equal(
      (await app.request("http://localhost/.well-known/oauth-protected-resource/orders?tenant=a")).status,
      200,
    );
    assert.equal(
      (await app.request("http://localhost/.well-known/oauth-protected-resource/orders")).status,
      404,
    );
  });

  it("RS-31 Hono 404s for a URN audience without throwing", async () => {
    const app = new Hono();
    const handler = honoMetadata({ issuer: ISSUER, audience: "urn:orders:api", fetch: issuer.fetch });
    app.get("/.well-known/oauth-protected-resource", handler);
    const res = await app.request("http://localhost/.well-known/oauth-protected-resource");
    assert.equal(res.status, 404);
  });

  it("RS-31 Hono works with a per-request function config", async () => {
    const app = new Hono<{ Bindings: { AUDIENCE: string } }>();
    const handler = honoMetadata((c) => ({
      issuer: ISSUER,
      audience: c.env.AUDIENCE,
      fetch: issuer.fetch,
    }));
    app.get("/.well-known/oauth-protected-resource", handler);
    const res = await app.request("http://localhost/.well-known/oauth-protected-resource", {}, { AUDIENCE: metaAudience });
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as Record<string, unknown>)["resource"], metaAudience);
  });

  it("RS-31 Express serves the document and falls through on a mismatch", async () => {
    const app = express();
    const handler = expressMetadata({ issuer: ISSUER, audience: metaAudience, fetch: issuer.fetch });
    app.get("/.well-known/oauth-protected-resource", handler);
    app.get("/.well-known/oauth-protected-resource/*splat", handler);
    app.get("/.well-known/oauth-protected-resource/*splat", (_req, res) => res.status(404).send("fell through"));
    app.use((_req, res) => res.status(404).send("fallthrough"));
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const get = (path: string) => fetch(`${base}${path}`, { headers: { connection: "close" } });
    try {
      const res = await get("/.well-known/oauth-protected-resource");
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("cache-control"), "public, max-age=300");
      const doc = (await res.json()) as Record<string, unknown>;
      assert.equal(doc["resource"], metaAudience);
      assert.ok(Array.isArray(doc["dpop_signing_alg_values_supported"]));
      const miss = await get("/.well-known/oauth-protected-resource/elsewhere");
      assert.equal(miss.status, 404);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("RS-31 Express matches the resource query and 404s a URN audience", async () => {
    const app = express();
    const handler = expressMetadata({ issuer: ISSUER, audience: `${metaAudience}/orders?tenant=a`, fetch: issuer.fetch });
    app.get("/.well-known/oauth-protected-resource/*splat", handler);
    const urn = express();
    urn.get("/.well-known/oauth-protected-resource", expressMetadata({ issuer: ISSUER, audience: "urn:orders:api", fetch: issuer.fetch }));
    const server = app.listen(0, "127.0.0.1");
    const urnServer = urn.listen(0, "127.0.0.1");
    await Promise.all([
      new Promise<void>((resolve) => server.once("listening", resolve)),
      new Promise<void>((resolve) => urnServer.once("listening", resolve)),
    ]);
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const urnBase = `http://127.0.0.1:${(urnServer.address() as AddressInfo).port}`;
    const get = (path: string, root = base) => fetch(`${root}${path}`, { headers: { connection: "close" } });
    try {
      assert.equal((await get("/.well-known/oauth-protected-resource/orders?tenant=a")).status, 200);
      assert.equal((await get("/.well-known/oauth-protected-resource/orders")).status, 404);
      assert.equal((await get("/.well-known/oauth-protected-resource", urnBase)).status, 404);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => server.close(() => resolve())),
        new Promise<void>((resolve) => urnServer.close(() => resolve())),
      ]);
    }
  });
});
