# @sigilen/api — Sigilen API protection for Node.js

Verify Sigilen access tokens on your API in Node.js, Bun, Deno and Cloudflare Workers. Framework-agnostic Fetch-API core plus thin adapters for **Hono** (Node, Cloudflare Workers, Deno, Bun) and **Express**.

- RFC 9068 JWT access tokens (`typ: at+jwt`), `ES256`/`RS256`/`PS256`, issuer + audience mandatory
- Exclusive audience by default (the token may also carry `{issuer}/userinfo`, nothing else)
- DPoP (RFC 9449): `allowed` / `required` / `disabled`, proof validation, replay cache, nonce provider
- Optional RFC 7662 introspection for calls that must see revocation immediately
- RFC 9728 protected-resource metadata document and `resource_metadata` in challenges
- RFC 6750 / 9470 `WWW-Authenticate` challenges (`insufficient_scope`, `acr_values`, `max_age`)
- Errors carry a generic client message; detail lives in `error.reason` for your logs. Tokens are never echoed.

## Install

Install the built GitHub prerelease in an ESM application and commit the lockfile. A Git checkout does not include `dist/`.

```sh
npm install https://github.com/Tanver-Hasan/sigilen-api-nodejs/releases/download/v0.1.0-alpha.0/sigilen-api-0.1.0-alpha.0.tgz
```

`jose` is the only runtime dependency. `hono` and `express` are optional peer dependencies — install whichever your server uses.

[API guides](docs/wiki/Home.md) | [Runnable quickstart](docs/wiki/Quickstart.md) | [Verification and deployment](docs/wiki/Deployment.md)

## Quick start

### Hono on Node

```ts
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { sigilenAuth, requireScopes, getAuth } from "@sigilen/api/hono";

const app = new Hono();
const config = { issuer: "https://<tenant>.sigilen.example", audience: "https://api.example.com" };

app.get("/api/me", sigilenAuth(config), (c) => {
  const auth = getAuth(c);
  return c.json({ sub: auth?.subject, scopes: [...(auth?.scopes ?? [])] });
});

app.get("/api/orders", sigilenAuth(config), requireScopes("orders:read"), (c) => c.json({ orders: [] }));

serve({ fetch: app.fetch, port: 3000 });
```

### Hono on Cloudflare Workers

Pass a function so each isolate builds the API from its env bindings (memoized per config; function-valued options like `fetch`/`onEvent`/`replayCache`/`nonce` must be module-level constants for the memoization to see them as the same config):

```ts
import { Hono } from "hono";
import { sigilenAuth, getAuth } from "@sigilen/api/hono";

const app = new Hono();
app.get(
  "/api/me",
  sigilenAuth((c) => ({
    issuer: c.env.SIGILEN_ISSUER,
    audience: c.env.SIGILEN_AUDIENCE,
  })),
  (c) => c.json({ sub: getAuth(c)?.subject }),
);
export default app;
```

### Express

```ts
import express from "express";
import { sigilenAuth, requireScopes, getAuth } from "@sigilen/api/express";

const app = express();
const config = { issuer: "https://<tenant>.sigilen.example", audience: "https://api.example.com" };

app.get("/api/orders", sigilenAuth(config), requireScopes("orders:read"), (req, res) => {
  res.json({ sub: getAuth(req)?.subject });
});
```

The DPoP `htu` check needs the request's public URL. Express derives it from `req.protocol` + `Host`; behind a reverse proxy either enable `trust proxy` or pass `{ baseUrl: "https://api.example.com" }` (recommended).

### Plain Fetch / Workers without Hono

```ts
import { createSigilenApi } from "@sigilen/api";

const api = createSigilenApi({ issuer, audience });

export default {
  async fetch(request: Request): Promise<Response> {
    const result = await api.authenticate(request, { scopes: "orders:read" });
    if (!result.ok) return result.error.toResponse();
    return Response.json({ sub: result.auth?.subject });
  },
};
```

## Options (`createSigilenApi`)

| Option | Default | Notes |
|---|---|---|
| `issuer` | — (required) | https; http only for `localhost`/`127.0.0.1`/`[::1]` |
| `audience` | — (required) | string or list; token `aud` must contain one |
| `jwksUri` | discovery | skips discovery when set (introspection still reads it) |
| `algorithms` | `["ES256","RS256","PS256"]` | `HS*`/`none` are rejected at construction |
| `clockToleranceSeconds` | `30` | 0–120 |
| `allowAdditionalAudiences` | `false` | `false` ⇒ only `{issuer}/userinfo` may accompany the audience |
| `dpop.mode` | `"allowed"` | `required` refuses Bearer; `disabled` refuses DPoP |
| `dpop.proofMaxAgeSeconds` | `300` | proof `iat` freshness window |
| `dpop.algorithms` | `ES256/384/512, RS256/384/512` | `none`/`HS*` rejected |
| `dpop.replayCache` | in-memory (10k) | plug a shared cache on Workers (see security notes) |
| `dpop.nonce` | — | `{ issue(), verify(nonce) }` ⇒ `use_dpop_nonce` flow |
| `introspection` | — | `{ clientId, clientSecret }`, `client_secret_basic` |
| `resourceMetadataUrl` | — | added to every challenge (RFC 9728); https (http on loopback), no userinfo/fragment, a query is allowed |
| `fetch` | global `fetch` | used for discovery, JWKS and introspection |
| `timeoutMs` | `5000` | `AbortSignal.timeout` on every outbound call |
| `onEvent` | — | `{event, code?, reason?}`; never tokens or claims |

### Per-request options (`authenticate` / middleware)

`optional` · `scopes` · `scopeMatch` (`"all"` | `"any"`) · `acrValues` · `maxAgeSeconds` · `introspect`

## `AuthContext`

`subject`, `clientId`, `issuer`, `audience`, `scopes`, `hasScope()`, `permissions`, `roles`, `groups`, `organization`, `actor` + `delegationChain` (RFC 8693 `act`), `binding` (`bearer` or `{type:"dpop",jkt}`), `acr`, `amr`, `authTime`, `sessionId`, `tokenId`, `issuedAt`, `expiresAt`, `claims`. Frozen; never contains the raw token.

## Errors

`SigilenAuthError`: `code`, `status`, `reason` (machine-readable, log this), `headers`, `description` (generic, safe for clients), `toJSON()`, `toResponse()`.

| Case | status | code |
|---|---|---|
| No credentials | 401 | `invalid_request` (challenge without `error`) |
| Malformed/duplicated header | 400 | `invalid_request` |
| Any token check fails | 401 | `invalid_token` |
| DPoP proof invalid/replay | 401 | `invalid_dpop_proof` |
| Nonce required | 401 | `use_dpop_nonce` (+ `DPoP-Nonce`) |
| Missing scope | 403 | `insufficient_scope` (`scope="..."`) |
| Step-up (acr/max_age) | 401 | `insufficient_user_authentication` |
| Discovery failed | 503 | `discovery_failed` |
| JWKS unavailable | 503 | `jwks_unavailable` |
| Introspection transport | 503 | `network_error` |

## DPoP

Send `Authorization: DPoP <token>` with a `DPoP:` proof header. A token with `cnf.jkt` **must** use the DPoP scheme (Bearer is a downgrade and is refused). A nonce-enabled deployment gets `use_dpop_nonce` + `DPoP-Nonce`; the client retries with the nonce as a `nonce` claim inside a fresh proof (RFC 9449 §8/§9 — `DPoP-Nonce` is only ever a response header).

## Introspection

Local JWT validation is the default — Sigilen access tokens are self-contained. Enable `introspect: true` per route only for calls that must observe revocation immediately (e.g. high-value writes); each such request costs a `POST /introspect` with `client_secret_basic`. The endpoint must live on the issuer origin.

## RFC 9728 metadata

```ts
api.protectedResourceMetadata({ resource: "https://api.example.com", scopesSupported: ["orders:read"] });
protectedResourceMetadataUrl("https://api.example.com/mcp?tenant=a");
// https://api.example.com/.well-known/oauth-protected-resource/mcp?tenant=a
protectedResourceMetadataPath("https://api.example.com/mcp"); // /.well-known/oauth-protected-resource/mcp

// The document carries resource (emitted byte-for-byte), authorization_servers,
// scopes_supported, dpop_signing_alg_values_supported (unless dpop.mode is
// "disabled") and dpop_bound_access_tokens_required (when mode is "required").
```

Both adapters ship a ready-made `protectedResourceMetadata` handler (`@sigilen/api/hono`, `@sigilen/api/express`). It builds the document from the SDK config — including the DPoP fields — and answers only when the request's path *and* query match the resource's metadata URL (`c.notFound()` / `next()` otherwise), so it can be mounted on the well-known prefix:

```ts
import { protectedResourceMetadata } from "@sigilen/api/hono"; // or /express

app.get("/.well-known/oauth-protected-resource", protectedResourceMetadata(config, {
  scopesSupported: ["orders:read"],
  resourceName: "Orders API",
}));
// Express 5: "/.well-known/oauth-protected-resource/*splat"
app.get("/.well-known/oauth-protected-resource/*", protectedResourceMetadata(config));
```

`resource` defaults to the first configured audience; `scopesSupported`, `resourceName` and `resourceDocumentation` are optional extras. For a Hono function config (`(c) => options`, e.g. Workers `c.env`) the handler resolves the API per request, like `sigilenAuth`.

The audience itself may be **any absolute URI** — a URN such as `urn:orders:api` verifies tokens like any other audience. Only an `https` URL (or `http` on a loopback host) can publish a metadata document: the three metadata helpers throw a `TypeError` for anything else, the resource's own path is appended to the well-known path with its trailing slash preserved, and its query is kept (match it in your route separately — `protectedResourceMetadataPath` returns the pathname only).

## Security notes

- The in-memory DPoP replay cache is **per isolate** on Workers — plug a shared `ReplayCache` (KV/Durable Object/Redis) for production.
- Behind a proxy, pass `baseUrl` (Hono/Express) so `htu` compares the public URL.
- Keep access-token TTLs short (300–900 s); use `introspect` only where staleness is unacceptable.
- Never log tokens or proofs; the SDK's `onEvent` never carries them either.

## Development

`npm test` · `npm run typecheck` · `npm run build` · `npm run examples:build` · `npm run test:e2e` (set `SIGILEN_E2E_SKIP_WORKERD=1` to skip the workerd target). See [DESIGN.md](./DESIGN.md), [CONTRACT.md](./CONTRACT.md), and samples in `examples/`.
