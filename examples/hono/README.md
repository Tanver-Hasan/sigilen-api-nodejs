# Example: Hono API protected by Sigilen

Runs the same routes on Node (`@hono/node-server`) and on Cloudflare Workers (`wrangler dev`).

## Register the API in Sigilen

1. In your Sigilen tenant, register an **API / resource** with an audience — any absolute URI works (`https://api.example.com` or `urn:orders:api`); it becomes `SIGILEN_AUDIENCE`. The RFC 9728 metadata route is only served for an `https` audience hosted here (or `http` on loopback); for a non-URL audience, set `resourceMetadataUrl` explicitly or go without discovery.
2. Define scopes `orders:read`, `orders:write`, `admin`.
3. Configure a client that can obtain tokens for this resource (e.g. a SPA with the browser SDK, or a machine client).

## Run on Node

```sh
cp .env.example .env   # fill in SIGILEN_ISSUER and SIGILEN_AUDIENCE
npm install
npm run dev
```

## Run on Cloudflare Workers

```sh
cp .dev.vars.example .dev.vars   # fill in SIGILEN_ISSUER and SIGILEN_AUDIENCE
npm install
npm run dev:worker
```

## Try it

```sh
TOKEN=eyJ...   # an access token for SIGILEN_AUDIENCE
curl http://localhost:3000/health
curl http://localhost:3000/.well-known/oauth-protected-resource
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/me
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/orders
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/orders
curl http://localhost:3000/api/feed                     # anonymous
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/feed
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/admin
```

## Routes

| Route | Auth |
|---|---|
| GET `/health` | public |
| GET `/.well-known/oauth-protected-resource` | public (RFC 9728) |
| GET `/api/me` | Bearer or DPoP token |
| GET `/api/orders` | scope `orders:read` |
| POST `/api/orders` | scope `orders:write` |
| GET `/api/feed` | optional |
| GET `/api/admin` | scope `admin` |

## Environment

`SIGILEN_ISSUER` · `SIGILEN_AUDIENCE` · `SIGILEN_DPOP_MODE` (`allowed` | `required` | `disabled`, optional) · `PORT` (Node only).

On Workers, the DPoP replay cache is per isolate — plug a shared `ReplayCache` for production.
