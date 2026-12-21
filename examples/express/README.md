# Example: Express API protected by Sigilen

## Register the API in Sigilen

1. In your Sigilen tenant, register an **API / resource** with an audience — any absolute URI works (`https://api.example.com` or `urn:orders:api`); it becomes `SIGILEN_AUDIENCE`. The RFC 9728 metadata route is only served for an `https` audience hosted here (or `http` on loopback); for a non-URL audience, set `resourceMetadataUrl` explicitly or go without discovery.
2. Define scopes `orders:read`, `orders:write`, `admin`.
3. Configure a client that can obtain tokens for this resource.

## Run

```sh
cp .env.example .env   # fill in SIGILEN_ISSUER and SIGILEN_AUDIENCE
npm install
npm run dev
```

## Try it

```sh
TOKEN=eyJ...   # an access token for SIGILEN_AUDIENCE
curl http://localhost:3000/health
curl http://localhost:3000/.well-known/oauth-protected-resource
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/me
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/orders
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/orders
curl http://localhost:3000/api/feed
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

`SIGILEN_ISSUER` · `SIGILEN_AUDIENCE` · `SIGILEN_DPOP_MODE` (optional) · `SIGILEN_BASE_URL` (public origin for DPoP `htu` behind a proxy; preferred over `trust proxy`) · `PORT`.
