# Changelog

## 0.1.0-alpha.0

First release of `@sigilen/api`: Sigilen access-token verification for resource servers.

- Fetch-API core `createSigilenApi`: RFC 9068 `at+jwt` verification, exclusive audience, ES256/RS256/PS256
- DPoP (RFC 9449): allowed/required/disabled, proof checks, replay cache, nonce hooks
- Optional RFC 7662 introspection per route
- RFC 9728 protected-resource metadata + `resource_metadata` challenges
- RFC 6750/9470 `WWW-Authenticate` challenges incl. `insufficient_scope`, `acr_values`, `max_age`
- Hono adapter (`@sigilen/api/hono`) and Express adapter (`@sigilen/api/express`), `requireScopes`, `getAuth`
- Samples: `examples/hono` (Node + Cloudflare Workers), `examples/express`
- DPoP server nonce is verified from the proof's `nonce` claim (RFC 9449 §8/§9)
- RFC 9728 metadata emits `dpop_signing_alg_values_supported` / `dpop_bound_access_tokens_required`
- Discovery and JWKS resolve independently; concurrent first requests share one discovery fetch
