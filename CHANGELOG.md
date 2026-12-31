# Changelog

## Unreleased

- #8: install the built GitHub archive instead of the source repository. Add API guides, include the reporting policy and check all three entry points before release.

## 0.1.0-alpha.0

First release of `@sigilen/api`: Sigilen access-token verification for resource servers.

- Added `protectedResourceMetadataUrl(resource)`: the absolute RFC 9728 document URL, derived exactly as Sigilen does — the resource's path appended to the well-known path (trailing slash preserved), query kept.
- Added adapter export `protectedResourceMetadata(config, options?)` (`@sigilen/api/hono` and `@sigilen/api/express`): serves the RFC 9728 document built from the SDK config — including `dpop_signing_alg_values_supported`/`dpop_bound_access_tokens_required` — with `Cache-Control: public, max-age=300`, answering 404/`next()` unless the request's path and query match the resource's metadata URL.
- Behavior changes: the metadata document now emits `resource` byte-for-byte (no URL normalization, so no trailing slash is added); `protectedResourceMetadataPath` preserves a trailing slash and returns the pathname only (match a resource query in your route); `resourceMetadataUrl` may carry a query; metadata validation errors say why and never echo the input.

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
