# DESIGN.md — @sigilen/api

Why this SDK looks the way it does. Read this before changing behavior; update it when a decision changes.

## Shape

A resource server only ever sees a `Request` and answers with a `Response` (or an error object). So the core is a single Fetch-API object — `createSigilenApi(options)` — that `authenticate(request)`s a `RequestLike` and never throws for auth failures. Framework adapters (Hono, Express) are thin shims: they adapt the framework's request/response/context shapes and add no protocol logic. This is the same shape Auth0's `@auth0/auth0-api-js` and Clerk's `authenticateRequest` converged on, and it lets the same package run on Node, Cloudflare Workers, Deno, Bun and the edge.

`verifyAccessToken` exists for callers that already extracted a token; `authenticate` is the entry that also parses headers, enforces the DPoP scheme rules, runs scopes/step-up/introspection, and maps everything to RFC 6750 challenge responses.

## Verification

- Tokens are RFC 9068 JWTs: `typ` `at+jwt` enforced by jose (`jwtVerify` `typ` option), required claims `iss aud exp iat jti sub client_id`, algorithms allow-listed (asymmetric only), 30 s clock tolerance.
- **Exclusive audience by default.** Sigilen issues one resource per token; the only extra `aud` value accepted is `{issuer}/userinfo` (an OIDC sign-in that named the resource gets it). This mirrors the first-party resource-server verifier. `allowAdditionalAudiences` opts out.
- JWKS via `createRemoteJWKSet` with the injected `fetch`, 300 s cache, 30 s refetch cooldown — one JWKS set per `SigilenApi` instance. Unknown `kid` triggers at most one cooldown-bounded refetch.
- Discovery is lazy, cached per instance, and never caches failures. The document's `issuer` must equal the configured issuer; `jwks_uri` must be https (loopback http allowed); `introspection_endpoint` must be on the issuer origin.
- `cnf`: absent ⇒ bearer; exactly `{jkt}` ⇒ DPoP-bound; anything else (e.g. `x5t#S256`) ⇒ `unsupported_binding`. A bound token presented as Bearer is a downgrade and refused; the DPoP scheme with an unbound token is refused.
- DPoP proofs are verified with jose (`EmbeddedJWK`) and WebCrypto for `ath` (SHA-256 → base64url). The embedded JWK must be public. `htu` comparison normalizes scheme/host case and drops the default port; query and fragment are ignored per RFC 9449. Replay keys are `${jkt}:${jti}` in a pluggable `ReplayCache` (default: bounded in-memory map).
- Introspection is opt-in per route and only ever *narrows* acceptance: `active` must be strict `true` and `sub`/`client_id`/`jti`, when present, must equal the local claims. Transport failures are 503, never a pass.

## Errors

Every failure is a `SigilenAuthError` with an RFC 6750/9449/9470 challenge. Client-facing descriptions are generic on purpose — Auth0's verbose `error_description` leaks internals; detail for operators goes in the machine-readable `reason` and the `onEvent` hook instead. Nothing — no code path, no event payload, no log — ever contains token or proof material, and the `AuthContext` never exposes the raw token.

## How other vendors do it

| Vendor / package | Shape | Runtime | What it checks | DPoP | Notes |
|---|---|---|---|---|---|
| Auth0 `@auth0/auth0-api-js` + `@auth0/auth0-express-api` (and older `express-oauth2-jwt-bearer`) | Framework-agnostic core `ApiClient.verifyAccessToken` + per-framework adapters (`requiresAuth`, `scopesInclude` all/any, `claimEquals/Includes/Check`) | Node 20+/22+ | iss, aud, exp, nbf, requiredClaims | allowed/required/disabled, iatOffset 300 s, iatLeeway 30 s; mTLS `cnf.x5t#S256` via `getCertificate` | RFC 9728 metadata builder; `act` helpers (outermost actor for authz, chain for audit); RFC 6750 errors with status+headers; verbose error_description (they warn not for prod); exposes raw token on `req.auth.token` |
| Okta `@okta/jwt-verifier` | Verifier object, `verifyAccessToken(token, expectedAud)` | Node only | signature, exp, iss, aud, `assertClaims` incl. `.includes` | no | kid cache 1 h with rate limit; no middleware, no typ check |
| AWS `aws-jwt-verify` | `JwtVerifier.create({issuer, audience, jwksUri})` | Node 18+, browsers, Lambda@Edge | issuer and audience mandatory, exp/nbf, custom checks | no | zero deps, pluggable JWKS cache/fetcher, `hydrate()`, penalty box, multi-issuer |
| Clerk `@clerk/backend` + `@clerk/express`, `@clerk/hono` | Fetch-API core `authenticateRequest(Request)` + adapters exposing `getAuth()` | Node, Workers, edge | session JWT, `authorizedParties` (azp) | no | networkless via pinned `jwtKey`; config from env |
| Hono `hono/jwk` | Generic middleware | All Hono runtimes | alg allow-list required, rejects HS*, requires kid, exp/nbf/iat; iss/aud only if configured; `typ` option | no | no scope helpers; easy to forget aud |
| panva `oauth4webapi` `validateJwtAccessToken` | Function over Fetch `Request` | Any WinterCG | RFC 6750 + 9068 + 9449 | yes (no nonce) | leaves scope, sub, nonce to caller |
| `express-jwt` + `jwks-rsa` | Express middleware | Node | configurable; historically algorithms optional | no | legacy, footguns |

Adopted: Fetch-API core + thin adapters (Auth0, Clerk); issuer+audience mandatory (aws-jwt-verify); alg allow-list, no symmetric (Hono); RFC 9068 typ + required claims (oauth4webapi); DPoP allowed/required with 300 s/30 s (Auth0); RFC 9728 metadata; `act` helpers; RFC 6750 status + WWW-Authenticate.

Deliberately different: generic error descriptions (detail only in `reason`); the raw token never on the context; exclusive audience by default (Sigilen issues one resource per token).

Not now (follow-ups): HS256/static keys, multi-issuer, mTLS-bound tokens, token exchange/OBO, a Fastify adapter, a shared Workers replay cache implementation.
