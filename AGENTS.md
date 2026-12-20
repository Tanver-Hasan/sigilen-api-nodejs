# AGENTS.md — Sigilen server SDKs

Instructions for any coding agent (Cursor, Claude Code, Codex, Copilot) working on a Sigilen SDK. Read this file and [CONTRACT.md](./CONTRACT.md) before editing anything. CONTRACT.md is the protocol and security rulebook every SDK shares. This file is how to work in this repository.

## This repository

| | |
| --- | --- |
| SDK | `@sigilen/api`: the framework-agnostic resource-server core (TypeScript, ESM) — verifies Sigilen access tokens on your API |
| Built on it | Hono and Express adapters, shipped in this package as `@sigilen/api/hono` and `@sigilen/api/express`. They add no protocol logic. |
| Source | `src/`. Tests: `test/*.test.ts` (`node:test`, fake issuer in `test/issuer.ts`); black-box E2E in `test/e2e/` against the samples. |
| Samples | `examples/hono` (Node + Cloudflare Workers), `examples/express` |
| Design | [DESIGN.md](./DESIGN.md): the decisions behind this SDK and what other SDKs do. Read it before changing behavior, and update it when a decision changes. |
| Verify | `npm test` · `npm run typecheck` · `npm run build` · `npm run examples:build` · `npm run test:e2e` |
| Runtime dependencies | `jose` only (`hono` and `express` are optional peer dependencies; adapters use `import type` only) |
| Open work | None. Open an issue before the next change. |

## CONTRACT.md for a resource server

CONTRACT.md is written for the client SDKs. For this repository:

- Apply: §1 (no tokens in logs, errors or events — test names still use `C-60`), §10 error codes and the fail-closed posture throughout.
- Not applicable: the client-side sections (authorization code + PKCE flows, session storage, browser transport). A CONTRACT resource-server section is a follow-up to propose in `sigilen-js`; until then the scenarios below are this repo's rulebook.

## Resource-server scenarios

Test names start with these IDs. Every behavior change lists the IDs it covers.

| ID | Scenario |
| --- | --- |
| RS-01 | Missing token ⇒ 401, challenge without `error`, no network call |
| RS-02 | Malformed Authorization (wrong scheme, extra spaces, bad chars, >8192, array/multiple) ⇒ 400 |
| RS-03 | Valid ES256/RS256 ⇒ full AuthContext (org, roles, permissions, actor chain), no raw token |
| RS-04 | iss mismatch, expired beyond tolerance, future nbf, each missing RFC 9068 claim ⇒ `invalid_token` |
| RS-05 | `typ` JWT/missing/id-token refused; `at+JWT` and `application/at+jwt` accepted |
| RS-06 | `none`/`HS256`/outside allow-list refused; constructor rejects `HS*`/`none` |
| RS-07 | Audience: wrong refused; extras refused unless `{issuer}/userinfo` or `allowAdditionalAudiences`; multiple configured audiences |
| RS-08 | Unknown `kid` ⇒ cooldown-bounded JWKS refetch |
| RS-09 | Discovery/JWKS down or timeout ⇒ 503, recovers; discovery issuer mismatch and http `jwks_uri` refused |
| RS-10 | Scopes all/any ⇒ 403 with `scope` param |
| RS-11 | Step-up acr/max_age ⇒ 401 `insufficient_user_authentication` (RFC 9470) |
| RS-20 | Valid DPoP accepted (`binding.type === "dpop"`) |
| RS-21 | `cnf.jkt` token as Bearer refused |
| RS-22 | DPoP scheme with unbound token refused |
| RS-23 | Proof wrong htm/htu/ath/jkt/typ/alg, private jwk, stale/future iat, missing, two proofs ⇒ `invalid_dpop_proof` |
| RS-24 | Replay refused; custom `replayCache` used |
| RS-25 | `required`/`disabled` modes and their challenges |
| RS-26 | Nonce flow ⇒ `use_dpop_nonce` + `DPoP-Nonce`, then success |
| RS-27 | `cnf` `x5t#S256` refused (`unsupported_binding`) |
| RS-30 | Introspection active/inactive/5xx/timeout/redirect, `client_secret_basic`, off-origin endpoint refused |
| RS-31 | Metadata document + `protectedResourceMetadataPath` + `resource_metadata` in challenges |
| RS-40 | Hono adapter (variable, optional, requireScopes, env-function memoized, onError) |
| RS-41 | Express adapter on a real server (`req.sigilen`, error headers, `baseUrl` htu, `next(err)`) |
| RS-42 | `authenticate(new Request(...))` Fetch style |
| C-60 | No token or proof substring in any error message, JSON, response body or `onEvent` payload |

## Samples

Every SDK ships runnable samples. A sample:

- Shows the public route, an authenticated route, a scope check, an optional-auth route, and the RFC 9728 metadata document. Same routes in `examples/hono` and `examples/express`.
- Uses placeholders only (`https://<tenant>.sigilen.example`), read from env or a git-ignored local config. Never a real tenant, client id, token or secret.
- Never renders, logs or stores a token itself.
- Builds in CI on every PR (`npm run examples:build`). A change to the SDK's public API updates the samples in the same PR.
- Has a README: how to register the API resource in Sigilen (audience, scopes) and how to run it.

## Before you edit

1. **Work from an issue.** No issue means ask for one. If the issue says **Blocked by #N**, stop unless #N is merged.
2. Branch from an up-to-date `main`: `fix/<slug>`, `feat/<slug>` or `docs/<slug>`. Use a separate worktree or clone per task, so parallel agents don't overwrite each other.
3. Read the function you will change and find every caller. Update all callers in the same PR.
4. Find the scenario IDs (`RS-xx`, `C-60`) the change touches. Those are your tests.

## How to work

- **Test first.** Write the failing test, named with its scenario ID (`it("RS-21 refuses a bound token sent as Bearer", ...)`), run it, and see it fail. Then fix. A bug fix ships with a test that fails without it.
- **One concern per PR.** No drive-by refactors, renames or formatting. Note anything else under **Follow-ups** in the PR.
- **Keep the public API stable** (`src/index.ts`, `src/hono.ts`, `src/express.ts`) unless the issue says otherwise. Document any change in README and CHANGELOG.
- **Fail closed.** An unexpected response, a missing claim or an unknown `cnf` is an error. It is never treated as success and never silently ignored. No empty `catch`.
- **Never weaken a test to make it pass:** no deleting it, no `.skip`/`.only`, no looser assertion, no swallowed error. If a test is wrong, say so in the PR and fix it as its own change.
- **TypeScript:** `strict` + `noUncheckedIndexedAccess` stay on. No `any`, `as any`, non-null `!`, `as unknown as`, `@ts-ignore`/`@ts-expect-error`. Narrow `unknown` with type guards at every boundary: fetch JSON, headers, JWT claims.
- Network calls: always a timeout (`AbortSignal.timeout`), `redirect: "manual"` for anything that carries a token or secret, and the injected `fetch`.
- Docs: when behavior changes, update README.md, and DESIGN.md if a decision changed, in the same PR.

## Hard stops: ask the owner first

- Any new runtime dependency, or a change to `jose`'s major version.
- Choosing or changing a signing or hashing algorithm, a key type, or a crypto library, or writing JWS/JWT crypto by hand. Use `jose` plus WebCrypto digests only.
- Changing a rule in CONTRACT.md. Open a separate PR that only changes CONTRACT.md.
- Publishing to npm, tagging a release, or changing repository settings or secrets.
- Committing to `main` directly, force-pushing a shared branch, or merging your own PR.

## Write as if this repository were public

- Don't paste private Sigilen server code, internal file paths, tenant names, real client ids, tokens, or customer data into code, tests, issues or PRs.
- Use the fake issuer in tests (`https://acme.sigilen.example`).
- Track security issues as ordinary issues with the `security` label while the repository is private; report them privately per SECURITY.md once public.

## Platform: server-side resource server (this repository)

- `src/` uses Web APIs only (`fetch`, WebCrypto, `URL`, `Request`, `Response`, `Headers`). **No Node built-ins in `src/`** — the same code runs on Cloudflare Workers, Deno and Bun. The one exception is `import type` from `node:http` for Express header typing.
- Adapters must use `import type` from `hono`/`express` — zero runtime framework imports, so the adapters load where the framework isn't installed.
- Everything `createSigilenApi` opens must be per-instance: no module-level JWKS caches; the adapter-level memoization Map is bounded.
- E2E (`npm run test:e2e`) is black-box over HTTP against `examples/express` on Node, `examples/hono` on Node, and `examples/hono` under `wrangler dev --local` (workerd). `SIGILEN_E2E_SKIP_WORKERD=1` skips the workerd target — never fake a pass.

## Definition of done

- [ ] Linked issue; its blockers are merged.
- [ ] Failing test first; test names carry the `RS-xx`/`C-60` IDs; the PR lists the IDs covered.
- [ ] `npm test`, `npm run typecheck`, `npm run build`, `npm run examples:build` and `npm run test:e2e` pass, with the output pasted in the PR.
- [ ] No token, proof, key or claim value in logs, errors, event payloads or test snapshots (C-60).
- [ ] Samples still build, and are updated if the public API changed.
- [ ] README, DESIGN.md and CHANGELOG updated if behavior or the API changed.
- [ ] No new runtime dependency; no CONTRACT.md change in this PR (unless that is the whole PR).
- [ ] PR body sections: **Changed** (each file, why) · **Verified** (commands and results) · **Not verified** (and why) · **Follow-ups**.
