## Verification policy

- Configure the exact issuer and API audience. Do not derive either from an incoming token. Enforce the route scope after authentication; check object ownership separately.
- For sender-constrained access, use `dpop: { mode: "required", replayCache }` with a shared atomic replay cache across replicas. The default cache is process-local. For Express behind a proxy, set the externally visible `baseUrl` in the middleware options.
- Set `introspection` credentials on the server and opt individual routes into `introspect: true` when immediate revocation checks are required. Never return credentials or upstream errors to clients.
- Serve RFC 9728 metadata with `protectedResourceMetadata` on the resource's public origin. See the [Hono and Express examples](https://github.com/Tanver-Hasan/sigilen-api-nodejs/tree/v0.1.0-alpha.0/examples).

## Diagnose a refusal

| Status | Check |
| --- | --- |
| 400 | Malformed or duplicate authorization header |
| 401 | Missing credentials, wrong issuer or audience, expiry or proof requirements |
| 403 | The verified grant lacks a required scope |
| 503 | Discovery, JWKS or introspection availability; keep the protected route closed |

Record a request ID and sanitized reason, not headers, token contents or proofs. Return to the [quickstart](Quickstart.md) to check routing independently of sign-in.
