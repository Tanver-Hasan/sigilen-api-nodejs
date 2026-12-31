# API SDK release checks

Status: alpha. Run `npm ci`, `npm run typecheck`, `npm test`, `npm run build` and `npm run test:package`. Install both samples with `npm ci --prefix examples/express` and `npm ci --prefix examples/hono`, then run `npm run examples:build` and `npm run test:e2e`.

CI covers Node 22/24/26, Express, Hono and local workerd. Check your deployed proxy's public URL, issuer configuration and shared proof replay storage separately. Local testing is not production sign-off.

Before tagging, update the manifest, lockfile, changelog, README and wiki. The workflow compares two builds, tests all three entry points in isolation and publishes the verified Node 22 archive and `SHA256SUMS` only after the matrix passes. It compares the published archive to the tested bytes. Never replace an existing release.

For the first wiki sync, a maintainer must save a Home page in GitHub's Wiki tab. Then run **SDK wiki** from the default branch. It updates only files managed in `docs/wiki/`.
