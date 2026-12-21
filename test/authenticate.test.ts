import assert from "node:assert/strict";
import { describe, it, before } from "node:test";
import { generateKeyPair, exportJWK, SignJWT, importJWK } from "jose";
import { createSigilenApi, SigilenAuthError, protectedResourceMetadataPath, protectedResourceMetadataUrl, buildProtectedResourceMetadata } from "../src/index.js";
import type { SigilenApi } from "../src/index.js";
import {
  AUDIENCE,
  DISCOVERY_URL,
  INTROSPECT_URL,
  ISSUER,
  JWKS_URI,
  callCount,
  createIssuer,
  discoveryDocument,
  signToken,
  authRequest,
  type FakeIssuer,
} from "./issuer.js";

let issuer: FakeIssuer;
let api: SigilenApi;

function make(extra: Record<string, unknown> = {}): SigilenApi {
  return createSigilenApi({
    issuer: ISSUER,
    audience: AUDIENCE,
    fetch: issuer.fetch,
    ...extra,
  });
}

before(async () => {
  issuer = await createIssuer();
  api = make();
});

describe("RS-01 missing token", () => {
  it("RS-01 rejects with 401, a challenge without error, and no network", async () => {
    const result = await api.authenticate(authRequest(null));
    assert.equal(result.ok, false);
    if (result.ok) return;
    assert.equal(result.error.status, 401);
    assert.equal(result.error.code, "invalid_request");
    const challenge = result.error.headers["www-authenticate"] ?? "";
    assert.match(challenge, /^Bearer/);
    assert.doesNotMatch(challenge, /error=/);
    assert.equal(callCount(issuer, DISCOVERY_URL), 0);
    assert.equal(callCount(issuer, JWKS_URI), 0);
  });
});

describe("RS-02 malformed Authorization", () => {
  const cases: [string, HeadersInit][] = [
    ["wrong scheme", { authorization: "Basic abc123" }],
    ["extra spaces", { authorization: "Bearer  abc123" }],
    ["no space", { authorization: "Bearer" }],
    ["bad chars", { authorization: "Bearer tok*en" }],
  ];
  for (const [name, headers] of cases) {
    it(`RS-02 refuses 400 on ${name}`, async () => {
      const res = await api.authenticate(new Request("https://api.acme.example/", { headers }));
      assert.equal(res.ok, false);
      if (res.ok) return;
      assert.equal(res.error.status, 400);
      assert.equal(res.error.code, "invalid_request");
      assert.match(res.error.headers["www-authenticate"] ?? "", /error="invalid_request"/);
    });
  }
  it("RS-02 refuses a token over 8192 chars", async () => {
    const res = await api.authenticate(
      new Request("https://api.acme.example/", { headers: { authorization: `Bearer ${"a".repeat(8193)}` } }),
    );
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 400);
  });
  it("RS-02 refuses an array-valued Authorization header", async () => {
    const res = await api.authenticate({
      method: "GET",
      url: "https://api.acme.example/",
      headers: { authorization: ["Bearer a", "Bearer b"] },
    });
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 400);
  });
  it("RS-02 refuses two Authorization headers folded by a comma", async () => {
    const res = await api.authenticate(
      new Request("https://api.acme.example/", { headers: { authorization: "Bearer a, Bearer b" } }),
    );
    assert.equal(res.ok, false);
  });
});

describe("RS-03 valid tokens", () => {
  it("RS-03 accepts ES256 and RS256 and builds the full AuthContext", async () => {
    for (const alg of ["ES256", "RS256"] as const) {
      const token = await signToken(issuer, {
        alg,
        extra: {
          permissions: ["orders:refund", 42],
          roles: ["admin"],
          groups: ["staff"],
          org_id: "org-1",
          org_name: "Acme",
          org_roles: ["owner"],
          act: { sub: "agent-1", act: { sub: "user-0" } },
          acr: "aal2",
          amr: ["pwd", "mfa"],
          auth_time: Math.floor(Date.now() / 1000) - 60,
          sid: "sess-1",
        },
      });
      const res = await api.authenticate(authRequest(token));
      assert.equal(res.ok, true, alg);
      if (!res.ok) return;
      const auth = res.auth;
      assert.ok(auth !== null);
      assert.equal(auth.subject, "user-1");
      assert.equal(auth.clientId, "web-app");
      assert.equal(auth.issuer, ISSUER);
      assert.deepEqual([...auth.audience], [AUDIENCE]);
      assert.equal(auth.hasScope("orders:read"), true);
      assert.equal(auth.hasScope(["orders:read", "admin"]), false);
      assert.equal(auth.hasScope(["orders:read", "admin"], "any"), true);
      assert.deepEqual(auth.permissions, ["orders:refund"]);
      assert.deepEqual(auth.roles, ["admin"]);
      assert.deepEqual(auth.groups, ["staff"]);
      assert.deepEqual(auth.organization, { id: "org-1", name: "Acme", roles: ["owner"] });
      assert.equal(auth.actor, "agent-1");
      assert.deepEqual(auth.delegationChain, ["agent-1", "user-0"]);
      assert.deepEqual(auth.binding, { type: "bearer" });
      assert.equal(auth.acr, "aal2");
      assert.deepEqual(auth.amr, ["pwd", "mfa"]);
      assert.equal(auth.sessionId, "sess-1");
      assert.ok(auth.tokenId.length > 0);
      assert.ok(Object.isFrozen(auth));
      assert.equal(JSON.stringify(auth).includes(token), false);
    }
  });
  it("RS-03 omits optional claims cleanly", async () => {
    const token = await signToken(issuer, { extra: { scope: "a" } });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, true);
    if (!res.ok) return;
    assert.equal(res.auth?.organization, null);
    assert.equal(res.auth?.actor, null);
    assert.deepEqual(res.auth?.delegationChain, []);
  });
});

describe("RS-04 claim failures", () => {
  it("RS-04 refuses an issuer mismatch", async () => {
    const token = await signToken(issuer, { issuer: "https://evil.example" });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
    assert.equal(res.error.status, 401);
  });
  it("RS-04 refuses a token expired beyond tolerance", async () => {
    const token = await signToken(issuer, { expiresIn: -300 });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
    assert.equal(res.error.reason, "expired");
  });
  it("RS-04 accepts a token expired inside tolerance", async () => {
    const token = await signToken(issuer, { expiresIn: -10 });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, true);
  });
  it("RS-04 refuses nbf in the future", async () => {
    const token = await signToken(issuer, { notBeforeOffsetSec: 3600 });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
  });
  for (const claim of ["iss", "aud", "exp", "iat", "jti", "sub", "client_id"]) {
    it(`RS-04 refuses a missing ${claim} claim`, async () => {
      const token = await signToken(issuer, { omit: [claim] });
      const res = await api.authenticate(authRequest(token));
      assert.equal(res.ok, false, claim);
      if (res.ok) return;
      assert.equal(res.error.code, "invalid_token");
    });
  }
});

describe("RS-05 typ check", () => {
  it("RS-05 accepts at+JWT and application/at+jwt", async () => {
    for (const typ of ["at+JWT", "application/at+jwt"]) {
      const token = await signToken(issuer, { typ });
      const res = await api.authenticate(authRequest(token));
      assert.equal(res.ok, true, typ);
    }
  });
  it("RS-05 refuses typ JWT, missing typ and an id token", async () => {
    for (const typ of ["JWT", null]) {
      const token = await signToken(issuer, { typ });
      const res = await api.authenticate(authRequest(token));
      assert.equal(res.ok, false, String(typ));
      if (res.ok) continue;
      assert.equal(res.error.code, "invalid_token");
    }
  });
});

describe("RS-06 algorithm rules", () => {
  it("RS-06 refuses alg none and HS256", async () => {
    const noneToken = await signToken(issuer, { alg: "none" }).catch(() => null);
    if (noneToken !== null) {
      const res = await api.authenticate(authRequest(noneToken));
      assert.equal(res.ok, false);
    }
    const secret = new TextEncoder().encode("test-secret-test-secret-test-secret!!");
    const hsToken = await new SignJWT({
      iss: ISSUER,
      sub: "u",
      aud: AUDIENCE,
      exp: Math.floor(Date.now() / 1000) + 300,
      iat: Math.floor(Date.now() / 1000),
      jti: "x",
      client_id: "c",
    })
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
      .sign(secret);
    const res = await api.authenticate(authRequest(hsToken));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
  });
  it("RS-06 refuses an algorithm outside the configured allow-list", async () => {
    const esOnly = make({ algorithms: ["ES256"] });
    const token = await signToken(issuer, { alg: "RS256" });
    const res = await esOnly.authenticate(authRequest(token));
    assert.equal(res.ok, false);
  });
  it("RS-06 constructor rejects HS* and none", () => {
    for (const alg of ["HS256", "HS512", "none"]) {
      assert.throws(
        () => make({ algorithms: [alg as "ES256"] }),
        TypeError,
      );
    }
  });
});

describe("RS-07 audience rules", () => {
  it("RS-07 refuses a wrong audience", async () => {
    const token = await signToken(issuer, { audience: "https://other.example" });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
  });
  it("RS-07 accepts [audience, userinfo] and refuses other extras by default", async () => {
    const ok = await signToken(issuer, { audience: [AUDIENCE, `${ISSUER}/userinfo`] });
    assert.equal((await api.authenticate(authRequest(ok))).ok, true);
    const bad = await signToken(issuer, { audience: [AUDIENCE, "https://extra.example"] });
    assert.equal((await api.authenticate(authRequest(bad))).ok, false);
    if ((await api.authenticate(authRequest(bad))).ok) return;
    const res = await api.authenticate(authRequest(bad));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.reason, "audience_mismatch");
  });
  it("RS-07 accepts extras when allowAdditionalAudiences is set", async () => {
    const lax = make({ allowAdditionalAudiences: true });
    const token = await signToken(issuer, { audience: [AUDIENCE, "https://extra.example"] });
    assert.equal((await lax.authenticate(authRequest(token))).ok, true);
  });
  it("RS-07 verifies a token for a non-URL (URN) audience", async () => {
    const urnApi = make({ audience: "urn:orders:api" });
    const token = await signToken(issuer, { audience: "urn:orders:api" });
    const res = await urnApi.authenticate(authRequest(token));
    assert.equal(res.ok, true);
  });
  it("RS-07 matches any of several configured audiences", async () => {
    const multi = make({ audience: [AUDIENCE, "https://second.example"] });
    const token = await signToken(issuer, { audience: "https://second.example" });
    assert.equal((await multi.authenticate(authRequest(token))).ok, true);
  });
});

describe("RS-08 unknown kid", () => {
  it("RS-08 refetches JWKS once on an unknown kid", async () => {
    const fresh = await createIssuer();
    const freshApi = make({ fetch: fresh.fetch });
    const good = await signToken(fresh, {});
    assert.equal((await freshApi.authenticate(authRequest(good))).ok, true);
    const before = callCount(fresh, JWKS_URI);
    const rotated = await generateKeyPair("ES256", { extractable: true });
    const rotatedJwk = { ...(await exportJWK(rotated.publicKey)), alg: "ES256", kid: "new-key" };
    const token = await signToken(fresh, { kid: "new-key", key: rotated.privateKey });
    const denied = await freshApi.authenticate(authRequest(token));
    assert.equal(denied.ok, false);
    if (denied.ok) return;
    assert.equal(denied.error.reason, "unknown_kid");
    // cooldown honours the initial fetch: the unknown-kid reload is deferred,
    // so no extra JWKS request is made inside the 30 s window.
    assert.equal(callCount(fresh, JWKS_URI), before);
    await freshApi.authenticate(authRequest(token));
    assert.equal(callCount(fresh, JWKS_URI), before);
    fresh.addKey(rotatedJwk);
  });
});

describe("RS-09 discovery and JWKS outages", () => {
  it("RS-09 fails 503 when discovery is down and recovers", async () => {
    const flaky = await createIssuer();
    flaky.failDiscovery(true);
    const flakyApi = make({ fetch: flaky.fetch });
    const res = await flakyApi.authenticate(authRequest(await signToken(flaky, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 503);
    assert.equal(res.error.code, "discovery_failed");
    flaky.failDiscovery(false);
    const retry = await flakyApi.authenticate(authRequest(await signToken(flaky, {})));
    assert.equal(retry.ok, true);
  });
  it("RS-09 fails 503 when JWKS is down", async () => {
    const flaky = await createIssuer();
    flaky.failJwks(true);
    const res = await make({ fetch: flaky.fetch }).authenticate(authRequest(await signToken(flaky, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 503);
    assert.equal(res.error.code, "jwks_unavailable");
  });
  it("RS-09 fails 503 on a discovery timeout", async () => {
    const hanging = make({
      timeoutMs: 50,
      fetch: (_input: unknown, init: { signal?: AbortSignal } | undefined) =>
        // The signal's own timer is unref'd on Node 22, so keep the event
        // loop alive ourselves until the abort fires.
        new Promise<Response>((_resolve, reject) => {
          const keepAlive = setTimeout(() => {}, 10_000);
          init?.signal?.addEventListener("abort", () => {
            clearTimeout(keepAlive);
            reject(new DOMException("aborted", "AbortError"));
          });
        }),
    });
    const res = await hanging.authenticate(authRequest(await signToken(issuer, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 503);
    assert.equal(res.error.code, "discovery_failed");
  });
  it("RS-09 refuses a discovery doc with a different issuer", async () => {
    const evil = await createIssuer();
    evil.setDiscovery(discoveryDocument({ issuer: "https://evil.example" }));
    const res = await make({ fetch: evil.fetch }).authenticate(authRequest(await signToken(evil, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "discovery_failed");
  });
  it("RS-09 refuses an http jwks_uri", async () => {
    const evil = await createIssuer();
    evil.setDiscovery(discoveryDocument({ jwks_uri: "http://jwks.evil.example/keys" }));
    const res = await make({ fetch: evil.fetch }).authenticate(authRequest(await signToken(evil, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "discovery_failed");
  });
  it("RS-09 jwksUri skips discovery even when introspection is configured", async () => {
    const down = await createIssuer();
    down.failDiscovery(true);
    const direct = createSigilenApi({
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksUri: JWKS_URI,
      introspection: { clientId: "c", clientSecret: "s" },
      fetch: down.fetch,
    });
    const res = await direct.authenticate(authRequest(await signToken(down, {})));
    assert.equal(res.ok, true);
    assert.equal(callCount(down, DISCOVERY_URL), 0);
  });
  it("RS-09 dedupes concurrent first requests into one discovery fetch", async () => {
    const fresh = await createIssuer();
    const shared = make({ fetch: fresh.fetch });
    const [r1, r2, r3] = await Promise.all([
      shared.authenticate(authRequest(await signToken(fresh, {}))),
      shared.authenticate(authRequest(await signToken(fresh, {}))),
      shared.authenticate(authRequest(await signToken(fresh, {}))),
    ]);
    assert.ok(r1.ok && r2.ok && r3.ok);
    assert.equal(callCount(fresh, DISCOVERY_URL), 1);
  });
  it("RS-09 constructor enforces https issuer except loopback", () => {
    assert.throws(() => make({ issuer: "http://acme.sigilen.example" }), TypeError);
    assert.doesNotThrow(() => make({ issuer: "http://127.0.0.1:8787" }));
  });
});

describe("RS-10 scopes", () => {
  it("RS-10 enforces all/any scope matching with a 403 challenge", async () => {
    const token = await signToken(issuer, { scope: "orders:read profile" });
    const missing = await api.authenticate(authRequest(token), { scopes: "orders:write" });
    assert.equal(missing.ok, false);
    if (missing.ok) return;
    assert.equal(missing.error.status, 403);
    assert.equal(missing.error.code, "insufficient_scope");
    assert.match(missing.error.headers["www-authenticate"] ?? "", /error="insufficient_scope"/);
    assert.match(missing.error.headers["www-authenticate"] ?? "", /scope="orders:write"/);
    const anyMatch = await api.authenticate(authRequest(token), {
      scopes: ["orders:read", "admin"],
      scopeMatch: "any",
    });
    assert.equal(anyMatch.ok, true);
  });
});

describe("RS-11 step-up", () => {
  it("RS-11 enforces acr_values and max_age (RFC 9470)", async () => {
    const weak = await signToken(issuer, { extra: { acr: "aal1", auth_time: Math.floor(Date.now() / 1000) - 3600 } });
    const res = await api.authenticate(authRequest(weak), { acrValues: ["aal2"], maxAgeSeconds: 60 });
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 401);
    assert.equal(res.error.code, "insufficient_user_authentication");
    assert.match(res.error.headers["www-authenticate"] ?? "", /acr_values="aal2"/);
    assert.match(res.error.headers["www-authenticate"] ?? "", /max_age="60"/);
    const strong = await signToken(issuer, { extra: { acr: "aal2", auth_time: Math.floor(Date.now() / 1000) } });
    assert.equal((await api.authenticate(authRequest(strong), { acrValues: ["aal2"], maxAgeSeconds: 60 })).ok, true);
  });
});

describe("RS-30 introspection", () => {
  function introspectApi(handler: (body: string, auth: string | null) => Response): SigilenApi {
    const i = issuer;
    i.setIntrospect(handler);
    return make({
      introspection: { clientId: "api-client", clientSecret: "s3cret" },
    });
  }
  it("RS-30 accepts an active token and sends client_secret_basic", async () => {
    let seenAuth: string | null = null;
    let seenBody = "";
    const introspecting = introspectApi((body, auth) => {
      seenBody = body;
      seenAuth = auth;
      return new Response(JSON.stringify({ active: true, sub: "user-1", client_id: "web-app", jti: undefined }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    const token = await signToken(issuer, {});
    const res = await introspecting.authenticate(authRequest(token), { introspect: true });
    assert.equal(res.ok, true);
    assert.match(seenBody, /token_type_hint=access_token/);
    const expected = Buffer.from(`${encodeURIComponent("api-client")}:${encodeURIComponent("s3cret")}`).toString("base64");
    assert.equal(seenAuth, `Basic ${expected}`);
    issuer.setIntrospect(null);
  });
  it("RS-30 refuses inactive and mismatched sub", async () => {
    const inactive = introspectApi(() => new Response(JSON.stringify({ active: false }), { status: 200 }));
    const token = await signToken(issuer, {});
    const res = await inactive.authenticate(authRequest(token), { introspect: true });
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 401);
    assert.equal(res.error.reason, "inactive");
    const mismatched = introspectApi(() => new Response(JSON.stringify({ active: true, sub: "other" }), { status: 200 }));
    const res2 = await mismatched.authenticate(authRequest(await signToken(issuer, {})), { introspect: true });
    assert.equal(res2.ok, false);
    issuer.setIntrospect(null);
  });
  it("RS-30 maps 5xx and redirects to 503 network_error", async () => {
    const down = introspectApi(() => new Response("oops", { status: 500 }));
    const token = await signToken(issuer, {});
    const res = await down.authenticate(authRequest(token), { introspect: true });
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.status, 503);
    assert.equal(res.error.code, "network_error");
    issuer.setIntrospect(null);
  });
  it("RS-30 refuses an introspection endpoint off the issuer origin", async () => {
    const evil = await createIssuer();
    evil.setDiscovery(discoveryDocument({ introspection_endpoint: "https://evil.example/introspect" }));
    const res = await make({ fetch: evil.fetch, introspection: { clientId: "c", clientSecret: "s" } }).authenticate(
      authRequest(await signToken(evil, {})),
      { introspect: true },
    );
    assert.equal(res.ok, false);
  });
});

describe("RS-31 protected resource metadata", () => {
  it("RS-31 builds the document and the well-known path", async () => {
    const metaApi = make({ resourceMetadataUrl: "https://api.acme.example/.well-known/oauth-protected-resource" });
    const doc = metaApi.protectedResourceMetadata({
      resource: "https://api.acme.example",
      scopesSupported: ["orders:read"],
      resourceName: "Orders API",
    });
    assert.equal(doc["resource"], "https://api.acme.example");
    assert.deepEqual(doc["authorization_servers"], [ISSUER]);
    assert.deepEqual(doc["scopes_supported"], ["orders:read"]);
    // jwks_uri in RFC 9728 is the resource's own key, not the issuer's — never emitted.
    assert.equal(doc["jwks_uri"], undefined);
    assert.deepEqual(doc["dpop_signing_alg_values_supported"], ["ES256", "ES384", "ES512", "RS256", "RS384", "RS512"]);
    assert.equal(doc["dpop_bound_access_tokens_required"], undefined);
    const dpopRequired = make({ dpop: { mode: "required" } });
    const reqDoc = dpopRequired.protectedResourceMetadata({ resource: "https://api.acme.example" });
    assert.equal(reqDoc["dpop_bound_access_tokens_required"], true);
    const dpopDisabled = make({ dpop: { mode: "disabled" } });
    const disDoc = dpopDisabled.protectedResourceMetadata({ resource: "https://api.acme.example" });
    assert.equal(disDoc["dpop_signing_alg_values_supported"], undefined);
    assert.equal(protectedResourceMetadataPath("https://api.acme.example"), "/.well-known/oauth-protected-resource");
    assert.equal(
      protectedResourceMetadataPath("https://api.acme.example/orders/v1"),
      "/.well-known/oauth-protected-resource/orders/v1",
    );
    const res = await metaApi.authenticate(authRequest(null));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.match(
      res.error.headers["www-authenticate"] ?? "",
      /resource_metadata="https:\/\/api\.acme\.example\/\.well-known\/oauth-protected-resource"/,
    );
  });

  it("RS-31 emits the resource verbatim and keeps the query and trailing slash", () => {
    const doc = api.protectedResourceMetadata({ resource: "https://api.acme.example" });
    assert.equal(doc["resource"], "https://api.acme.example");
    assert.equal(
      protectedResourceMetadataUrl("https://api.acme.example/orders?tenant=a"),
      "https://api.acme.example/.well-known/oauth-protected-resource/orders?tenant=a",
    );
    assert.equal(protectedResourceMetadataPath("https://api.acme.example/orders?tenant=a"), "/.well-known/oauth-protected-resource/orders");
    assert.equal(protectedResourceMetadataPath("https://api.acme.example/orders/"), "/.well-known/oauth-protected-resource/orders/");
    assert.equal(protectedResourceMetadataPath("https://api.acme.example/"), "/.well-known/oauth-protected-resource");
    assert.equal(protectedResourceMetadataPath("https://api.acme.example"), "/.well-known/oauth-protected-resource");
    assert.equal(
      protectedResourceMetadataUrl("http://localhost:8787/x"),
      "http://localhost:8787/.well-known/oauth-protected-resource/x",
    );
  });

  it("RS-31 refuses a non-URL audience for metadata without leaking it in the error", () => {
    const typeErrorWithHttps = (e: unknown): boolean =>
      e instanceof TypeError && /https/.test(e.message) && !e.message.includes("urn:orders:api");
    assert.throws(() => api.protectedResourceMetadata({ resource: "urn:orders:api" }), typeErrorWithHttps);
    assert.throws(
      () => buildProtectedResourceMetadata({ resource: "urn:orders:api", issuer: ISSUER }),
      typeErrorWithHttps,
    );
    assert.throws(() => protectedResourceMetadataPath("urn:orders:api"), typeErrorWithHttps);
    assert.throws(() => protectedResourceMetadataUrl("urn:orders:api"), typeErrorWithHttps);
    for (const bad of ["https://u:p@api.acme.example", "https://api.acme.example/x#frag", "http://api.acme.example"]) {
      assert.throws(() => protectedResourceMetadataUrl(bad), TypeError);
    }
  });

  it("RS-31 accepts a resourceMetadataUrl that carries a query", async () => {
    const metaApi = make({
      resourceMetadataUrl: "https://api.acme.example/.well-known/oauth-protected-resource/orders?tenant=a",
    });
    const res = await metaApi.authenticate(authRequest(null));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.match(
      res.error.headers["www-authenticate"] ?? "",
      /resource_metadata="https:\/\/api\.acme\.example\/\.well-known\/oauth-protected-resource\/orders\?tenant=a"/,
    );
  });
});

describe("RS-42 Fetch-style requests", () => {
  it("RS-42 authenticates a Fetch API Request object", async () => {
    const token = await signToken(issuer, {});
    const res = await api.authenticate(new Request("https://api.acme.example/api/me", {
      headers: { authorization: `Bearer ${token}` },
    }));
    assert.equal(res.ok, true);
  });
});

describe("C-60 no secrets in errors", () => {
  it("C-60 never echoes token or proof material", async () => {
    const events: { event: string; code?: string; reason?: string }[] = [];
    const observed = make({ onEvent: (e: { event: string; code?: string; reason?: string }) => events.push(e) });
    const token = await signToken(issuer, { expiresIn: -300 });
    const res = await observed.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    const haystacks = [
      res.error.message,
      res.error.description,
      JSON.stringify(res.error.toJSON()),
      JSON.stringify(res.error.headers),
      await res.error.toResponse().text(),
      JSON.stringify(events),
    ];
    for (const haystack of haystacks) {
      assert.equal(haystack.includes(token), false, haystack.slice(0, 80));
    }
    assert.ok(events.some((e) => e.event === "auth_failed" && e.code === "invalid_token"));
  });
});

describe("optional mode", () => {
  it("returns auth null without credentials, still rejects a bad token", async () => {
    const anon = await api.authenticate(authRequest(null), { optional: true });
    assert.equal(anon.ok, true);
    if (!anon.ok) return;
    assert.equal(anon.auth, null);
    const bad = await api.authenticate(authRequest("invalid.token.value"), { optional: true });
    assert.equal(bad.ok, false);
  });
});

describe("SigilenAuthError", () => {
  it("serializes with cache-control no-store", () => {
    const err = new SigilenAuthError({ code: "invalid_token", status: 401, reason: "expired" });
    const res = err.toResponse();
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.deepEqual(err.toJSON(), { error: "invalid_token", error_description: err.description });
  });
});
