import assert from "node:assert/strict";
import type { E2eIssuer } from "./fake-issuer.js";
import { makeDpopProof, createDpopKey } from "./fake-issuer.js";

/** Shared black-box suite run against every sample server target. */
export function apiSuite(getBase: () => string, issuer: E2eIssuer, getAudience: () => string): Record<string, () => Promise<void>> {
  const base = () => getBase();
  const AUDIENCE = getAudience;

  return {
    async health() {
      const res = await fetch(`${base()}/health`);
      assert.equal(res.status, 200);
    },
    async missingToken() {
      const res = await fetch(`${base()}/api/me`);
      assert.equal(res.status, 401);
      const challenge = res.headers.get("www-authenticate") ?? "";
      assert.match(challenge, /^Bearer/);
      assert.doesNotMatch(challenge, /error=/);
      assert.match(challenge, /resource_metadata="[^"]*oauth-protected-resource"/);
    },
    async advertisedMetadataResolves() {
      const res = await fetch(`${base()}/api/me`);
      const urlMatch = /resource_metadata="([^"]*)"/.exec(res.headers.get("www-authenticate") ?? "");
      assert.ok(urlMatch !== null && urlMatch[1] !== undefined, "challenge must advertise resource_metadata");
      const metadataRes = await fetch(urlMatch[1]);
      assert.equal(metadataRes.status, 200);
      const doc = (await metadataRes.json()) as Record<string, unknown>;
      assert.equal(doc["resource"], AUDIENCE());
    },
    async validToken() {
      const token = await issuer.sign({ audience: AUDIENCE() });
      const res = await fetch(`${base()}/api/me`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 200);
      const body = (await res.json()) as Record<string, unknown>;
      assert.equal(body["sub"], "e2e-user");
      assert.deepEqual(body["binding"], { type: "bearer" });
    },
    async wrongAudience() {
      const token = await issuer.sign({ audience: "https://other.example" });
      const res = await fetch(`${base()}/api/me`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 401);
      assert.match(res.headers.get("www-authenticate") ?? "", /error="invalid_token"/);
    },
    async expired() {
      const token = await issuer.sign({ audience: AUDIENCE(), expiresIn: -300 });
      const res = await fetch(`${base()}/api/me`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 401);
    },
    async scopeForbidden() {
      const token = await issuer.sign({ audience: AUDIENCE(), scope: "orders:read" });
      const res = await fetch(`${base()}/api/admin`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 403);
      const challenge = res.headers.get("www-authenticate") ?? "";
      assert.match(challenge, /error="insufficient_scope"/);
      assert.match(challenge, /scope="admin"/);
    },
    async writeScope() {
      const token = await issuer.sign({ audience: AUDIENCE() });
      const res = await fetch(`${base()}/api/orders`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(res.status, 201);
    },
    async optionalBothWays() {
      const anon = await fetch(`${base()}/api/feed`);
      assert.equal(((await anon.json()) as Record<string, unknown>)["feed"], "anonymous");
      const token = await issuer.sign({ audience: AUDIENCE(), subject: "signed-in" });
      const res = await fetch(`${base()}/api/feed`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(((await res.json()) as Record<string, unknown>)["feed"], "for signed-in");
    },
    async dpopBound() {
      // htu must match the request URL the server sees; samples run on loopback http.
      const dpopKey = await createDpopKey();
      const url = `${base()}/api/me`;
      const bound = await issuer.sign({ audience: AUDIENCE(), cnf: { jkt: dpopKey.jkt } });
      const { proof } = await makeDpopProof(dpopKey, { token: bound, method: "GET", url });
      const res = await fetch(url, {
        headers: { authorization: `DPoP ${bound}`, dpop: proof },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as Record<string, unknown>;
      assert.deepEqual(body["binding"], { type: "dpop", jkt: dpopKey.jkt });
    },
    async dpopAsBearerRefused() {
      const dpopKey = await createDpopKey();
      const bound = await issuer.sign({ audience: AUDIENCE(), cnf: { jkt: dpopKey.jkt } });
      const res = await fetch(`${base()}/api/me`, { headers: { authorization: `Bearer ${bound}` } });
      assert.equal(res.status, 401);
      assert.match(res.headers.get("www-authenticate") ?? "", /error="invalid_token"/);
    },
    async metadata() {
      const res = await fetch(`${base()}/.well-known/oauth-protected-resource`);
      assert.equal(res.status, 200);
      const doc = (await res.json()) as Record<string, unknown>;
      assert.ok(typeof doc["resource"] === "string");
      assert.ok(Array.isArray(doc["authorization_servers"]));
      assert.deepEqual(doc["scopes_supported"], ["orders:read", "orders:write", "admin"]);
      assert.ok(Array.isArray(doc["dpop_signing_alg_values_supported"]));
    },
  };
}
