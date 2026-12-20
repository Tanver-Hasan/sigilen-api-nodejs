import assert from "node:assert/strict";
import { describe, it, before } from "node:test";
import { exportJWK, generateKeyPair } from "jose";
import { createSigilenApi } from "../src/index.js";
import type { SigilenApi, ReplayCache } from "../src/index.js";
import {
  AUDIENCE,
  ISSUER,
  createDpopKey,
  createIssuer,
  signProof,
  signToken,
  authRequest,
  type FakeIssuer,
  type DpopKey,
} from "./issuer.js";

let issuer: FakeIssuer;
let api: SigilenApi;
let dpop: DpopKey;
const URL_ = "https://api.acme.example/api/me";

function make(extra: Record<string, unknown> = {}): SigilenApi {
  return createSigilenApi({ issuer: ISSUER, audience: AUDIENCE, fetch: issuer.fetch, ...extra });
}

async function boundToken(): Promise<string> {
  return signToken(issuer, { cnf: { jkt: dpop.jkt } });
}

async function validProof(token: string, overrides: Parameters<typeof signProof>[1] = {}): Promise<string> {
  return signProof(dpop, { token, method: "GET", url: URL_, ...overrides });
}

before(async () => {
  issuer = await createIssuer();
  api = make();
  dpop = await createDpopKey("ES256");
});

describe("RS-20 valid DPoP", () => {
  it("RS-20 accepts a bound token with a valid proof", async () => {
    const token = await boundToken();
    const proof = await validProof(token);
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, true);
    if (!res.ok) return;
    assert.deepEqual(res.auth?.binding, { type: "dpop", jkt: dpop.jkt });
  });
});

describe("RS-21/22 binding rules", () => {
  it("RS-21 refuses a bound token sent as Bearer", async () => {
    const token = await boundToken();
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
    assert.equal(res.error.reason, "dpop_bound_token_as_bearer");
  });
  it("RS-22 refuses the DPoP scheme on an unbound token", async () => {
    const token = await signToken(issuer, {});
    const proof = await validProof(token);
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
    assert.equal(res.error.reason, "dpop_scheme_requires_bound_token");
  });
});

describe("RS-23 proof validation", () => {
  async function expectInvalidProof(proof: string | undefined): Promise<void> {
    const token = await boundToken();
    const res = await api.authenticate(
      authRequest(token, { scheme: "DPoP", dpop: proof ?? (await validProof(token)), url: URL_ }),
    );
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_dpop_proof");
  }

  it("RS-23 refuses wrong htm", async () => {
    const token = await boundToken();
    const proof = await validProof(token, { htm: "POST" });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses wrong htu", async () => {
    const token = await boundToken();
    const proof = await validProof(token, { htu: "https://api.acme.example/other" });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 accepts htu with default port and case differences", async () => {
    const token = await boundToken();
    const proof = await validProof(token, { htu: "HTTPS://API.ACME.EXAMPLE:443/api/me" });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, true);
  });
  it("RS-23 refuses wrong ath", async () => {
    const other = await signToken(issuer, {});
    const token = await boundToken();
    const proof = await validProof(other);
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses a proof signed by a different key (jkt mismatch)", async () => {
    const otherKey = await createDpopKey("ES256");
    const token = await boundToken();
    const proof = await signProof(otherKey, { token, method: "GET", url: URL_ });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses wrong typ", async () => {
    const token = await boundToken();
    const proof = await validProof(token, { typ: "jwt" });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses a disallowed alg", async () => {
    const pss = await generateKeyPair("PS256", { extractable: true });
    const pssJwk = await exportJWK(pss.publicKey);
    const { calculateJwkThumbprint } = await import("jose");
    const jkt = await calculateJwkThumbprint(pssJwk, "sha256");
    const token = await signToken(issuer, { cnf: { jkt } });
    const proof = await signProof(dpop, { token, method: "GET", url: URL_, alg: "PS256", jwk: pssJwk, key: pss.privateKey });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses a proof embedding a private key", async () => {
    const pair = await generateKeyPair("ES256", { extractable: true });
    const privateJwk = await exportJWK(pair.privateKey);
    const thumb = await import("jose").then((j) => j.calculateJwkThumbprint(privateJwk, "sha256"));
    const token = await signToken(issuer, { cnf: { jkt: thumb } });
    const proof = await signProof(dpop, { token, method: "GET", url: URL_, jwk: privateJwk, key: pair.privateKey });
    const res = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_dpop_proof");
  });
  it("RS-23 refuses stale and future iat", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await boundToken();
    await expectInvalidProof(await validProof(token, { iat: now - 400 }));
    const fresh = await boundToken();
    await expectInvalidProof(await validProof(fresh, { iat: now + 400 }));
  });
  it("RS-23 refuses a missing proof and two proofs", async () => {
    const token = await boundToken();
    const missing = await api.authenticate(authRequest(token, { scheme: "DPoP", url: URL_ }));
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.error.code, "invalid_dpop_proof");
    const proof = await validProof(token);
    const two = await api.authenticate(
      authRequest(token, { scheme: "DPoP", dpop: `${proof},${proof}`, url: URL_ }),
    );
    assert.equal(two.ok, false);
    if (!two.ok) assert.equal(two.error.code, "invalid_dpop_proof");
  });
});

describe("RS-24 replay", () => {
  it("RS-24 refuses a replayed proof jti", async () => {
    const token = await boundToken();
    const proof = await validProof(token);
    assert.equal((await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }))).ok, true);
    const replay = await api.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(replay.ok, false);
    if (replay.ok) return;
    assert.equal(replay.error.code, "invalid_dpop_proof");
    assert.equal(replay.error.reason, "dpop_proof_replay");
  });
  it("RS-24 uses a custom replayCache", async () => {
    const seen: string[] = [];
    const cache: ReplayCache = {
      checkAndStore(key) {
        seen.push(key);
        return !seen.slice(0, -1).includes(key);
      },
    };
    const custom = make({ dpop: { replayCache: cache } });
    const token = await boundToken();
    const proof = await validProof(token);
    await custom.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(seen.length, 1);
    assert.ok(seen[0]?.includes(dpop.jkt));
  });
});

describe("RS-25 dpop modes", () => {
  it("RS-25 required mode refuses Bearer and challenges DPoP only", async () => {
    const required = make({ dpop: { mode: "required" } });
    const res = await required.authenticate(authRequest(await signToken(issuer, {})));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.reason, "bearer_scheme_refused");
    const challenge = res.error.headers["www-authenticate"] ?? "";
    assert.match(challenge, /^DPoP/);
    assert.doesNotMatch(challenge, /Bearer/);
  });
  it("RS-25 disabled mode refuses DPoP and challenges Bearer only", async () => {
    const disabled = make({ dpop: { mode: "disabled" } });
    const token = await boundToken();
    const proof = await validProof(token);
    const res = await disabled.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(res.ok, false);
    if (res.ok) return;
    const challenge = res.error.headers["www-authenticate"] ?? "";
    assert.match(challenge, /^Bearer/);
    assert.doesNotMatch(challenge, /DPoP/);
  });
  it("RS-25 allowed mode lists Bearer and DPoP in one header", async () => {
    const res = await api.authenticate(authRequest(null));
    assert.equal(res.ok, false);
    if (res.ok) return;
    const challenge = res.error.headers["www-authenticate"] ?? "";
    assert.match(challenge, /^Bearer(,| )/);
    assert.match(challenge, /, DPoP algs="ES256 ES384 ES512 RS256 RS384 RS512"/);
  });
});

describe("RS-26 nonce", () => {
  it("RS-26 demands a nonce, then accepts it", async () => {
    const nonces = new Set<string>();
    const apiWithNonce = make({
      dpop: {
        nonce: {
          issue() {
            const n = crypto.randomUUID();
            nonces.add(n);
            return n;
          },
          verify(nonce: string) {
            return nonces.has(nonce);
          },
        },
      },
    });
    const token = await boundToken();
    const proof = await validProof(token);
    const denied = await apiWithNonce.authenticate(authRequest(token, { scheme: "DPoP", dpop: proof, url: URL_ }));
    assert.equal(denied.ok, false);
    if (denied.ok) return;
    assert.equal(denied.error.code, "use_dpop_nonce");
    const nonce = denied.error.headers["dpop-nonce"];
    assert.ok(nonce);
    // replay cache consumed the proof; mint a fresh one for the retry
    // The nonce goes back as a claim inside a fresh proof, not as a header.
    const retry = await apiWithNonce.authenticate(
      authRequest(token, { scheme: "DPoP", dpop: await validProof(token, { nonce }), url: URL_ }),
    );
    assert.equal(retry.ok, true);
  });
  it("RS-26 ignores a nonce sent only as a request header", async () => {
    const issued = "nonce-1";
    const apiWithNonce = make({
      dpop: {
        nonce: {
          issue: () => issued,
          verify: (nonce: string) => nonce === issued,
        },
      },
    });
    const token = await boundToken();
    const proof = await validProof(token);
    const res = await apiWithNonce.authenticate(
      new Request(URL_, {
        headers: { authorization: `DPoP ${token}`, dpop: proof, "dpop-nonce": issued },
      }),
    );
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "use_dpop_nonce");
  });
});

describe("RS-27 other cnf", () => {
  it("RS-27 refuses x5t#S256 confirmation", async () => {
    const token = await signToken(issuer, { cnf: { "x5t#S256": "abc" } });
    const res = await api.authenticate(authRequest(token));
    assert.equal(res.ok, false);
    if (res.ok) return;
    assert.equal(res.error.code, "invalid_token");
    assert.equal(res.error.reason, "unsupported_binding");
  });
});
