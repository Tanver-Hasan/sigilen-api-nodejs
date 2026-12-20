import { exportJWK, generateKeyPair, SignJWT, calculateJwkThumbprint, base64url } from "jose";
import type { JWK } from "jose";

export const ISSUER = "https://acme.sigilen.example";
export const AUDIENCE = "https://api.acme.example";
export const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;
export const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
export const INTROSPECT_URL = `${ISSUER}/introspect`;

type PrivateKey = CryptoKey;

export interface IssuerKeys {
  readonly es256: { privateKey: PrivateKey; jwk: JWK };
  readonly rs256: { privateKey: PrivateKey; jwk: JWK };
  /** Rotated in when the "unknown kid" scenario needs a second key. */
  extra: { privateKey: PrivateKey; jwk: JWK }[];
}

export interface FakeIssuer {
  readonly keys: IssuerKeys;
  readonly fetch: typeof fetch;
  readonly callCounts: ReadonlyMap<string, number>;
  setJwks(jwks: Record<string, unknown>): void;
  setDiscovery(doc: Record<string, unknown> | null): void;
  setIntrospect(handler: ((body: string, auth: string | null) => Response) | null): void;
  failJwks(fail: boolean): void;
  failDiscovery(fail: boolean): void;
  addKey(jwk: JWK): void;
}

export async function createIssuer(): Promise<FakeIssuer> {
  const es = await generateKeyPair("ES256", { extractable: true });
  const rs = await generateKeyPair("RS256", { extractable: true });
  const keys: IssuerKeys = {
    es256: { privateKey: es.privateKey, jwk: { ...(await exportJWK(es.publicKey)), alg: "ES256", kid: "es-key" } },
    rs256: { privateKey: rs.privateKey, jwk: { ...(await exportJWK(rs.publicKey)), alg: "RS256", kid: "rs-key" } },
    extra: [],
  };

  const state = {
    jwks: { keys: [keys.es256.jwk, keys.rs256.jwk] } as Record<string, unknown>,
    discovery: discoveryDocument() as Record<string, unknown> | null,
    introspect: null as ((body: string, auth: string | null) => Response) | null,
    failJwksFlag: false,
    failDiscoveryFlag: false,
  };
  const callCounts = new Map<string, number>();

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    callCounts.set(url, (callCounts.get(url) ?? 0) + 1);
    if (url === DISCOVERY_URL) {
      if (state.failDiscoveryFlag || state.discovery === null) return new Response("down", { status: 502 });
      return json(state.discovery);
    }
    if (url === JWKS_URI) {
      if (state.failJwksFlag) return new Response("down", { status: 502 });
      return json(state.jwks);
    }
    if (url === INTROSPECT_URL && state.introspect !== null) {
      const body = typeof init?.body === "string" ? init.body : "";
      const auth = new Headers(init?.headers).get("authorization");
      return state.introspect(body, auth);
    }
    return new Response("not found", { status: 404 });
  };

  return {
    keys,
    fetch: fakeFetch,
    callCounts,
    setJwks(jwks) {
      state.jwks = jwks;
    },
    setDiscovery(doc) {
      state.discovery = doc;
    },
    setIntrospect(handler) {
      state.introspect = handler;
    },
    failJwks(fail) {
      state.failJwksFlag = fail;
    },
    failDiscovery(fail) {
      state.failDiscoveryFlag = fail;
    },
    addKey(jwk) {
      (state.jwks["keys"] as unknown[]).push(jwk);
    },
  };
}

export function callCount(issuer: FakeIssuer, url: string): number {
  return issuer.callCounts.get(url) ?? 0;
}

export function discoveryDocument(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    userinfo_endpoint: `${ISSUER}/userinfo`,
    jwks_uri: JWKS_URI,
    introspection_endpoint: INTROSPECT_URL,
    ...overrides,
  };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

export interface TokenInput {
  alg?: "ES256" | "RS256" | "PS256" | "HS256" | "none";
  key?: PrivateKey;
  kid?: string;
  typ?: string | null;
  issuer?: string;
  audience?: string | string[];
  nowSec?: number;
  expiresIn?: number;
  notBeforeOffsetSec?: number;
  scope?: string;
  subject?: string;
  clientId?: string;
  jti?: string;
  cnf?: Record<string, unknown>;
  extra?: Record<string, unknown>;
  omit?: readonly string[];
}

export async function signToken(issuer: FakeIssuer, input: TokenInput = {}): Promise<string> {
  const now = input.nowSec ?? Math.floor(Date.now() / 1000);
  const alg = input.alg ?? "ES256";
  const key = input.key ?? (alg === "RS256" || alg === "PS256" ? issuer.keys.rs256.privateKey : issuer.keys.es256.privateKey);
  const kid = input.kid ?? (alg === "RS256" || alg === "PS256" ? "rs-key" : "es-key");
  const claims: Record<string, unknown> = {
    iss: input.issuer ?? ISSUER,
    sub: input.subject ?? "user-1",
    aud: input.audience ?? AUDIENCE,
    exp: now + (input.expiresIn ?? 300),
    iat: now,
    jti: input.jti ?? `jti-${now}`,
    client_id: input.clientId ?? "web-app",
    scope: input.scope ?? "orders:read orders:write profile",
    ...input.extra,
  };
  if (input.cnf !== undefined) claims["cnf"] = input.cnf;
  if (input.notBeforeOffsetSec !== undefined) claims["nbf"] = now + input.notBeforeOffsetSec;
  for (const omit of input.omit ?? []) delete claims[omit];
  const typ = input.typ === undefined ? "at+jwt" : input.typ;
  const header: Record<string, unknown> = { alg, kid };
  if (typ !== null) header["typ"] = typ;
  const jwt = new SignJWT(claims).setProtectedHeader(header as Parameters<SignJWT["setProtectedHeader"]>[0]);
  return jwt.sign(key);
}

export interface DpopKey {
  readonly privateKey: CryptoKey;
  readonly publicJwk: JWK;
  readonly jkt: string;
}

export async function createDpopKey(alg: "ES256" | "RS256" = "ES256"): Promise<DpopKey> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const jkt = await calculateJwkThumbprint(publicJwk, "sha256");
  return { privateKey, publicJwk: { ...publicJwk }, jkt };
}

export async function sha256b64u(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return base64url.encode(new Uint8Array(digest));
}

export interface ProofInput {
  htm?: string;
  htu?: string;
  ath?: string;
  jti?: string;
  iat?: number;
  typ?: string;
  alg?: string;
  jwk?: JWK;
  key?: CryptoKey;
  omitJti?: boolean;
  nonce?: string;
}

export async function signProof(
  dpop: DpopKey,
  input: ProofInput & { token?: string; method?: string; url?: string } = {},
): Promise<string> {
  const ath = input.ath ?? (input.token !== undefined ? await sha256b64u(input.token) : undefined);
  const claims: Record<string, unknown> = {
    jti: input.jti ?? crypto.randomUUID(),
    htm: input.htm ?? input.method ?? "GET",
    htu: input.htu ?? input.url ?? "https://api.acme.example/api/me",
    iat: input.iat ?? Math.floor(Date.now() / 1000),
    ...(ath !== undefined ? { ath } : {}),
    ...(input.nonce !== undefined ? { nonce: input.nonce } : {}),
  };
  if (input.omitJti === true) delete claims["jti"];
  const jwk = input.jwk ?? dpop.publicJwk;
  const key = input.key ?? dpop.privateKey;
  return new SignJWT(claims)
    .setProtectedHeader({ alg: input.alg ?? "ES256", typ: input.typ ?? "dpop+jwt", jwk })
    .sign(key);
}

export function authRequest(
  token: string | null,
  init: { scheme?: string; url?: string; method?: string; dpop?: string } = {},
): Request {
  const headers = new Headers();
  if (token !== null) headers.set("authorization", `${init.scheme ?? "Bearer"} ${token}`);
  if (init.dpop !== undefined) headers.set("dpop", init.dpop);
  return new Request(init.url ?? "https://api.acme.example/api/me", {
    method: init.method ?? "GET",
    headers,
  });
}
