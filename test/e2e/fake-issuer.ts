import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT, calculateJwkThumbprint, base64url } from "jose";
import type { JWK } from "jose";

export interface E2eIssuer {
  readonly url: string;
  readonly audience: string;
  readonly server: Server;
  sign(input: {
    audience?: string | string[];
    scope?: string;
    expiresIn?: number;
    subject?: string;
    cnf?: Record<string, unknown>;
    extra?: Record<string, unknown>;
  }): Promise<string>;
  close(): void;
}

let privateKey: CryptoKey;
let jwk: JWK;

export async function startIssuer(): Promise<E2eIssuer> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  privateKey = pair.privateKey;
  jwk = { ...(await exportJWK(pair.publicKey)), alg: "ES256", kid: "e2e-key" };

  const server = createServer((req, res) => {
    const url = req.url ?? "/";
    if (url.endsWith("/.well-known/openid-configuration")) {
      const origin = issuerUrl;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          issuer: origin,
          jwks_uri: `${origin}/.well-known/jwks.json`,
          token_endpoint: `${origin}/token`,
          introspection_endpoint: `${origin}/introspect`,
        }),
      );
      return;
    }
    if (url.endsWith("/.well-known/jwks.json")) {
      res.setHeader("content-type", "application/json");
      res.setHeader("cache-control", "max-age=300");
      res.end(JSON.stringify({ keys: [jwk] }));
      return;
    }
    res.statusCode = 404;
    res.end("not found");
  });

  let issuerUrl = "";
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  issuerUrl = `http://127.0.0.1:${port}`;

  return {
    url: issuerUrl,
    audience: "https://api.e2e.example",
    server,
    async sign(input) {
      const now = Math.floor(Date.now() / 1000);
      const claims: Record<string, unknown> = {
        scope: input.scope ?? "orders:read orders:write admin",
        client_id: "e2e-client",
        ...input.extra,
      };
      if (input.cnf !== undefined) claims["cnf"] = input.cnf;
      return new SignJWT(claims)
        .setProtectedHeader({ alg: "ES256", typ: "at+JWT", kid: "e2e-key" })
        .setIssuer(issuerUrl)
        .setSubject(input.subject ?? "e2e-user")
        .setAudience(input.audience ?? "https://api.e2e.example")
        .setIssuedAt(now)
        .setExpirationTime(now + (input.expiresIn ?? 300))
        .setJti(`e2e-${now}-${crypto.randomUUID()}`)
        .sign(privateKey);
    },
    close() {
      server.close();
    },
  };
}

export interface E2eDpopKey {
  readonly privateKey: CryptoKey;
  readonly publicJwk: JWK;
  readonly jkt: string;
}

export async function createDpopKey(): Promise<E2eDpopKey> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  const publicJwk = await exportJWK(pair.publicKey);
  const jkt = await calculateJwkThumbprint(publicJwk, "sha256");
  return { privateKey: pair.privateKey, publicJwk, jkt };
}

export async function makeDpopProof(
  key: E2eDpopKey,
  input: {
    token: string;
    method: string;
    url: string;
  },
): Promise<{ proof: string; jkt: string }> {
  const { publicJwk, jkt } = key;
  const ath = base64url.encode(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.token))),
  );
  const proof = await new SignJWT({
    jti: crypto.randomUUID(),
    htm: input.method,
    htu: input.url,
    iat: Math.floor(Date.now() / 1000),
    ath,
  })
    .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: publicJwk })
    .sign(key.privateKey);
  return { proof, jkt };
}
