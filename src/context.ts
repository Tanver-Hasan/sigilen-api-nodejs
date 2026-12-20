import type { JWTPayload } from "jose";

export interface Organization {
  readonly id: string;
  readonly name: string | null;
  readonly roles: readonly string[];
}

export type TokenBinding = { readonly type: "bearer" } | { readonly type: "dpop"; readonly jkt: string };

export interface AuthContext {
  readonly subject: string;
  readonly clientId: string;
  readonly issuer: string;
  readonly audience: readonly string[];
  readonly scopes: ReadonlySet<string>;
  hasScope(scope: string | readonly string[], match?: "all" | "any"): boolean;
  readonly permissions: readonly string[];
  readonly roles: readonly string[];
  readonly groups: readonly string[];
  readonly organization: Organization | null;
  /** Outermost `act.sub` when the token was issued through delegation. */
  readonly actor: string | null;
  /** `act.sub` values outermost → innermost. */
  readonly delegationChain: readonly string[];
  readonly binding: TokenBinding;
  readonly acr: string | null;
  readonly amr: readonly string[];
  readonly authTime: number | null;
  readonly sessionId: string | null;
  readonly tokenId: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly claims: Readonly<JWTPayload>;
}

function stringArray(value: unknown): readonly string[] {
  if (!Array.isArray(value)) return [];
  return Object.freeze(value.filter((v): v is string => typeof v === "string"));
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function delegationChain(claims: JWTPayload): readonly string[] {
  const chain: string[] = [];
  let act: unknown = claims["act"];
  let depth = 0;
  while (isRecord(act) && depth < 8) {
    const sub = act["sub"];
    if (typeof sub !== "string" || sub.length === 0) break;
    chain.push(sub);
    act = act["act"];
    depth += 1;
  }
  return Object.freeze(chain);
}

export function buildAuthContext(claims: JWTPayload, binding: TokenBinding): AuthContext {
  const scopes = new Set(
    (typeof claims["scope"] === "string" ? claims["scope"] : "").split(" ").filter((s) => s.length > 0),
  );
  const aud = claims.aud === undefined ? [] : Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  const chain = delegationChain(claims);
  const orgId = stringOrNull(claims["org_id"]);
  const scopeSet: ReadonlySet<string> = scopes;
  const ctx: AuthContext = {
    subject: claims.sub ?? "",
    clientId: typeof claims["client_id"] === "string" ? claims["client_id"] : "",
    issuer: claims.iss ?? "",
    audience: Object.freeze(aud),
    scopes: scopeSet,
    hasScope(scope: string | readonly string[], match: "all" | "any" = "all"): boolean {
      const wanted = typeof scope === "string" ? scope.split(" ").filter((s) => s.length > 0) : scope;
      if (wanted.length === 0) return true;
      return match === "any" ? wanted.some((s) => scopeSet.has(s)) : wanted.every((s) => scopeSet.has(s));
    },
    permissions: stringArray(claims["permissions"]),
    roles: stringArray(claims["roles"]),
    groups: stringArray(claims["groups"]),
    organization:
      orgId === null
        ? null
        : Object.freeze({
            id: orgId,
            name: stringOrNull(claims["org_name"]),
            roles: stringArray(claims["org_roles"]),
          }),
    actor: chain[0] ?? null,
    delegationChain: chain,
    binding,
    acr: stringOrNull(claims["acr"]),
    amr: stringArray(claims["amr"]),
    authTime: typeof claims["auth_time"] === "number" ? claims["auth_time"] : null,
    sessionId: stringOrNull(claims["sid"]),
    tokenId: claims.jti ?? "",
    issuedAt: claims.iat ?? 0,
    expiresAt: claims.exp ?? 0,
    claims,
  };
  return Object.freeze(ctx);
}
