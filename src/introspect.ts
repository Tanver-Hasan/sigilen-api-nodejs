import { SigilenAuthError } from "./errors.js";
import type { NormalizedOptions } from "./config.js";
import type { JWTPayload } from "jose";

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** RFC 7662 POST with client_secret_basic. Transport failures → 503 network_error. */
export async function introspectToken(
  endpoint: string,
  token: string,
  options: NormalizedOptions,
): Promise<Record<string, unknown>> {
  const config = options.introspection;
  if (config === null) {
    throw new SigilenAuthError({ code: "network_error", status: 503, reason: "config_error" });
  }
  const basic = btoa(`${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`);
  let res: Response;
  try {
    res = await options.fetch(endpoint, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(options.timeoutMs),
      headers: {
        authorization: `Basic ${basic}`,
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({ token, token_type_hint: "access_token" }).toString(),
    });
  } catch {
    throw new SigilenAuthError({ code: "network_error", status: 503, reason: "network_error" });
  }
  if (res.status !== 200) {
    throw new SigilenAuthError({ code: "network_error", status: 503, reason: "network_error" });
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new SigilenAuthError({ code: "network_error", status: 503, reason: "network_error" });
  }
  if (!isRecord(body)) {
    throw new SigilenAuthError({ code: "network_error", status: 503, reason: "network_error" });
  }
  return body;
}

/**
 * Cross-checks the introspection result against the locally verified claims:
 * `active` must be strict-true and sub/client_id/jti, when present, must match.
 */
export function introspectionActive(body: Record<string, unknown>, payload: JWTPayload): boolean {
  if (body["active"] !== true) return false;
  for (const claim of ["sub", "client_id", "jti"] as const) {
    const remote = body[claim];
    if (remote !== undefined && remote !== payload[claim === "client_id" ? "client_id" : claim]) return false;
  }
  return true;
}
