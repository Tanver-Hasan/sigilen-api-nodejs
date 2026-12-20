import { SigilenAuthError } from "./errors.js";
import type { NormalizedOptions } from "./config.js";
import { checkEndpointUrl } from "./config.js";

export interface IssuerMetadata {
  readonly jwksUri: string;
  readonly introspectionEndpoint: string | null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Loads `{issuer}/.well-known/openid-configuration`. The document's `issuer`
 * must equal the configured issuer exactly; `jwks_uri` must be https (loopback
 * http allowed); `introspection_endpoint`, when needed, must sit on the issuer
 * origin. Successful results are cached per instance; failures are not.
 */
export class Discovery {
  private cached: IssuerMetadata | null = null;
  private pending: Promise<IssuerMetadata> | null = null;

  constructor(private readonly options: NormalizedOptions) {}

  /** The JWKS location — configured `jwksUri` wins and never touches discovery. */
  async jwksUri(): Promise<string> {
    if (this.options.jwksUri !== null) return this.options.jwksUri;
    return (await this.metadata()).jwksUri;
  }

  /** Lazily fetched only when introspecting. */
  async introspectionEndpoint(): Promise<string | null> {
    return (await this.metadata()).introspectionEndpoint;
  }

  /** Successful results cache per instance; failures are not cached. Concurrent callers share one fetch. */
  private async metadata(): Promise<IssuerMetadata> {
    if (this.cached !== null) return this.cached;
    if (this.pending === null) {
      this.pending = this.fetchDocument().then(
        (doc) => {
          this.cached = doc;
          this.pending = null;
          return doc;
        },
        (err: unknown) => {
          this.pending = null;
          throw err;
        },
      );
    }
    return this.pending;
  }

  private async fetchDocument(): Promise<IssuerMetadata> {
    const o = this.options;
    const url = `${o.issuer}/.well-known/openid-configuration`;
    let res: Response;
    try {
      res = await o.fetch(url, {
        redirect: "manual",
        signal: AbortSignal.timeout(o.timeoutMs),
        headers: { accept: "application/json" },
      });
    } catch {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
    }
    if (!res.ok) {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
    }
    let doc: unknown;
    try {
      doc = await res.json();
    } catch {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
    }
    if (!isRecord(doc) || doc["issuer"] !== o.issuer) {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "issuer_mismatch" });
    }
    const jwksUri = doc["jwks_uri"];
    if (typeof jwksUri !== "string" || jwksUri.length === 0) {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
    }
    try {
      checkEndpointUrl(jwksUri, "jwks_uri");
    } catch {
      throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
    }
    let introspectionEndpoint: string | null = null;
    const introspect = doc["introspection_endpoint"];
    if (typeof introspect === "string" && introspect.length > 0) {
      let introspectUrl: URL;
      try {
        introspectUrl = checkEndpointUrl(introspect, "introspection_endpoint");
      } catch {
        throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "discovery_failed" });
      }
      if (introspectUrl.origin !== new URL(o.issuer).origin) {
        throw new SigilenAuthError({ code: "discovery_failed", status: 503, reason: "issuer_mismatch" });
      }
      introspectionEndpoint = introspectUrl.toString();
    }
    return { jwksUri: new URL(jwksUri).toString(), introspectionEndpoint };
  }
}
