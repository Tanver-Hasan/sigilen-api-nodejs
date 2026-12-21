import { isLoopback } from "./config.js";

const METADATA_EXPLAIN =
  "resource must be an https URL to publish RFC 9728 metadata (an audience such as a URN can still be verified, but cannot have a metadata document)";

/**
 * An audience can be any absolute URI (a URN such as `urn:orders:api` parses as a
 * URL but has no host); only an http(s) URL can publish an RFC 9728 document.
 * https, or http on a loopback host; no userinfo, no fragment; a query is kept.
 * The input value never appears in an error message.
 */
function checkResourceIdentifier(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TypeError("resource must be a URL to publish RFC 9728 metadata (an audience such as a URN can still be verified, but cannot have a metadata document)");
  }
  if (url.username !== "" || url.password !== "") {
    throw new TypeError("resource must not contain userinfo");
  }
  if (url.hash !== "") {
    throw new TypeError("resource must not contain a fragment");
  }
  if (url.protocol === "http:" && !isLoopback(url.hostname)) {
    throw new TypeError(`${METADATA_EXPLAIN} (http is allowed only on localhost)`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError(METADATA_EXPLAIN);
  }
  return url;
}

/**
 * The absolute URL of this resource's RFC 9728 document. Sigilen derives it
 * exactly this way: the resource's path is appended to the well-known path
 * (trailing slash preserved, only "/" itself collapses) and its query is kept.
 */
export function protectedResourceMetadataUrl(resource: string): string {
  const url = checkResourceIdentifier(resource);
  const path = url.pathname === "/" ? "" : url.pathname;
  return `${url.protocol}//${url.host}/.well-known/oauth-protected-resource${path}${url.search}`;
}

/**
 * The pathname of {@link protectedResourceMetadataUrl}. If the resource carries
 * a query, this returns the path only — a query in the resource identifier must
 * be matched by the route separately.
 */
export function protectedResourceMetadataPath(resource: string): string {
  return new URL(protectedResourceMetadataUrl(resource)).pathname;
}

export function buildProtectedResourceMetadata(input: {
  resource: string;
  issuer: string;
  scopesSupported?: readonly string[];
  resourceName?: string;
  resourceDocumentation?: string;
  dpopSigningAlgValuesSupported?: readonly string[];
  dpopBoundAccessTokensRequired?: boolean;
}): Record<string, unknown> {
  // The registered audience string is emitted byte-for-byte; no URL normalization.
  checkResourceIdentifier(input.resource);
  const doc: Record<string, unknown> = {
    resource: input.resource,
    authorization_servers: [input.issuer],
  };
  if (input.scopesSupported !== undefined && input.scopesSupported.length > 0) {
    doc["scopes_supported"] = [...input.scopesSupported];
  }
  if (input.resourceName !== undefined) doc["resource_name"] = input.resourceName;
  if (input.resourceDocumentation !== undefined) doc["resource_documentation"] = input.resourceDocumentation;
  if (input.dpopSigningAlgValuesSupported !== undefined && input.dpopSigningAlgValuesSupported.length > 0) {
    doc["dpop_signing_alg_values_supported"] = [...input.dpopSigningAlgValuesSupported];
  }
  if (input.dpopBoundAccessTokensRequired === true) {
    doc["dpop_bound_access_tokens_required"] = true;
  }
  doc["bearer_methods_supported"] = ["header"];
  return doc;
}
