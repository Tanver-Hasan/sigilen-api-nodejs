import { checkEndpointUrl } from "./config.js";

/** RFC 9728 §3.1: the well-known path carries the resource's own path. */
export function protectedResourceMetadataPath(resource: string): string {
  const url = checkEndpointUrl(resource, "resource");
  const path = url.pathname === "/" ? "" : url.pathname.replace(/\/+$/, "");
  return `/.well-known/oauth-protected-resource${path}`;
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
  const resource = checkEndpointUrl(input.resource, "resource").toString();
  const doc: Record<string, unknown> = {
    resource,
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
