import { createApp } from "./app.js";
import type { SigilenApiOptions } from "@sigilen/api";

interface Env {
  SIGILEN_ISSUER: string;
  SIGILEN_AUDIENCE: string;
  SIGILEN_DPOP_MODE?: string;
}

const app = createApp((c): SigilenApiOptions => {
  const env = c.env as Env;
  const mode = env.SIGILEN_DPOP_MODE;
  return {
    issuer: env.SIGILEN_ISSUER,
    audience: env.SIGILEN_AUDIENCE,
    ...(mode === "allowed" || mode === "required" || mode === "disabled" ? { dpop: { mode } } : {}),
  };
});

export default {
  fetch: app.fetch,
};
