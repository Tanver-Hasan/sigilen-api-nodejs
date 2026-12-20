import { serve } from "@hono/node-server";
import { createApp } from "./app.js";

const issuer = process.env["SIGILEN_ISSUER"] ?? "";
const audience = process.env["SIGILEN_AUDIENCE"] ?? "";
if (issuer === "" || audience === "") {
  console.error("Set SIGILEN_ISSUER and SIGILEN_AUDIENCE (see .env.example)");
  process.exit(1);
}
const dpopMode = process.env["SIGILEN_DPOP_MODE"];
const port = Number(process.env["PORT"] ?? 3000);

const app = createApp({
  issuer,
  audience,
  ...(dpopMode === "allowed" || dpopMode === "required" || dpopMode === "disabled"
    ? { dpop: { mode: dpopMode } }
    : {}),
});

serve({ fetch: app.fetch, port }, (info) => {
  console.log(`listening on http://localhost:${info.port}`);
});
