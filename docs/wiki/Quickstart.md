## Register an API

Register the audience `https://api.example.com` and the scope `orders.read`. Allow the calling client to request both. Replace the example issuer with the exact tenant issuer. An ID token is not an API access token.

In an npm project with Node.js 22 or newer:

```sh
npm install https://github.com/Tanver-Hasan/sigilen-api-nodejs/releases/download/v0.1.0-alpha.0/sigilen-api-0.1.0-alpha.0.tgz
```

Choose one adapter. Save its example as `api.mjs`, then run `node api.mjs`.

## Hono

Install `npm install hono @hono/node-server`.

```js
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { sigilenAuth, requireScopes } from "@sigilen/api/hono";

const api = new Hono();
const config = { issuer: "https://acme.sigilen.example", audience: "https://api.example.com" };
api.get("/orders", sigilenAuth(config), requireScopes("orders.read"), (c) => c.json({ items: [] }));
serve({ fetch: api.fetch, port: 8787 });
```

## Express

Install `npm install express`.

```js
import express from "express";
import { sigilenAuth, requireScopes } from "@sigilen/api/express";

const api = express();
const config = { issuer: "https://acme.sigilen.example", audience: "https://api.example.com" };
api.get("/orders", sigilenAuth(config), requireScopes("orders.read"), (_req, res) => {
  res.json({ items: [] });
});
api.listen(8787);
```

`curl -i http://localhost:8787/orders` should return `401` with a challenge. Through your registered test client, expect `403` without the scope and `200` with it. Replace the empty list with data filtered to the authenticated principal and tenant. See [Deployment](Deployment.md) before enabling multiple replicas.
