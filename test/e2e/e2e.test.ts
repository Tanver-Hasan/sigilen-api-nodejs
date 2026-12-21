import assert from "node:assert/strict";
import { describe, it, before, after } from "node:test";
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { writeFileSync, rmSync } from "node:fs";
import { startIssuer } from "./fake-issuer.js";
import type { E2eIssuer } from "./fake-issuer.js";
import { apiSuite } from "./suite.js";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const children: ChildProcess[] = [];
let issuer: E2eIssuer;

async function waitForServer(url: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const res = await fetch(url);
      if (res.status > 0) return;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) throw new Error(`server at ${url} did not start`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

function spawnNode(args: string[], cwd: string, env: Record<string, string>): ChildProcess {
  const child = spawn(process.execPath, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr?.on("data", (d: Buffer) => {
    if (process.env["E2E_VERBOSE"] === "1") process.stderr.write(d);
  });
  children.push(child);
  return child;
}

function kill(child: ChildProcess | undefined): Promise<void> {
  return new Promise((resolve) => {
    if (child === undefined || child.exitCode !== null || child.killed) return resolve();
    if (process.platform === "win32" && child.pid !== undefined) {
      // SIGTERM only reaches the node wrapper; workerd children would survive.
      spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"]).once("exit", () => resolve());
      setTimeout(resolve, 5000).unref();
      return;
    }
    child.once("exit", () => resolve());
    child.kill();
    setTimeout(() => {
      if (child.exitCode === null) child.kill("SIGKILL");
      resolve();
    }, 5000).unref();
  });
}

const suiteNames = [
  "health",
  "missingToken",
  "advertisedMetadataResolves",
  "validToken",
  "wrongAudience",
  "expired",
  "scopeForbidden",
  "writeScope",
  "optionalBothWays",
  "dpopBound",
  "dpopAsBearerRefused",
  "metadata",
] as const;

function runSuiteAgainst(getBase: () => string, label: string, getAudience: () => string): void {
  for (const name of suiteNames) {
    it(`${label}: ${name}`, async () => {
      const fn = apiSuite(getBase, issuer, getAudience)[name];
      assert.ok(fn !== undefined);
      await fn();
    });
  }
}

let expressBase = "";
let honoBase = "";

before(async () => {
  issuer = await startIssuer();
  const expressPort = 31_101;
  const honoPort = 31_102;
  spawnNode(["--import", "tsx", "src/server.ts"], join(repoRoot, "examples", "express"), {
    SIGILEN_ISSUER: issuer.url,
    SIGILEN_AUDIENCE: `http://127.0.0.1:${expressPort}`,
    PORT: String(expressPort),
  });
  spawnNode(["--import", "tsx", "src/node.ts"], join(repoRoot, "examples", "hono"), {
    SIGILEN_ISSUER: issuer.url,
    SIGILEN_AUDIENCE: `http://127.0.0.1:${honoPort}`,
    PORT: String(honoPort),
  });
  expressBase = `http://127.0.0.1:${expressPort}`;
  honoBase = `http://127.0.0.1:${honoPort}`;
  await waitForServer(`${expressBase}/health`);
  await waitForServer(`${honoBase}/health`);
});

after(async () => {
  for (const child of children.splice(0)) await kill(child);
  issuer?.close();
  rmSync(join(repoRoot, "examples", "hono", ".dev.vars"), { force: true });
});

describe("E2E express on Node", () => {
  runSuiteAgainst(() => expressBase, "express-node", () => expressBase);
});

describe("E2E hono on Node", () => {
  runSuiteAgainst(() => honoBase, "hono-node", () => honoBase);
});

const SKIP_WORKERD = process.env["SIGILEN_E2E_SKIP_WORKERD"] === "1";

describe("E2E hono on workerd (wrangler dev)", { skip: SKIP_WORKERD }, () => {
  let workerdBase = "";

  before(async () => {
    const port = 31_103;
    const exampleDir = join(repoRoot, "examples", "hono");
    // .dev.vars is git-ignored; the test writes it and removes it in after().
    writeFileSync(
      join(exampleDir, ".dev.vars"),
      `SIGILEN_ISSUER=${issuer.url}\nSIGILEN_AUDIENCE=http://127.0.0.1:${port}\n`,
    );
    const wranglerBin = join(exampleDir, "node_modules", "wrangler", "bin", "wrangler.js");
    spawnNode(
      [wranglerBin, "dev", "--local", "--ip", "127.0.0.1", "--port", String(port)],
      exampleDir,
      {},
    );
    workerdBase = `http://127.0.0.1:${port}`;
    await waitForServer(`${workerdBase}/health`, 60_000);
  });

  runSuiteAgainst(() => workerdBase, "hono-workerd", () => workerdBase);
});
