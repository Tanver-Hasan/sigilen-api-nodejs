import assert from "node:assert/strict";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../docs/wiki/", import.meta.url);
const read = (page) => readFileSync(new URL(page, root), "utf8");

test("RS-40 / RS-41: install the built release before importing either adapter", () => {
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  const url = `https://github.com/Tanver-Hasan/sigilen-api-nodejs/releases/download/v${version}/sigilen-api-${version}.tgz`;
  assert.ok(readFileSync("README.md", "utf8").includes(`npm install ${url}`));
  assert.ok(read("Quickstart.md").includes(`npm install ${url}`));
  for (const adapter of ["express", "hono"]) assert.ok(read("Quickstart.md").includes(`@sigilen/api/${adapter}`));
});

test("C-60: all guides are navigable and examples do not log credentials", () => {
  const pages = readdirSync(root);
  assert.ok(pages.includes("Home.md"));
  for (const page of pages) {
    assert.match(page, /^[A-Za-z_][A-Za-z0-9_-]*\.md$/);
    assert.ok(lstatSync(new URL(page, root)).isFile());
    if (page !== "_Sidebar.md") assert.ok(read("_Sidebar.md").includes(`](${page})`), page);
    for (const [, link] of read(page).matchAll(/\]\(([^)]+)\)/g)) {
      assert.ok(link.startsWith("https://") || pages.includes(link), `${page}: ${link}`);
    }
    for (const [, code] of read(page).matchAll(/```(?:ts|js)\n([\s\S]*?)```/g)) {
      assert.doesNotMatch(code, /console\.\w+\(|\.json\([^;]*(?:accessToken|refreshToken|idToken|clientSecret)\b/, page);
    }
  }
});
