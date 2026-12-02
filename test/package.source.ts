import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { parse } from "yaml";

const read = (file: string): string => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
const manifest = JSON.parse(read("package.json"));

test("the package declaration describes the public signer and its only JavaScript dependency", () => {
  assert.equal(manifest.name, "@bounded-authority-protocol/signer");
  assert.equal(manifest.type, "module");
  assert.equal(manifest.license, "Apache-2.0");
  assert.equal(manifest.publishConfig.access, "public");
  assert.equal(manifest.sideEffects, false);
  assert.deepEqual(manifest.exports, {
    ".": { types: "./dist/src/index.d.ts", default: "./dist/src/index.js" },
    "./package.json": "./package.json",
  });
  assert.equal(manifest.main, manifest.exports["."].default.slice(2));
  assert.equal(manifest.types, manifest.exports["."].types.slice(2));
  assert.ok(existsSync(new URL("../src/index.ts", import.meta.url)));
  assert.deepEqual(manifest.dependencies, { "@bounded-authority-protocol/verifier": "^3.0.0" });
  assert.ok(manifest.files.includes("dist"));
  for (const entry of manifest.files) {
    if (entry !== "dist") assert.ok(existsSync(new URL(`../${entry}`, import.meta.url)), `missing package input: ${entry}`);
  }
});

test("the locked Playwright release matches the qualification browser image", () => {
  const lock = parse(read("pnpm-lock.yaml"));
  const ci = parse(read(".github/workflows/ci.yml"));
  const version = lock.importers["."].devDependencies.playwright.version;
  assert.ok(ci.jobs.browser.container.image.startsWith(`mcr.microsoft.com/playwright:v${version}-noble@sha256:`));
});
