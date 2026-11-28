import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const name = "@bounded-authority-protocol/verifier";
const repository = "https://github.com/baselabs/bounded_authority_protocol_typescript.git";
const dependency = (dir) => join(dir, "node_modules", name);
const run = (cwd, command, ...args) => execFileSync(command, args, {
  cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000,
}).trim();

function pin(dir) {
  const file = join(dir, "VERIFIER_SOURCE");
  if (!lstatSync(file, { throwIfNoEntry: false })) return undefined;
  const value = JSON.parse(readFileSync(file, "utf8"));
  assert.deepEqual(Object.keys(value).sort(), ["candidate", "format", "protocolCandidate"]);
  assert.equal(value.format, "bap-verifier-candidate/1");
  assert.match(value.candidate, /^[a-f0-9]{40}$/);
  assert.match(value.protocolCandidate, /^[a-f0-9]{40}$/);
  return value;
}

function verify(dir, source) {
  assert.equal(run(dir, "git", "rev-parse", "HEAD"), source.candidate, "verifier commit differs");
  const protocol = JSON.parse(readFileSync(join(dir, "conformance/SOURCE"), "utf8"));
  assert.equal(protocol.format, "bap-corpus-source/1");
  assert.equal(protocol.candidate, source.protocolCandidate, "protocol commit differs");
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  assert.equal(pkg.name, name);
  assert.ok(existsSync(join(dir, pkg.main)), "candidate verifier build missing");
}

function replaceDependency(dir, target) {
  const link = dependency(dir);
  assert.ok(lstatSync(link).isSymbolicLink(), "frozen pnpm dependency must be a symlink");
  unlinkSync(link);
  symlinkSync(target, link, "dir");
}

function install() {
  const source = pin(root);
  if (!source) return;
  assert.equal(process.env.GITHUB_ACTIONS, "true", "build the pinned verifier in CI");
  const runnerTemp = process.env.RUNNER_TEMP;
  assert.ok(runnerTemp, "GitHub runner temporary directory is required");
  // TypeScript only remaps package import outputs to source outside node_modules.
  const checkout = mkdtempSync(join(realpathSync(runnerTemp), "bap-verifier-candidate-"));
  try {
    run(checkout, "git", "init", "--quiet");
    run(checkout, "git", "fetch", "--quiet", "--depth=1", repository, source.candidate);
    run(checkout, "git", "-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", "FETCH_HEAD");
    const pkg = JSON.parse(readFileSync(join(checkout, "package.json"), "utf8"));
    const signer = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    assert.equal(pkg.version, signer.dependencies[name].replace(/^[~^]/, ""), "candidate base version differs");
    assert.equal(pkg.packageManager, signer.packageManager, "candidate pnpm pin differs");
    run(checkout, "corepack", pkg.packageManager, "install", "--frozen-lockfile", "--ignore-scripts");
    run(checkout, "corepack", pkg.packageManager, "run", "build");
    verify(checkout, source);
    replaceDependency(root, checkout);
  } catch (error) {
    rmSync(checkout, { recursive: true, force: true });
    throw error;
  }
}

/** Use the verified candidate after a separate frozen install of a committed API export. */
export function linkCandidateVerifier(dir, installed) {
  const source = pin(dir);
  if (!source) return;
  const target = realpathSync(dependency(installed));
  verify(target, source);
  replaceDependency(dir, target);
}

/** Pack the exact verifier used for candidate consumers. Returns undefined in release mode. */
export function packCandidateVerifier(out) {
  const source = pin(root);
  if (!source) return undefined;
  const dir = realpathSync(dependency(root));
  verify(dir, source);
  mkdirSync(out, { recursive: true });
  const [archive] = JSON.parse(run(dir, "npm", "pack", "--json", "--ignore-scripts", "--pack-destination", out));
  return join(out, archive.filename);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [, , command, out] = process.argv;
  if (command === "--pack" && out) {
    const archive = packCandidateVerifier(resolve(out));
    if (archive) console.log(archive);
  } else if (command === undefined) {
    install();
  } else {
    throw new Error("invalid verifier candidate command");
  }
}
