// The packed package as a consumer receives it (pnpm test:tarball, which builds first). It takes the
// release tarball (packed by tools/pack.mjs, or BAP_TARBALL when the release workflow packed it) and
// the verifier exactly as installed here, installs both offline into a scratch consumer outside the
// repository, and then:
//   - typechecks a consumer of the whole public API with skipLibCheck false and
//     types [], under NodeNext and Bundler resolution, lib ES2022 alone and ES2022 + DOM, and each
//     condition set a consumer can select (none, bap-portable, deno, bun): no public declaration may
//     need a Node or DOM global type;
//   - red-proof: the same typecheck fails once one public declaration in the installed copy leaks a
//     node:crypto type;
//   - runs the consumer: it signs a v1, a v2 and a v3 envelope through the installed signer with
//     generated keys and verifies each through the installed verifier, on Node (the verifier's node
//     backend), Node with --conditions=bap-portable, Deno and Bun (the portable backend);
//   - probes the closed deep-import surface: every dist path refuses, on Node, Deno and Bun;
//   - builds WebCrypto key handles from each runtime's own non-extractable keys through the installed
//     package and verifies what they sign (and that an extractable pair is refused).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { pack } from "../tools/pack.mjs";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const MANIFEST = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")) as Record<string, unknown>;
const NAME = "@bounded-authority-protocol/signer";
const VERIFIER = "@bounded-authority-protocol/verifier";
const run = (cmd: string, args: string[], cwd: string) => execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const scratch = mkdtempSync(join(tmpdir(), "bap-signer-tarball-"));
const consumer = join(scratch, "consumer");
let tarball = "";

const CONSUMER_TS = `
import {
  signReport, signLocalLoopbackReport, signAnchor, signGrant, signKeyTransition,
  signV2Report, signV2Anchor, signV2Grant, signV2KeyTransition,
  signV3Report, signV3Anchor, signV3Grant, signV3AttestedGrant, signV3KeyTransition,
  signContentAssertion, signEs256ContentAssertion, signActionApproval, signEs256ActionApproval,
  type SigningBackend, type ContentAssertionInput, type ActionApprovalInput,
  signOfflineGrant, signDelegatedGrant, signBudgetAssertion, signBudgetWindow, signSignedResponse,
  signDetachedArtifact, signQueryProjection, signPermissionAnswer, signSessionProof, signEnforcementAcknowledgment,
  signTerminalReceipt, signAttestedGrant, signV2AttestedGrant, checkReportGrant, signingPurpose, ed25519PurposeBackend,
  type ProfileSignerResult, type ProfileSignerErrorCode, type PurposeSigningBackend, type PurposeKeySnapshot,
  type SigningPurpose, type AttestedGrantOptions, type V3AttestedGrantOptions, type GrantCompact, type WebCryptoPurposeOptions,
  type KeyHandle, type Es256KeyHandle, type SignerResult, type Envelope, type ReportInput, type GrantInput,
  type V2GrantInput, type V2SelectorInput, type V3GrantInput, type SignerErrorCode,
  ed25519KeyHandle, es256KeyHandle, type WebCryptoKeyLike, type WebCryptoKeyPairLike, type WebCryptoHandleOptions,
} from "${NAME}";
const handle: KeyHandle = { sign: (m: Uint8Array) => m, publicKey: () => new Uint8Array(32), thumbprint: () => "" };
const ecHandle: Es256KeyHandle = { sign: async (m: Uint8Array) => m, publicKey: async () => new Uint8Array(65), thumbprint: () => "" };
const lte: V2SelectorInput = { kind: "lte", path: ["amount"], value: { t: "int", v: 1 } };
export async function uses(r: ReportInput, g: GrantInput, g2: V2GrantInput, g3: V3GrantInput): Promise<SignerErrorCode | Envelope> {
  const a: SignerResult<Envelope> = await signReport(r, handle);
  await Promise.all([signLocalLoopbackReport(r, handle), signGrant(g, handle), signV2Grant(g2, handle), signV3Grant(g3, ecHandle), signV2Report(r, handle), signV3Report(r, ecHandle)]);
  return a.ok ? a.value : a.error;
}
export function es256Attested(input: V3GrantInput, opts: V3AttestedGrantOptions): Promise<ProfileSignerResult<GrantCompact>> {
  // @ts-expect-error The ES256 attested signer requires a roleAttestation option.
  void signV3AttestedGrant(input, ecHandle, {});
  return signV3AttestedGrant(input, ecHandle, opts);
}
export async function content(input: ContentAssertionInput, approval: ActionApprovalInput, backend: SigningBackend) {
  return Promise.all([
    signContentAssertion(input, backend), signEs256ContentAssertion(input, backend),
    signActionApproval(approval, backend), signEs256ActionApproval(approval, backend),
  ]);
}
export const profiles = [
  signOfflineGrant, signDelegatedGrant, signBudgetAssertion, signBudgetWindow, signSignedResponse,
  signDetachedArtifact, signQueryProjection, signPermissionAnswer, signSessionProof, signEnforcementAcknowledgment,
  signTerminalReceipt, signAttestedGrant, signV2AttestedGrant, checkReportGrant, signingPurpose, ed25519PurposeBackend,
] as const;
export async function purposive(input: GrantInput, pair: WebCryptoKeyPairLike, opts: WebCryptoPurposeOptions, attested: AttestedGrantOptions):
    Promise<ProfileSignerResult<unknown>> {
  const made = await ed25519PurposeBackend(pair, opts);
  if (!made.ok) return made;
  const backend: PurposeSigningBackend = made.value;
  const snapshot: PurposeKeySnapshot = await backend.resolve();
  const purpose: SigningPurpose | undefined = snapshot.purposes[0];
  const result = await signAttestedGrant(input, backend, attested);
  if (result.ok) return result;
  const error: ProfileSignerErrorCode = result.error;
  return { ok: false, error };
}
export const all = [signAnchor, signKeyTransition, signV2Anchor, signV2KeyTransition, signV3Anchor, signV3KeyTransition, lte] as const;
// The key-handle factories take a structural pair: no DOM or Node global type is needed to call them.
export async function keyHandles(pair: WebCryptoKeyPairLike, key: WebCryptoKeyLike, opts: WebCryptoHandleOptions) {
  const a: SignerResult<KeyHandle> = await ed25519KeyHandle(pair, opts);
  const b: SignerResult<Es256KeyHandle> = await es256KeyHandle({ privateKey: key, publicKey: key });
  return [a, b] as const;
}
`;

// Sign then verify through the installed packages, with keys generated by @noble/curves (installed
// offline from the store as the verifier's own dependency closure brings it in).
const CONSUMER_JS = `
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { BACKEND_ID, actionApproval, boundsMaximum, checkEnvelope, thumbprint, base64urlEncode, detachedArtifact, offlineGrant, sha256, utf8Str, v2, v3 } from "${VERIFIER}";
import { ed25519KeyHandle, ed25519PurposeBackend, es256KeyHandle, signActionApproval, signEs256ActionApproval, signGrant, signReport,
  signV2Grant, signV2Report, signV3Grant, signV3Report, signOfflineGrant, signDetachedArtifact,
  signTerminalReceipt, checkReportGrant, signingPurpose } from "${NAME}";
const b64 = (b) => utf8Str(base64urlEncode(b));
const edHandle = (role) => {
  const { secretKey, publicKey } = ed25519.keygen();
  return { publicKey, handle: { sign: (m) => ed25519.sign(m, secretKey), publicKey: () => publicKey,
    thumbprint: () => thumbprint({ kty: "OKP", crv: "Ed25519", x: b64(publicKey) }),
    signingIdentity: () => ({ role, keyId: role + "-key", publicKey }) } };
};
const ecHandle = (role) => {
  const { secretKey, publicKey } = p256.keygen();
  const raw = p256.Point.fromBytes(publicKey).toBytes(false);
  const jkt = v3.thumbprint({ crv: "P-256", kty: "EC", x: b64(raw.subarray(1, 33)), y: b64(raw.subarray(33)) });
  return { publicKey: raw, handle: { sign: (m) => p256.sign(m, secretKey, { lowS: false, prehash: true, format: "compact" }), publicKey: () => raw,
    thumbprint: () => jkt, signingIdentity: () => ({ role, keyId: role + "-key", publicKey: raw }) } };
};
const ISS = "https://issuer.example.test", AUD = "https://resource.example.test", INV = "550e8400-e29b-41d4-a716-446655440000";
const args = { t: "object", v: new Map([["amount", { t: "int", v: 5000 }]]) };
const grantInput = (jkt, selectors) => ({ issuer: ISS, grantId: "urn:example:grant:t", audiences: [AUD], issuedAt: 1000, notBefore: 1000, expiresAt: 2000, holderThumbprint: jkt, operations: [{ name: "transfer", selectors }] });
const report = (grantCompact) => ({ grantCompact, operation: "transfer", method: "POST", targetUri: AUD + "/invoke", invocationId: INV, castArguments: args });
const expected = (key) => ({ trustedIssuer: { keyId: "issuer-key", publicKey: key }, issuer: ISS, audience: AUD, method: "POST", targetUri: AUD + "/invoke", invocationId: INV, operation: "transfer", castArguments: args, evaluationTime: 1500, clockSkew: 60, proofMaxAge: 300, nonce: { kind: "not_required" } });
const opts = { issuedAt: 1500, proofId: "urn:example:proof:t" };
const out = { backend: BACKEND_ID };
{ const iss = edHandle("issuer"), hol = edHandle("holder");
  const g = await signGrant(grantInput(hol.handle.thumbprint(), [{ kind: "all" }]), iss.handle);
  const e = await signReport(report(g.value.grant), hol.handle, opts);
  out.v1 = checkEnvelope(e.value.grant, e.value.proof, expected(iss.publicKey)).ok; }
{ const iss = edHandle("issuer"), hol = edHandle("holder");
  const g = await signV2Grant(grantInput(hol.handle.thumbprint(), [{ kind: "lte", path: ["amount"], value: { t: "int", v: 10000 } }]), iss.handle);
  const e = await signV2Report(report(g.value.grant), hol.handle, opts);
  out.v2 = v2.checkEnvelope(e.value.grant, e.value.proof, expected(iss.publicKey)).ok; }
{ const iss = ecHandle("issuer"), hol = ecHandle("holder");
  const g = await signV3Grant(grantInput(hol.handle.thumbprint(), [{ kind: "all" }]), iss.handle);
  const e = g.ok ? await signV3Report(report(g.value.grant), hol.handle, opts) : g;
  out.v3 = e.ok && v3.checkEnvelope(e.value.grant, e.value.proof, expected(iss.publicKey)).ok; }
// WebCrypto key handles from the installed package: real non-extractable keys from this runtime's own
// crypto.subtle sign a v1 envelope (Ed25519) and a v3 envelope (P-256) that the installed verifier accepts.
{ const s = globalThis.crypto.subtle;
  const raw = async (p) => new Uint8Array(await s.exportKey("raw", p.publicKey));
  const edIss = await s.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const iss = await ed25519KeyHandle(edIss, { keyId: "issuer-key", role: "issuer" });
  const hol = await ed25519KeyHandle(await s.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]));
  const g = await signGrant(grantInput(await hol.value.thumbprint(), [{ kind: "all" }]), iss.value);
  const e = g.ok ? await signReport(report(g.value.grant), hol.value, opts) : g;
  const ecIssPair = await s.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const ecIss = await es256KeyHandle(ecIssPair, { keyId: "issuer-key", role: "issuer" });
  const ecHol = await es256KeyHandle(await s.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]));
  const g3 = await signV3Grant(grantInput(await ecHol.value.thumbprint(), [{ kind: "all" }]), ecIss.value);
  const e3 = g3.ok ? await signV3Report(report(g3.value.grant), ecHol.value, opts) : g3;
  const extractable = await ed25519KeyHandle(await s.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  out.webcrypto = e.ok && checkEnvelope(e.value.grant, e.value.proof, expected(await raw(edIss))).ok &&
    e3.ok && v3.checkEnvelope(e3.value.grant, e3.value.proof, expected(await raw(ecIssPair))).ok &&
    !extractable.ok && extractable.error === "invalid_key_handle"; }
{
  const holder = edHandle("holder");
  const pair = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const root = await ed25519PurposeBackend(pair, { keyId: "issuer-key", keyVersion: "v1", purposes: ["offline_grant", "federation_envelope"] });
  const publicKey = (await root.value.resolve()).publicKey;
  const grant = await signOfflineGrant({ ...grantInput(holder.handle.thumbprint(), ["all"]),
    limits: { count: 1, currency: "USD", value: 20, windowEnd: 1800, freshness: 30 } }, root.value);
  const grantCompact = grant.value.grant;
  const expectedGrant = { issuer: ISS, audience: AUD, evaluationTime: 1500, clockSkew: 0 };
  const trustedIssuer = { keyId: "issuer-key", publicKey };
  const reportInput = report(grantCompact);
  const record = { amount: 1, unit: "count", endpoint: "catalogue", eventTime: 1500, grantId: "urn:example:grant:t",
    invocationId: INV, operation: "transfer", sequence: 1 };
  const recordBytes = detachedArtifact.consumptionRecord.encode(record).value;
  const snapshot = { keyId: "holder-key", keyVersion: "v1", publicKey: holder.publicKey, purposes: ["artifact_proof"] };
  const signedFile = await signDetachedArtifact({ ...reportInput, artifactFormat: "io.bounded-authority/consumption-record",
    artifactDigest: detachedArtifact.artifactDigest(recordBytes).value }, {
    resolve: () => snapshot,
    sign(captured, purpose, input) {
      if (captured.keyVersion !== snapshot.keyVersion || !snapshot.purposes.includes(purpose) ||
          signingPurpose(input) !== purpose) throw new Error("custody scope");
      return holder.handle.sign(input);
    },
  }, opts);
  const receipt = await signTerminalReceipt({ contentDigest: "sha-256:" + b64(sha256(new TextEncoder().encode("receipt"))) }, root.value, { issuedAt: 1500 });
  out.profiles = offlineGrant.verifyGrant(grantCompact, trustedIssuer, expectedGrant).ok &&
    checkReportGrant(reportInput, { major: 2, holderPublicKey: holder.publicKey, issuedAt: 1500 }).ok &&
    signedFile.ok && detachedArtifact.consumptionRecord.check(grantCompact, signedFile.value.proof, recordBytes,
      { ...expectedGrant, trustedIssuer, record, castArguments: args, proofMaxAge: 300, nonce: { kind: "not_required" } }).ok &&
    receipt.ok && receipt.value.signature.protected.b64 === false;
}
for (const [suite, createKey, produce, verify] of [
  ["eddsa", edHandle, signActionApproval, actionApproval.verifyEddsa],
  ["es256", ecHandle, signEs256ActionApproval, actionApproval.verifyEs256],
]) {
  const { publicKey, handle } = createKey("reviewer");
  const backend = {
    resolve: () => ({ suite, keyVersion: "key-v1", keyId: "reviewer-key", publicKey, approverRole: "reviewer" }),
    sign: (key, message) => {
      if (key.keyVersion !== "key-v1") throw new Error("unexpected key version");
      return handle.sign(message);
    },
  };
  const revisionDigest = new Uint8Array(32).fill(4);
  const record = {
    requestId: "maintenance-1", revisionDigest, subject: "ventilation", action: "inspect",
    resources: ["filter-a", "filter-b"], approverRole: "reviewer",
  };
  const signed = await produce({ jti: "review-1", iss: "review-service", aud: "maintenance", iat: 10, nbf: 15, exp: 40, record }, backend);
  const context = {
    trustDomain: "laboratory", audience: "maintenance", requestId: "maintenance-1", revisionDigest,
    subject: "ventilation", action: "inspect", resources: ["filter-a", "filter-b"], roles: ["reviewer"],
    now: 20, maxStaleness: 5, maxLifetime: 30, bounds: boundsMaximum(), recordBounds: {},
    snapshot: {
      trustDomain: "laboratory", suite, provenance: "enrolled-keys", asOf: 15,
      entries: [{
        issuer: "review-service", roles: ["reviewer"],
        key: { keyId: "reviewer-key", publicKey, validFrom: 10, validBefore: 40 },
      }],
    },
  };
  out[suite] = signed.ok && verify(signed.value.record, signed.value.contentAssertion, context).ok;
}
console.log(JSON.stringify(out));
`;

test.before(() => {
  // The tarball the release publishes: BAP_TARBALL when the release workflow packed it already,
  // otherwise packed here by the same script (tools/pack.mjs).
  tarball = process.env.BAP_TARBALL ?? pack(join(scratch, "packed")).file;
  // The verifier exactly as this repository resolves it (the registry copy, or a local build).
  const verifierDir = realpathSync(join(REPO, "node_modules", ...VERIFIER.split("/")));
  const verifierOut = join(scratch, "verifier");
  mkdirSync(verifierOut);
  run("pnpm", ["pack", "--pack-destination", verifierOut], verifierDir);
  const verifierTarball = join(verifierOut, readdirSync(verifierOut).find((f) => f.endsWith(".tgz"))!);
  mkdirSync(consumer);
  writeFileSync(join(consumer, "package.json"), JSON.stringify({
    name: "bap-signer-consumer", private: true, type: "module",
    dependencies: { [NAME]: `file:${tarball}`, [VERIFIER]: `file:${verifierTarball}`, "@noble/curves": "2.4.0" },
    pnpm: { overrides: { [VERIFIER]: `file:${verifierTarball}` } },
  }));
  // --prefer-offline, not --offline: a fresh CI runner has no pnpm metadata cache for the
  // packed tarball's own dependencies, so it must be allowed to fetch them.
  run("pnpm", ["install", "--prefer-offline", "--ignore-scripts", "--config.confirmModulesPurge=false"], consumer);
  writeFileSync(join(consumer, "consumer.ts"), CONSUMER_TS);
  writeFileSync(join(consumer, "main.mjs"), CONSUMER_JS);
});
test.after(() => rmSync(scratch, { recursive: true, force: true }));

function typecheck(moduleResolution: "NodeNext" | "Bundler", lib: string[], customConditions: string[]): string[] {
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: moduleResolution === "NodeNext" ? ts.ModuleKind.NodeNext : ts.ModuleKind.ESNext,
    moduleResolution: moduleResolution === "NodeNext" ? ts.ModuleResolutionKind.NodeNext : ts.ModuleResolutionKind.Bundler,
    lib: lib.map((l) => `lib.${l.toLowerCase()}.d.ts`),
    types: [],
    strict: true,
    skipLibCheck: false,
    noEmit: true,
    ...(customConditions.length > 0 ? { customConditions } : {}),
  };
  const program = ts.createProgram({ rootNames: [join(consumer, "consumer.ts")], options });
  return ts.getPreEmitDiagnostics(program).map((d) => `${d.file?.fileName.replace(consumer, "") ?? ""} TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`);
}

test("the exports map closes deep imports: every dist path refuses, on each runtime", () => {
  // Node names the exports refusal itself; Deno and Bun surface it as a module-not-found error
  // (Deno's message carries the underlying ERR_PACKAGE_PATH_NOT_EXPORTED).
  const expected: Record<string, { cmd: readonly [string, ...string[]]; code: string }> = {
    node: { cmd: ["node", "probe.mjs"], code: "ERR_PACKAGE_PATH_NOT_EXPORTED" },
    deno: { cmd: ["deno", "run", "--allow-read", "--allow-env", "probe.mjs"], code: "ERR_MODULE_NOT_FOUND" },
    bun: { cmd: ["bun", "probe.mjs"], code: "ERR_MODULE_NOT_FOUND" },
  };
  const probe = (cmd: readonly [string, ...string[]], specifier: string) => {
    writeFileSync(join(consumer, "probe.mjs"), `import(${JSON.stringify(specifier)}).then((m) => console.log(typeof m.signReport), (e) => console.log(e.code));`);
    const [c, ...rest] = cmd;
    return run(c, rest, consumer).trim();
  };
  for (const [runtime, { cmd, code }] of Object.entries(expected)) {
    for (const p of ["dist/src/index.js", "dist/src/es256.js", "dist/src/apiV2.js", "dist/src/webcrypto.js", "dist/src/profile-grants.js", "dist/src/profile-proofs.js", "dist/src/report-grant.js", "dist/src/es256"]) {
      assert.equal(probe(cmd, `${NAME}/${p}`), code, `${runtime}: ${p}`);
    }
  }
});

test("the tarball ships the built package and no source, tests or tools", () => {
  const files = run("tar", ["-tzf", tarball], scratch).split("\n").filter(Boolean);
  for (const f of ["package/dist/src/index.js", "package/dist/src/index.d.ts", "package/dist/src/apiV2.js", "package/dist/src/es256.js", "package/dist/src/webcrypto.js", "package/dist/src/webcrypto.d.ts", "package/LICENSE", "package/NOTICE", "package/SECURITY.md", "package/CHANGELOG.md", "package/CONTRIBUTING.md", "package/IPR.md", "package/usage-rules.md", "package/docs/tutorials/getting-started.md", "package/docs/tutorials/notebooks/grant-and-proof.ipynb",
    "package/docs/tutorials/notebooks/files-queries-responses.ipynb", "package/docs/tutorials/notebooks/offline-delegation-budgets.ipynb",
    "package/docs/how-to/files-queries-responses.md", "package/docs/how-to/offline-delegation.md", "package/docs/how-to/agent-sessions.md",
    "package/dist/src/profile-grants.d.ts", "package/dist/src/profile-proofs.d.ts", "package/dist/src/report-grant.d.ts"]) {
    assert.ok(files.includes(f), `${f} is packed`);
  }
  assert.ok(!files.some((f) => /^package\/(src|test|tools|web|browser)\//.test(f)), "no source, tests, tools or pages");
  assert.ok(!files.some((f) => f.startsWith("package/dist/test/")), "no compiled tests");
});

for (const moduleResolution of ["NodeNext", "Bundler"] as const) {
  for (const lib of [["ES2022"], ["ES2022", "DOM"]]) {
    for (const conditions of [[], ["bap-portable"], ["deno"], ["bun"]]) {
      test(`consumer typecheck: ${moduleResolution}, lib ${lib.join("+")}, conditions [${conditions.join(",")}], skipLibCheck false, types []`, () => {
        assert.deepEqual(typecheck(moduleResolution, lib, conditions), []);
      });
    }
  }
}

for (const [label, args, want] of [
  ["node (default conditions)", ["node", "main.mjs"], "node"],
  ["node --conditions=bap-portable", ["node", "--conditions=bap-portable", "main.mjs"], "portable"],
  ["deno", ["deno", "run", "--allow-read", "--allow-env", "main.mjs"], "portable"],
  ["bun", ["bun", "main.mjs"], "portable"],
] as const) {
  test(`consumer runtime: ${label}: the verifier resolves the ${want} backend; envelopes, profiles and approvals sign then verify`, () => {
    const [cmd, ...rest] = args;
    const out = JSON.parse(run(cmd, [...rest], consumer).trim()) as Record<string, unknown>;
    assert.deepEqual(out, { backend: want, v1: true, v2: true, v3: true, webcrypto: true, profiles: true, eddsa: true, es256: true });
  });
}

test("red-proof: a node:crypto type leaked into one public declaration fails the ES2022-only typecheck", () => {
  // The leak targets index.d.ts, which the root import always reaches. es256.d.ts is the one public
  // declaration file that no root-reachable declaration imports, so it is not in the program; the
  // rest below the root (api, apiV2, apiV3, v3, handle, webcrypto) still are, through index.d.ts's
  // re-exports.
  const installed = join(consumer, "node_modules", ...NAME.split("/"), "dist/src/index.d.ts");
  const original = readFileSync(installed, "utf8");
  try {
    appendFileSync(installed, '\nimport type { KeyObject } from "node:crypto";\nexport declare function leaked(): KeyObject;\n');
    const diagnostics = typecheck("NodeNext", ["ES2022"], []);
    assert.ok(diagnostics.some((d) => d.includes("index.d.ts") && d.includes("node:crypto")), diagnostics.join("\n"));
  } finally {
    writeFileSync(installed, original);
  }
  assert.deepEqual(typecheck("NodeNext", ["ES2022"], []), [], "restored");
});

test("red-proof (T13): a key-handle declaration spelled with the DOM CryptoKeyPair fails the ES2022-only typecheck", () => {
  const installed = join(consumer, "node_modules", ...NAME.split("/"), "dist/src/webcrypto.d.ts");
  const original = readFileSync(installed, "utf8");
  try {
    appendFileSync(installed, "\nexport declare function leaked(pair: CryptoKeyPair): void;\n");
    const diagnostics = typecheck("NodeNext", ["ES2022"], []);
    assert.ok(diagnostics.some((d) => d.includes("webcrypto.d.ts") && d.includes("CryptoKeyPair")), diagnostics.join("\n"));
    assert.deepEqual(typecheck("NodeNext", ["ES2022", "DOM"], []), [], "the same declaration is fine once DOM is in lib: the ES2022-only leg is what catches it");
  } finally {
    writeFileSync(installed, original);
  }
  assert.deepEqual(typecheck("NodeNext", ["ES2022"], []), [], "restored");
});
