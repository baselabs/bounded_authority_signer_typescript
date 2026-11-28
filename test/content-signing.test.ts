import assert from "node:assert/strict";
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { test } from "node:test";
import * as verifier from "@bounded-authority-protocol/verifier";
import { P256_HALF_ORDER, P256_ORDER } from "../src/es256.js";
import {
  signActionApproval, signEs256ActionApproval, signContentAssertion, signEs256ContentAssertion,
  type ActionApprovalInput, type ContentAssertionInput, type SigningBackend, type SigningKeySnapshot,
} from "../src/index.js";
import { ecRawKey, rawKey } from "./helpers.js";

const { actionApproval, boundsMaximum, boundsNew, contentAssertion, contentAssertionEs256, roleAttestation } = verifier;

const root = fileURLToPath(new URL("..", import.meta.url));
const vectors = JSON.parse(readFileSync(new URL("./fixtures/content-signing.json", import.meta.url), "utf8")) as {
  protocolCommit: string;
  approvalIndexSha256: string;
  es256IndexSha256: string;
  es256Signing: { expected: { kind: string; message: string }; signature: string; compact: string };
  es256Assembly: { id: string; signature: string; expected: string }[];
  es256Separation: { id: string; foreign: string }[];
  approvals: {
    id: string; record: string; compact: string;
    context: { snapshot: { entries: { key: { public_key: string } }[] } };
  }[];
  records: {
    id: string;
    wire?: string;
    author?: { action: string; approver_role: string; request_id: string; resources: string[]; revision_digest: string; subject: string };
    expected: "invalid" | { wire: string; content_digest: string };
    bounds: verifier.actionApproval.RecordBounds; ca_bounds: Record<string, number>; canonicalize: boolean;
  }[];
};

const unb64 = (value: string) => new Uint8Array(Buffer.from(value, "base64url"));
const ascii = (value: string) => new Uint8Array(Buffer.from(value, "ascii"));
const text = (value: Uint8Array) => Buffer.from(value).toString("ascii");
const b64 = (value: Uint8Array) => Buffer.from(value).toString("base64url");
const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");
const integer = (value: Uint8Array) => BigInt(`0x${hex(value)}`);
const keyId = "approver-key";
const bounds = boundsMaximum();
const issued = { jti: "event", iss: "issuer", aud: "executor", iat: 10, nbf: 15, exp: 40 };
const suites = {
  eddsa: { profile: contentAssertion, approval: signActionApproval, assertion: signContentAssertion, verify: actionApproval.verifyEddsa },
  es256: { profile: contentAssertionEs256, approval: signEs256ActionApproval, assertion: signEs256ContentAssertion, verify: actionApproval.verifyEs256 },
} as const;

function take<T>(result: { ok: true; value: T } | { ok: false }): T {
  assert.ok(result.ok);
  return result.value;
}

function highS(signature: Uint8Array): Uint8Array {
  const s = integer(signature.subarray(32));
  const high = s > P256_HALF_ORDER ? s : P256_ORDER - s;
  return new Uint8Array(Buffer.concat([signature.subarray(0, 32), Buffer.from(high.toString(16).padStart(64, "0"), "hex")]));
}

function custody(suite: verifier.actionApproval.Suite, approverRole = "reviewer") {
  const first = suite === "eddsa" ? rawKey() : ecRawKey();
  const second = suite === "eddsa" ? rawKey() : ecRawKey();
  const keyFor = (version: string) => version === "first" ? first : second;
  const commands: { keyVersion: string; message: string }[] = [];
  let resolutions = 0;
  let active = "first";
  const signature = (version: string, message: Uint8Array) => {
    const { privateKey } = keyFor(version);
    if (suite === "eddsa") return new Uint8Array(sign(null, message, privateKey));
    return highS(new Uint8Array(sign("SHA256", message, { key: privateKey, dsaEncoding: "ieee-p1363" })));
  };
  const backend: SigningBackend = {
    resolve() {
      resolutions++;
      const keyVersion = active;
      active = "second";
      return { suite, keyVersion, keyId, publicKey: new Uint8Array(keyFor(keyVersion).publicKey), approverRole };
    },
    sign(snapshot, message) {
      commands.push({ keyVersion: snapshot.keyVersion, message: text(message) });
      const raw = signature(snapshot.keyVersion, message);
      snapshot.publicKey.fill(0);
      message.fill(0);
      return raw;
    },
  };
  return { backend, commands, resolutions: () => resolutions, signature, key: first.publicKey };
}

function expected(input: ContentAssertionInput, key: Uint8Array) {
  return {
    attestor: { keyId, publicKey: key, validFrom: 10, validBefore: 40 },
    issuer: input.iss, audience: input.aud, subject: input.sub, profile: input.profile,
    profileDigest: input.profileDigest, contentDigest: input.contentDigest, now: 20, bounds,
  };
}

function assertIndependentAssertion(
  compact: Uint8Array,
  input: ContentAssertionInput,
  publicKey: Uint8Array,
  suite: verifier.actionApproval.Suite,
): void {
  const wire = text(compact);
  assert.deepEqual(ascii(wire), compact);
  const parts = wire.split(".");
  assert.equal(parts.length, 3);
  const [header, payload, signature] = parts as [string, string, string];
  const decode = (segment: string) => {
    const bytes = Buffer.from(segment, "base64url");
    assert.equal(bytes.toString("base64url"), segment);
    return bytes;
  };
  const es256 = suite === "es256";
  assert.deepEqual(JSON.parse(decode(header).toString("utf8")), {
    alg: es256 ? "ES256" : "EdDSA", kid: keyId,
    typ: es256 ? "ba+content-assertion-es256" : "ba+content-assertion",
  });
  assert.deepEqual(JSON.parse(decode(payload).toString("utf8")), {
    v: 1, jti: input.jti, iss: input.iss, aud: input.aud, sub: input.sub, profile: input.profile,
    profile_digest: b64(input.profileDigest), content_digest: b64(input.contentDigest),
    gen: input.gen, prev: b64(input.prev), iat: input.iat, nbf: input.nbf, exp: input.exp,
  });
  const key = createPublicKey({
    format: "jwk",
    key: es256
      ? { kty: "EC", crv: "P-256", x: b64(publicKey.subarray(1, 33)), y: b64(publicKey.subarray(33)) }
      : { kty: "OKP", crv: "Ed25519", x: b64(publicKey) },
  });
  const message = ascii(`${header}.${payload}`);
  const rawSignature = decode(signature);
  assert.equal(rawSignature.length, 64);
  assert.ok(es256
    ? verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, rawSignature)
    : verify(null, message, key, rawSignature));
}

function approvalContext(suite: verifier.actionApproval.Suite, key: Uint8Array): verifier.actionApproval.ApprovalContext {
  return {
    trustDomain: "release-domain", audience: "executor", requestId: "request",
    revisionDigest: unb64("FudFEaFNzHrZbTc0xsACd9HUCRgbQFNTtwCKO3JHY0c"),
    subject: "subject-é", action: "read", resources: ["field-é", "field-\uE000"],
    roles: ["reviewer"], now: 20, maxStaleness: 5, maxLifetime: 30, maxActive: 25,
    bounds, recordBounds: {},
    snapshot: {
      suite, trustDomain: "release-domain", provenance: "configured-snapshot", asOf: 15,
      entries: [{ issuer: "issuer", key: { keyId, publicKey: key, validFrom: 10, validBefore: 40 }, roles: ["reviewer"] }],
    },
  };
}

function contentInput(compact: string, suite: verifier.actionApproval.Suite): ContentAssertionInput {
  const { jti, iss, aud, sub, profile, profileDigest, contentDigest, gen, prev, iat, nbf, exp } =
    take(suites[suite].profile.decodeAssertion(ascii(compact), bounds));
  return { jti, iss, aud, sub, profile, profileDigest, contentDigest, gen, prev, iat, nbf, exp };
}

function approvalVector(suite: verifier.actionApproval.Suite) {
  const vector = vectors.approvals.find(item => item.id === `${suite}-verified`);
  assert.ok(vector);
  const bytes = unb64(vector.record);
  const { requestId, revisionDigest, subject, action, resources, approverRole } =
    take(actionApproval.decodeRecord(bytes, bounds));
  return {
    bytes, compact: vector.compact,
    record: { requestId, revisionDigest, subject, action, resources, approverRole },
    key: unb64(vector.context.snapshot.entries[0]!.key.public_key),
  };
}

const withoutSignature = (compact: string) => compact.slice(0, compact.lastIndexOf("."));

for (const suite of ["eddsa", "es256"] as const) {
  const api = suites[suite];
  const foreign = suites[suite === "es256" ? "eddsa" : "es256"];
  test(`${suite}: exact standalone JWS input, immutable captured key and strict suite`, async () => {
    const vector = approvalVector(suite);
    const keys = custody(suite);
    const input = contentInput(vector.compact, suite);
    const result = take(await api.assertion(input, keys.backend, { bounds }));
    const message = withoutSignature(vector.compact);
    assert.deepEqual(keys.commands, [{ keyVersion: "first", message }]);
    assert.equal(keys.resolutions(), 1);
    assert.equal(withoutSignature(text(result.contentAssertion)), message);
    assertIndependentAssertion(result.contentAssertion, input, keys.key, suite);
    assert.ok(api.profile.verifyAssertion(result.contentAssertion, expected(input, keys.key)).ok);
    const foreignFixture = approvalVector(suite === "es256" ? "eddsa" : "es256");
    assert.equal(api.profile.decodeAssertion(ascii(foreignFixture.compact), bounds).ok, false);
    assert.equal(foreign.profile.decodeAssertion(result.contentAssertion, bounds).ok, false);
    assert.equal(foreign.profile.verifyAssertion(result.contentAssertion, expected(input, foreignFixture.key)).ok, false);
    if (suite === "es256") {
      assert.equal(message, vectors.es256Signing.expected.message);
      const s = integer(unb64(text(result.contentAssertion).split(".")[2]!).subarray(32));
      assert.ok(s > 0n && s <= P256_HALF_ORDER);
    }
  });

  test(`${suite}: public reference signature through both assemblers reproduces the whole compact`, async () => {
    const vector = approvalVector(suite);
    const input = contentInput(vector.compact, suite);
    const signature = unb64(vector.compact.split(".")[2]!);
    const backend: SigningBackend = {
      resolve: () => ({ suite, keyVersion: "reference", keyId, publicKey: vector.key, approverRole: "reviewer" }),
      sign(_version, message) {
        assert.equal(text(message), withoutSignature(vector.compact));
        return signature;
      },
    };
    assert.equal(text(take(await api.assertion(input, backend)).contentAssertion), vector.compact);
    const approval = take(await api.approval({ ...issued, record: vector.record }, backend));
    assert.equal(text(approval.contentAssertion), vector.compact);
    assert.deepEqual(approval.record, vector.bytes);
    assert.ok(api.verify(approval.record, approval.contentAssertion, approvalContext(suite, vector.key)).ok);
  });

  test(`${suite}: approved record binds exact fields and refuses foreign suite, changed context and bytes`, async () => {
    const vector = approvalVector(suite);
    const keys = custody(suite);
    const approval = take(await api.approval({ ...issued, record: vector.record }, keys.backend));
    const context = approvalContext(suite, keys.key);
    // The fixed field order here is lexicographic. This fixture uses only scalar strings,
    // an already ordered resource set and the version integer.
    const canonicalRecord = new Uint8Array(Buffer.from(JSON.stringify({
      action: context.action, approver_role: "reviewer", request_id: context.requestId,
      resources: context.resources, revision_digest: b64(context.revisionDigest), subject: context.subject, v: 1,
    }), "utf8"));
    assert.deepEqual(approval.record, canonicalRecord);
    const contentDigest = new Uint8Array(createHash("sha256").update("BAP1-CONTENT\0").update(canonicalRecord).digest());
    assertIndependentAssertion(approval.contentAssertion, {
      ...issued, sub: context.requestId, profile: "bap-action-approval/1",
      profileDigest: unb64("fkT3MhfNJQN4OezCWDfehKrTZzYmubElyUyX6ZZ_oes"),
      contentDigest, gen: 1, prev: new Uint8Array(32),
    }, keys.key, suite);
    assert.deepEqual(approval.record, vector.bytes);
    assert.equal(withoutSignature(text(approval.contentAssertion)), withoutSignature(vector.compact));
    assert.deepEqual(keys.commands, [{ keyVersion: "first", message: withoutSignature(vector.compact) }]);
    assert.equal(keys.resolutions(), 1);
    const verified = api.verify(approval.record, approval.contentAssertion, context);
    assert.ok(verified.ok);
    assert.equal(verified.value.trust, "not_evaluated");
    assert.equal(verified.value.assertion.sub, context.requestId);
    assert.deepEqual(verified.value.assertion.profileDigest, actionApproval.profileDigest());
    assert.deepEqual(verified.value.record.resources, context.resources);
    const other = suite === "eddsa" ? "es256" : "eddsa";
    const foreignFixture = approvalVector(other);
    assert.deepEqual(api.verify(approval.record, ascii(foreignFixture.compact), context), { ok: false, code: "unsupported_algorithm" });
    assert.deepEqual(foreign.verify(approval.record, approval.contentAssertion, approvalContext(other, foreignFixture.key)),
      { ok: false, code: "unsupported_algorithm" });

    for (const [changed, code] of [
      [{ revisionDigest: new Uint8Array(32).fill(9) }, "request_mismatch"],
      [{ subject: "other-subject" }, "subject_mismatch"],
      [{ action: "write" }, "scope_mismatch"],
      [{ resources: ["different", ...context.resources] }, "scope_mismatch"],
      [{ roles: ["other-role"] }, "role_not_permitted"],
      [{ now: 21 }, "stale_trust"],
    ] as const) {
      assert.deepEqual(api.verify(approval.record, approval.contentAssertion, { ...context, ...changed }), { ok: false, code });
    }
    const alteredRecord = take(actionApproval.encodeRecord({ ...vector.record, action: "write" }));
    assert.deepEqual(api.verify(alteredRecord, approval.contentAssertion, context), { ok: false, code: "record_mismatch" });
    assert.deepEqual(api.verify(new Uint8Array(Buffer.concat([approval.record, Buffer.from("\n")])), approval.contentAssertion, context), { ok: false, code: "malformed" });
    const [header, payload, raw] = text(approval.contentAssertion).split(".");
    const changed = unb64(raw!);
    changed[31] = changed[31]! ^ 1;
    const tampered = ascii(`${header}.${payload}.${Buffer.from(changed).toString("base64url")}`);
    assert.deepEqual(api.verify(approval.record, tampered, context), { ok: false, code: "bad_signature" });
  });

  test(`${suite}: refuses wrong key, provider errors, malformed signatures and wrong approver role`, async () => {
    const vector = approvalVector(suite);
    const input = contentInput(vector.compact, suite);
    const approval = { ...issued, record: vector.record };
    const keys = custody(suite);
    for (const callback of [
      (_snapshot: SigningKeySnapshot, message: Uint8Array) => keys.signature("second", message),
      async () => { throw new Error("backend failure"); },
      () => new Uint8Array(63),
      () => new Uint8Array(64),
    ]) {
      const snapshot = { suite, keyVersion: "first", keyId, publicKey: keys.key, approverRole: "reviewer" };
      const backend = { resolve: () => snapshot, sign: callback };
      assert.deepEqual(await api.assertion(input, backend), { ok: false, error: "signing_failed" });
      assert.deepEqual(await api.approval(approval, backend), { ok: false, error: "signing_failed" });
    }
    const wrongRole = custody(suite, "other-role");
    assert.deepEqual(await api.approval(approval, wrongRole.backend), { ok: false, error: "invalid_key_handle" });
    assert.deepEqual(wrongRole.commands, []);
    const wrongSuite = custody(suite === "eddsa" ? "es256" : "eddsa");
    assert.deepEqual(await api.assertion(input, wrongSuite.backend), { ok: false, error: "invalid_key_handle" });
    assert.deepEqual(wrongSuite.commands, []);
    const tight = custody(suite);
    assert.deepEqual(await api.assertion(input, tight.backend, { bounds: boundsNew({ anchor_bytes: 1 }) }),
      { ok: false, error: "producer_error" });
    assert.deepEqual(tight.commands, []);
  });
}

test("ES256: assertion refuses DER, out-of-range scalars and a second hash", async () => {
  const key = ecRawKey();
  const input = contentInput(approvalVector("es256").compact, "es256");
  const resolve = (): SigningKeySnapshot => ({ suite: "es256", keyVersion: "first", keyId, publicKey: key.publicKey });
  for (const callback of [
    (_key: SigningKeySnapshot, message: Uint8Array) => sign("SHA256", message, key.privateKey),
    () => new Uint8Array(64),
    (_key: SigningKeySnapshot, message: Uint8Array) =>
      sign("SHA256", createHash("sha256").update(message).digest(), { key: key.privateKey, dsaEncoding: "ieee-p1363" }),
  ]) {
    assert.deepEqual(await signEs256ContentAssertion(input, { resolve, sign: callback }),
      { ok: false, error: "signing_failed" });
  }
});

test("approval: authoring captures record and bounds before awaiting custody", async () => {
  const fixture = approvalVector("es256");
  const keys = custody("es256");
  const resources = [...fixture.record.resources].reverse();
  const revisionDigest = fixture.record.revisionDigest.slice();
  const backend: SigningBackend = {
    async resolve() {
      resources.push("new-resource");
      revisionDigest.fill(0);
      return keys.backend.resolve();
    },
    sign: (snapshot, message) => keys.backend.sign(snapshot, message),
  };
  const result = take(await signEs256ActionApproval({
    ...issued, record: { ...fixture.record, revisionDigest, resources },
  }, backend, { canonicalizeResources: true }));
  assert.deepEqual(result.record, fixture.bytes);
  assert.ok(actionApproval.verifyEs256(result.record, result.contentAssertion, approvalContext("es256", keys.key)).ok);
});

test("ES256: exact reference signing input and assembly cases", () => {
  const vector = vectors.es256Signing;
  const input = take(contentAssertionEs256.assertionSigningInput({
    ...contentInput(vector.compact, "es256"), attestorKeyId: keyId,
  }));
  assert.equal(input.kind, vector.expected.kind);
  for (const item of vectors.es256Assembly) {
    const assembled = contentAssertionEs256.assembleCompact(input, unb64(item.signature), bounds);
    if (item.expected === "invalid") assert.deepEqual(assembled, { ok: false }, item.id);
    else assert.equal(text(take(assembled)), item.expected, item.id);
    assert.equal(contentAssertion.assembleCompact(input, unb64(item.signature), bounds).ok, false);
  }
  const eddsa = take(contentAssertion.assertionSigningInput({ ...contentInput(approvalVector("eddsa").compact, "eddsa"), attestorKeyId: keyId }));
  assert.equal(contentAssertionEs256.assembleCompact(eddsa, unb64(vector.signature), bounds).ok, false);
});

test("ES256: the produced assertion and all foreign corpus profiles refuse each other", async () => {
  const input = contentInput(vectors.es256Signing.compact, "es256");
  const keys = custody("es256");
  const produced = take(await signEs256ContentAssertion(input, keys.backend));
  assert.ok(contentAssertionEs256.verifyAssertion(produced.contentAssertion, expected(input, keys.key)).ok);
  const compact = text(produced.contentAssertion);
  const admits = (family: string, wire: string) => {
    const bytes = ascii(wire);
    if (family === "ca1") return contentAssertion.decodeAssertion(bytes).ok;
    if (family === "role-attestation") return roleAttestation.decodeAttestation(bytes).ok;
    if (family === "loopback") return verifier.decodeLocalLoopbackHttpProof(bytes).ok;
    const [major, kind] = family.split("-");
    const profile = major === "v1" ? verifier : major === "v2" ? verifier.v2 : verifier.v3;
    if (kind === "grant") return profile.decodeGrant(bytes).ok;
    if (kind === "proof") return profile.decodeProof(bytes).ok;
    assert.ok(kind === "anchor" || kind === "transition", family);
    const [header, payload, signature] = wire.split(".");
    return profile.assembleCompact({
      kind: kind === "anchor" ? "boundary_anchor" : "key_transition",
      protectedSegment: ascii(header!), payloadSegment: ascii(payload!),
    }, unb64(signature!)).ok;
  };
  for (const { id, foreign } of vectors.es256Separation) {
    assert.ok(admits(id, foreign), id);
    assert.equal(admits(id, compact), false, id);
    assert.equal(contentAssertionEs256.decodeAssertion(ascii(foreign)).ok, false, id);
  }
});

test("approval record corpus: canonical bytes, explicit set authoring and tightened bounds", async () => {
  for (const item of vectors.records) {
    const limits = boundsNew(item.ca_bounds);
    const keys = custody("eddsa");
    const options = { bounds: limits, recordBounds: item.bounds, canonicalizeResources: item.canonicalize };
    const author = item.author;
    let record: verifier.actionApproval.ApprovalRecord;
    if (author) {
      record = { action: author.action, approverRole: author.approver_role, requestId: author.request_id,
        resources: author.resources, revisionDigest: unb64(author.revision_digest), subject: author.subject };
    } else {
      const decoded = actionApproval.decodeRecord(unb64(item.wire!), limits, item.bounds);
      if (item.expected === "invalid") {
        assert.equal(decoded.ok, false, item.id);
        continue;
      }
      record = take(decoded);
    }
    const produced = await signActionApproval({ ...issued, record }, keys.backend, options);
    if (item.expected === "invalid") {
      assert.deepEqual(produced, { ok: false, error: "producer_error" }, item.id);
      assert.deepEqual(keys.commands, []);
      continue;
    }
    if (item.id === "request-ca-tightening-exact") {
      assert.deepEqual(take(actionApproval.encodeRecord(record, limits, item.bounds)), unb64(item.expected.wire));
      // The profile identifier itself exceeds these CA identifier bounds.
      assert.deepEqual(produced, { ok: false, error: "producer_error" });
      assert.deepEqual(keys.commands, []);
      continue;
    }
    const output = take(produced);
    assert.deepEqual(output.record, unb64(item.expected.wire), item.id);
    assert.equal(hex(take(contentAssertion.contentDigest(output.record, limits))), hex(unb64(item.expected.content_digest)));
    const decoded = take(contentAssertion.decodeAssertion(output.contentAssertion, limits));
    assert.equal(decoded.sub, record.requestId, item.id);
    assert.ok(contentAssertion.verifyAssertion(output.contentAssertion, { ...expected(decoded, keys.key), bounds: limits }).ok);
  }
});

test("candidate corpus excerpts match the indexed reference", () => {
  const source = new URL("../VERIFIER_SOURCE", import.meta.url);
  // Release qualification keeps the immutable public known answers without a Git dependency.
  const candidate = (() => {
    try { return readFileSync(source, "utf8"); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw error; }
  })();
  if (candidate === undefined) return;
  assert.equal(JSON.parse(candidate).protocolCandidate, vectors.protocolCommit);
  const corpus = join(root, "node_modules/@bounded-authority-protocol/verifier/conformance/priv/conformance");
  for (const [family, indexSha256] of [
    ["content-profiles/action-approval/v1", vectors.approvalIndexSha256],
    ["attestation-profiles/content-assertion-es256/v1", vectors.es256IndexSha256],
  ] as const) {
    const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
    const directory = join(corpus, family);
    const index = readFileSync(join(directory, "index.json"));
    assert.equal(digest(index), indexSha256);
    for (const file of JSON.parse(index.toString()).files as { path: string; sha256: string }[]) {
      const bytes = readFileSync(join(directory, file.path));
      assert.equal(digest(bytes), file.sha256);
      if (file.path === "profile.json" && family.startsWith("attestation")) {
        assert.deepEqual(JSON.parse(bytes.toString()).signing, vectors.es256Signing);
      }
      if (file.path === "assembly-cases.json") assert.deepEqual(JSON.parse(bytes.toString()), vectors.es256Assembly);
      if (file.path === "separation-cases.json") {
        const rows = JSON.parse(bytes.toString()) as typeof vectors.es256Separation;
        assert.deepEqual(rows.map(({ id, foreign }) => ({ id, foreign })), vectors.es256Separation);
      }
      if (file.path === "record-cases.json") {
        const rows = JSON.parse(bytes.toString()) as typeof vectors.records;
        assert.deepEqual(rows.filter(row => vectors.records.some(item => item.id === row.id)), vectors.records);
      }
      if (file.path === "approval-cases.json") {
        const rows = JSON.parse(bytes.toString()) as (typeof vectors.approvals[number] & { expected: unknown })[];
        assert.deepEqual(rows.filter(row => vectors.approvals.some(item => item.id === row.id))
          .map(({ id, record, compact, context }) => ({ id, record, compact, context })), vectors.approvals);
      }
    }
  }
});

test("mutations: backend error classification, forced high-S and approver role gates are red-capable", async () => {
  mkdirSync(join(root, "node_modules/.cache"), { recursive: true });
  const dir = mkdtempSync(join(root, "node_modules/.cache/bap-content-mutant-"));
  try {
    cpSync(join(root, "src"), join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ type: "module" }));
    const file = join(dir, "src/content.ts");
    const original = readFileSync(file, "utf8");
    const vector = approvalVector("es256");
    const input = contentInput(vector.compact, "es256");
    const approval: ActionApprovalInput = { ...issued, record: vector.record };
    const eddsa = approvalVector("eddsa");
    const zeroSignature: SigningBackend = {
      resolve: () => ({ suite: "eddsa", keyVersion: "first", keyId, publicKey: eddsa.key, approverRole: "reviewer" }),
      sign: () => new Uint8Array(64),
    };
    const wrongRole = () => custody("es256", "other-role").backend;
    const requireSigningError = async (api: typeof import("../src/index.js")) =>
      assert.deepEqual(await api.signActionApproval({ ...issued, record: eddsa.record }, zeroSignature),
        { ok: false, error: "signing_failed" });
    const requireLowS = async (api: typeof import("../src/index.js")) =>
      assert.ok((await api.signEs256ContentAssertion(input, custody("es256").backend)).ok, "normalize a valid high-S signature");
    const requireRole = async (api: typeof import("../src/index.js")) =>
      assert.deepEqual(await api.signEs256ActionApproval(approval, wrongRole()), { ok: false, error: "invalid_key_handle" });
    const current = await import("../src/index.js");
    for (const [before, after, witness] of [
      ['if (!signatureIsValid(message, signature, key.publicKey)) return err("signing_failed");', "", requireSigningError],
      ['suite === "es256" ? normalizeLowS(raw) : raw', "raw", requireLowS],
      ['(approverRole !== undefined && role !== approverRole)', "false", requireRole],
    ] as const) {
      await witness(current);
      assert.equal(original.split(before).length, 2, "mutation has exactly one target");
      writeFileSync(file, original.replace(before, after));
      // Import the leaf under a new URL so each witness loads its own one-edit mutation.
      const mutant = await import(pathToFileURL(file).href + `?case=${encodeURIComponent(before)}`) as typeof current;
      await assert.rejects(witness(mutant), { code: "ERR_ASSERTION" });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
