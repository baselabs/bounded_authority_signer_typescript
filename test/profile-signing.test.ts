import assert from "node:assert/strict";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { test } from "node:test";
import {
  boundsNew, contentAssertion, roleAttestationEs256, sha256, signedResponse, strUtf8, v3,
} from "@bounded-authority-protocol/verifier";
import {
  checkReportGrant, ed25519PurposeBackend, signAnchor, signContentAssertion, signDelegatedGrant,
  signEs256ContentAssertion, signGrant, signKeyTransition, signLocalLoopbackReport, signTerminalReceipt,
  signV2Grant, signV3AttestedGrant, signV3Grant,
  signingPurpose, type ProfileSigningEvent, type PurposeKeySnapshot, type SigningPurpose, type TerminalReceiptSignature,
  type Es256KeyHandle, type V3AttestedGrantOptions, type V3GrantInput, type V3SignerEvent,
} from "../src/index.js";
import { normalizeLowS } from "../src/es256.js";
import { ecHandle, ecKey, edHandle, edKey } from "./lanes/keys.js";
import {
  args, attested, audience, custody, invocationId, issuedAt, issuer, keyId, operation,
  options, profileCases, runProfiles, take, targetUri,
} from "./lanes/profiles.js";
import { edPair } from "./lanes/webcrypto-keys.js";

const refusal = (error: string) => ({ ok: false, error });

test("each purpose-scoped profile signs through its full verification path", async () => {
  const checks = await runProfiles();
  assert.equal(Object.keys(checks).length, 16);
  for (const [kind, verdict] of Object.entries(checks)) assert.equal(verdict, true, kind);
});

function rewrite(source: unknown): void {
  if (source instanceof Uint8Array) source.fill(0);
  else if (Array.isArray(source)) {
    for (const value of source) rewrite(value);
    source.splice(0);
  } else if (source instanceof Map) source.clear();
  else if (source !== null && typeof source === "object") {
    for (const [name, value] of Object.entries(source)) {
      rewrite(value);
      Reflect.set(source, name, null);
    }
  }
}

test("every new signer closes input, options and custody failures", async t => {
  const { cases } = await profileCases();
  const wrong = edKey();
  for (const entry of cases) await t.test(entry.kind, async () => {
    const approve = () => custody({ key: entry.key, keyId, purposes: [entry.purpose] });
    const { backend, calls } = approve();
    const control = await entry.invoke(backend);
    assert.ok(control.ok);
    assert.equal(entry.verify(control.value), true);
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);
    if ("grantCompact" in entry.input && typeof control.value === "object" && control.value !== null && "grant" in control.value) {
      assert.notEqual(control.value.grant, entry.input.grantCompact, "the returned grant is a copy");
    }
    const missing = custody({ key: entry.key, keyId, purposes: [] });
    assert.deepEqual(await entry.invoke(missing.backend), refusal("invalid_key_handle"));
    assert.deepEqual(missing.calls, ["resolve"]);
    for (const snapshot of [
      { keyId, keyVersion: "v1", publicKey: entry.key.publicKey, purposes: [entry.purpose, entry.purpose] },
      { keyId, keyVersion: "v1", publicKey: entry.key.publicKey, purposes: ["unrecognized"] },
      Object.create({ keyId, keyVersion: "v1", publicKey: entry.key.publicKey, purposes: [entry.purpose] }) as object,
      { get keyId() { throw new Error("getter"); }, keyVersion: "v1", publicKey: entry.key.publicKey, purposes: [entry.purpose] },
    ]) {
      assert.deepEqual(await entry.invoke({
        ...backend, resolve() { calls.push("resolve"); return snapshot as PurposeKeySnapshot; },
      }), refusal("invalid_key_handle"));
      assert.deepEqual(calls.splice(0), ["resolve"]);
    }
    assert.deepEqual(await entry.invoke({ ...backend, sign(_key, _purpose, message) {
      calls.push("sign"); return wrong.sign(message);
    } }), refusal("signing_failed"));
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);
    assert.deepEqual(await entry.invoke({ ...backend, resolve() {
      calls.push("resolve"); throw new Error("custody missing");
    } }), refusal("invalid_key_handle"));
    assert.deepEqual(calls.splice(0), ["resolve"]);
    assert.deepEqual(await entry.invoke({ ...backend, sign() {
      calls.push("sign"); throw new Error("custody refused");
    } }), refusal("signing_failed"));
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);

    for (const malformed of [null, {}, { ...entry.input, [Object.keys(entry.input)[0]!]: null }]) {
      assert.deepEqual(await entry.invoke(backend, malformed), refusal(entry.error));
      assert.deepEqual(calls.splice(0), []);
    }
    const accessor = Object.defineProperty({ ...entry.input }, Object.keys(entry.input)[0]!, {
      get() { throw new Error("input getter"); },
    });
    assert.deepEqual(await entry.invoke(backend, accessor), refusal(entry.error));
    assert.deepEqual(calls.splice(0), []);
    const extra = await entry.invoke(backend, { ...entry.input, signerKey: wrong.publicKey });
    if (entry.extraAccepted) assert.deepEqual(extra, control);
    else assert.deepEqual(extra, refusal(entry.error));
    assert.deepEqual(calls.splice(0), entry.extraAccepted ? ["resolve", "sign"] : []);
    for (const invalidOptions of [{ unexpected: true }, { onEvent: undefined }, { onEvent: 1 },
      { get onEvent() { throw new Error("listener getter"); } }]) {
      assert.deepEqual(await entry.invoke(backend, entry.input, Object.defineProperties({ ...entry.opts }, Object.getOwnPropertyDescriptors(invalidOptions))), refusal(entry.error));
      assert.deepEqual(calls.splice(0), []);
    }

    const tight = boundsNew({ compact_bytes: 1 });
    const bounded = await entry.invoke(backend, entry.input, { ...entry.opts, bounds: tight });
    assert.equal(bounded.ok, false);
    assert.equal(calls.includes("sign"), false);
    if (entry.kind === "terminal_receipt") assert.deepEqual(calls, []);
    calls.length = 0;

    const scribble = await entry.invoke({
      ...backend,
      async sign(snapshot, purpose, message) {
        assert.ok(Object.isFrozen(snapshot));
        assert.ok(Object.isFrozen(snapshot.purposes));
        const signature = await backend.sign(snapshot, purpose, message);
        snapshot.publicKey.fill(0);
        message.fill(0);
        return signature;
      },
    });
    assert.deepEqual(scribble, control);
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);

    const mutable = structuredClone(entry.input);
    const mutableOpts = structuredClone(entry.opts);
    if (entry.kind !== "terminal_receipt") Object.assign(mutableOpts, { bounds: structuredClone(boundsNew({})) });
    const seen: ProfileSigningEvent[] = [];
    const listener = (event: ProfileSigningEvent) => {
      seen.push(event);
      if (event.phase === "start") {
        rewrite(mutable);
        rewrite(mutableOpts);
        Reflect.set(mutableOpts, "onEvent", () => { throw new Error("replaced"); });
      }
      throw new Error("observer");
    };
    assert.deepEqual(await entry.invoke(backend, mutable, Object.assign(mutableOpts, { onEvent: listener })), control);
    assert.deepEqual(seen, [{ kind: entry.kind, phase: "start" }, { kind: entry.kind, phase: "stop" }]);
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);

    const inFlight = structuredClone(entry.input);
    const bounds = structuredClone({ ...boundsNew({}), overrides: new Map<string, number>() });
    const capturedOpts = structuredClone(entry.opts);
    if (entry.kind !== "terminal_receipt") Object.assign(capturedOpts, { bounds });
    const later = await entry.invoke({
      ...backend, async resolve() {
        const snapshot = await backend.resolve();
        rewrite(inFlight);
        bounds.overrides.set("compact_bytes", 1);
        rewrite(capturedOpts);
        return snapshot;
      },
    }, inFlight, capturedOpts);
    assert.deepEqual(later, control);
    assert.deepEqual(calls, ["resolve", "sign"]);
  });
});

test("custody uses the retained snapshot across rotation and refuses the same snapshot when retired", async () => {
  const { host, receipt } = await profileCases();
  const replacement = edKey();
  const purposes = ["federation_envelope"] as const;
  for (const retire of [false, true]) {
    const fixture = custody({ key: host, keyId, purposes });
    const result = await signTerminalReceipt(receipt, {
      ...fixture.backend, async resolve() {
        const captured = await fixture.backend.resolve();
        fixture.rotate("v2", { key: replacement, keyId: "replacement", purposes });
        if (retire) fixture.retire("v1");
        return captured;
      },
    }, { issuedAt });
    assert.deepEqual(fixture.calls, ["resolve", "sign"]);
    if (retire) assert.deepEqual(result, refusal("signing_failed"));
    else verifyReceipt(take(result).signature, host.publicKey);
  }
});

function verifyReceipt(entry: TerminalReceiptSignature, key: Uint8Array): void {
  // Literal key order and independent unpadded base64url via Node.
  const { kid } = entry.protected;
  const { content_digest, created_at } = entry.signed_attributes;
  const header = `{"alg":"EdDSA","b64":false,"crit":["b64"],"kid":${JSON.stringify(kid)}}`;
  const attributes = `{"algorithm":"Ed25519","content_digest":${JSON.stringify(content_digest)},"created_at":${JSON.stringify(created_at)},"key_id":${JSON.stringify(kid)},"purpose":"federation-envelope"}`;
  const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(key).toString("base64url") }, format: "jwk" });
  assert.equal(verify(null, Buffer.from(Buffer.from(header).toString("base64url") + "." + attributes),
    publicKey, Buffer.from(entry.signature, "base64url")), true);
}

test("terminal receipt signs RFC 7797 attributes at both time limits and refuses malformed digest and key ID", async () => {
  const { receipt, host } = await profileCases();
  const holder = custody({ key: host, keyId, purposes: ["federation_envelope"] });
  for (const [time, stamp] of [[0, "1970-01-01T00:00:00Z"], [253402300799, "9999-12-31T23:59:59Z"]] as const) {
    const entry = take(await signTerminalReceipt(receipt, holder.backend, { issuedAt: time })).signature;
    assert.equal(entry.signed_attributes.created_at, stamp);
    assert.deepEqual(JSON.parse(JSON.stringify(entry)), entry);
    verifyReceipt(entry, host.publicKey);
  }
  holder.calls.length = 0;
  for (const time of [-1, 0.5, 253402300800, Infinity]) {
    assert.deepEqual(await signTerminalReceipt(receipt, holder.backend, { issuedAt: time }), refusal("invalid_terminal_receipt"));
  }
  for (const contentDigest of [receipt.contentDigest + "=", receipt.contentDigest.slice(0, -1) + "B",
    "sha-256:" + "A".repeat(43), "SHA-256:" + receipt.contentDigest.slice(8), "sha-256:é".padEnd(51, "A")]) {
    assert.deepEqual(await signTerminalReceipt({ contentDigest }, holder.backend, { issuedAt }), refusal("invalid_terminal_receipt"));
  }
  assert.deepEqual(holder.calls, []);
  for (const kid of ["key.with.dot", "key-\ud800"]) {
    const bad = custody({ key: host, keyId: kid, purposes: ["federation_envelope"] });
    assert.deepEqual(await signTerminalReceipt(receipt, bad.backend, { issuedAt }), refusal("invalid_key_handle"));
    assert.deepEqual(bad.calls, ["resolve"]);
  }
});

test("WebCrypto purpose backend checks independently and signs with a non-extractable version", async () => {
  const pair = await edPair(false);
  const backend = take(await ed25519PurposeBackend(pair, { keyId, keyVersion: "immutable", purposes: ["signed_response"] }));
  const snap = await backend.resolve();
  const body = strUtf8("response");
  const input = take(signedResponse.responseSigningInput({
    responderKeyId: keyId, iss: issuer, aud: audience, iat: issuedAt, status: 200,
    content: body, contextDigest: sha256(body), requestDigest: sha256(strUtf8("request")), provenance: [],
  }));
  const message = Buffer.concat([input.protectedSegment, Buffer.from("."), input.payloadSegment]);
  const signature = await backend.sign(snap, "signed_response", message);
  assert.ok(signedResponse.assembleCompact(input, signature).ok);
  for (const [version, purpose, offered] of [[snap, "offline_grant", message],
    [{ ...snap, keyVersion: "retired" }, "signed_response", message], [snap, "signed_response", strUtf8("other")]] as const) {
    await assert.rejects(async () => backend.sign(version, purpose, offered));
  }
  assert.deepEqual(await ed25519PurposeBackend(await edPair(true), { keyId, keyVersion: "v1", purposes: [] }), refusal("invalid_key_handle"));
});

function v3AttestedFixture() {
  const issuerKey = ecKey();
  const attestorKey = ecKey();
  const input = {
    issuer, grantId: "records-grant-v3", audiences: [audience], issuedAt, notBefore: 10, expiresAt: 60,
    holderThumbprint: ecKey().thumbprint, operations: [{ name: operation, selectors: [{ kind: "all" }] }],
  } satisfies V3GrantInput;
  const attestor = { keyId: "attestor", publicKey: attestorKey.publicKey, validFrom: 0, validBefore: 80 };
  function attest(
    subjectPublicKey = issuerKey.publicKey, subjectKeyId = keyId, role: "issuer" | "holder" = "issuer",
  ): V3AttestedGrantOptions["roleAttestation"] {
    const prepared = take(roleAttestationEs256.attestationSigningInput({
      keyId: attestor.keyId, jti: "role-proof-v3", subjectKeyId, subjectPublicKey, role, notBefore: 10, expiresAt: 60,
    }));
    const signature = normalizeLowS(attestorKey.sign(prepared.message));
    return { compact: take(roleAttestationEs256.assembleAttestationCompact(prepared, signature)), attestor, now: issuedAt };
  }
  function counted(role: "issuer" | "holder" = "issuer", signingKey = issuerKey) {
    const calls: string[] = [];
    const handle: Es256KeyHandle = {
      signingIdentity() { calls.push("identity"); return { role, keyId, publicKey: issuerKey.publicKey }; },
      keyIdentity() { calls.push("keyIdentity"); return { keyId, publicKey: issuerKey.publicKey }; },
      publicKey() { calls.push("publicKey"); return issuerKey.publicKey; },
      thumbprint() { calls.push("thumbprint"); return issuerKey.thumbprint; },
      sign(message) { calls.push("sign"); return signingKey.sign(message); },
    };
    return { calls, handle };
  }
  return { input, issuerKey, attest, counted };
}

test("an attested major-3 grant uses one issuer snapshot and preserves the signed bytes", async () => {
  const { input, issuerKey, attest, counted } = v3AttestedFixture();
  const legacy = take(await signV3Grant(input, ecHandle(issuerKey, { keyId, role: "issuer" })));
  const { calls, handle } = counted();
  const events: V3SignerEvent[] = [];
  const result = take(await signV3AttestedGrant(input, handle, {
    roleAttestation: attest(), onEvent: event => events.push(event),
  }));
  assert.deepEqual(calls, ["identity", "sign"]);
  assert.deepEqual(events, [{ kind: "v3_grant", phase: "start" }, { kind: "v3_grant", phase: "stop" }]);
  assert.deepEqual(result, legacy);
  assert.ok(v3.verifyGrant(result.grant, { keyId, publicKey: issuerKey.publicKey }, {
    issuer, audience, evaluationTime: issuedAt, clockSkew: 0,
  }).ok);

  const holder = counted("holder");
  assert.deepEqual(await signV3AttestedGrant(input, holder.handle, { roleAttestation: attest() }), refusal("invalid_key_handle"));
  assert.deepEqual(holder.calls, ["identity"]);

  const wrongSigner = counted("issuer", ecKey());
  assert.deepEqual(await signV3AttestedGrant(input, wrongSigner.handle, { roleAttestation: attest() }), refusal("signing_failed"));
  assert.deepEqual(wrongSigner.calls, ["identity", "sign"]);
});

test("an attested major-3 grant keeps the values it was called with", async () => {
  const { input, attest, counted } = v3AttestedFixture();
  const expected = take(await signV3AttestedGrant(input, counted().handle, { roleAttestation: attest() }));
  const changing = {
    ...input, audiences: [...input.audiences],
    operations: [{ name: operation, selectors: [{ kind: "all" as const }] }],
  };
  const { handle } = counted();
  const result = take(await signV3AttestedGrant(changing, {
    ...handle,
    async signingIdentity() {
      await Promise.resolve();
      changing.issuer = "https://changed.example";
      changing.expiresAt = 79;
      changing.audiences.push("https://changed.example");
      for (const entry of changing.operations) entry.name = "changed";
      return handle.signingIdentity?.() ?? assert.fail("the fixture handle has a signing identity");
    },
  }, { roleAttestation: attest() }));
  assert.equal(changing.operations[0]?.name, "changed");
  assert.deepEqual(result, expected);
});

test("major-3 attestation refusals request no grant signature", async t => {
  const { input, issuerKey, attest, counted } = v3AttestedFixture();
  const live = attest();
  const ed = attested(edKey(), edKey()).roleAttestation;
  const cases = [
    ["missing", {}, []],
    ["expired", { roleAttestation: { ...live, now: 60 } }, ["identity"]],
    ["wrong role", { roleAttestation: attest(issuerKey.publicKey, keyId, "holder") }, ["identity"]],
    ["wrong public key", { roleAttestation: attest(ecKey().publicKey) }, ["identity"]],
    ["wrong key ID", { roleAttestation: attest(issuerKey.publicKey, "other-key") }, ["identity"]],
    ["wrong trusted attestor", { roleAttestation: { ...live, attestor: { ...live.attestor, publicKey: ecKey().publicKey } } }, ["identity"]],
    ["Ed25519 attestor and compact", { roleAttestation: ed }, []],
    ["Ed25519 compact with a P-256 attestor", { roleAttestation: { ...live, compact: ed.compact } }, ["identity"]],
    ["malformed compact", { roleAttestation: { ...live, compact: strUtf8("malformed") } }, ["identity"]],
  ] as const;
  for (const [label, options, expectedCalls] of cases) await t.test(label, async () => {
    const { calls, handle } = counted();
    assert.deepEqual(await signV3AttestedGrant(input, handle, options as V3AttestedGrantOptions), refusal("invalid_role_attestation"));
    assert.deepEqual(calls, expectedCalls);
  });
});

test("invalid and oversized major-3 grants request no signature when the attestation fits", async () => {
  const { input, attest, counted } = v3AttestedFixture();
  const { calls, handle } = counted();
  const roleAttestation = attest();
  const options = { roleAttestation };
  assert.deepEqual(await signV3AttestedGrant({ ...input, grantId: "" }, handle, options), refusal("invalid_grant"));
  assert.deepEqual(calls.splice(0), []);
  assert.deepEqual(await signV3AttestedGrant({ ...input, operations: [] }, handle, options), refusal("producer_error"));
  assert.deepEqual(calls.splice(0), ["identity"]);

  const large = { ...input, audiences: [...input.audiences, `audience-${"a".repeat(160)}`] };
  const { grant } = take(await signV3Grant(large, handle));
  assert.deepEqual(calls.splice(0), ["identity", "sign"]);
  const bounds = boundsNew({ compact_bytes: grant.length - 1 });
  assert.ok(roleAttestation.compact.length < grant.length - 1);
  assert.deepEqual(await signV3AttestedGrant(large, handle, { roleAttestation, bounds }), refusal("producer_error"));
  assert.deepEqual(calls.splice(0), ["identity"]);

  const exact = boundsNew({ compact_bytes: grant.length });
  assert.deepEqual(take(await signV3AttestedGrant(large, handle, { roleAttestation, bounds: exact })).grant, grant);
  assert.deepEqual(calls, ["identity", "sign"]);
});

test("ordinary grant signers ignore an attestation option in each contract major", async () => {
  const { input, issuerKey } = v3AttestedFixture();
  const ed = edKey();
  const edIssuer = edHandle(ed, { keyId, role: "issuer" });
  const ecIssuer = ecHandle(issuerKey, { keyId, role: "issuer" });
  const edInput = { ...input, holderThumbprint: ed.thumbprint };
  const options = { roleAttestation: null } as never;
  assert.deepEqual(take(await signGrant(edInput, edIssuer, options)), take(await signGrant(edInput, edIssuer)));
  assert.deepEqual(take(await signV2Grant(edInput, edIssuer, options)), take(await signV2Grant(edInput, edIssuer)));
  assert.deepEqual(take(await signV3Grant(input, ecIssuer, options)), take(await signV3Grant(input, ecIssuer)));
});

test("role attestation refuses bad shape, subject, trusted key, time and role before signing", async () => {
  const { cases, root, attestor, next } = await profileCases();
  const affected = cases.filter(entry => ["offline_grant", "budget_assertion", "budget_window", "attested_grant", "v2_attested_grant"].includes(entry.kind));
  for (const entry of affected) {
    const { backend, calls } = custody({ key: root, keyId, purposes: [entry.purpose] });
    const live = attested(attestor, root).roleAttestation;
    assert.ok((await entry.invoke(backend, entry.input, { roleAttestation: live })).ok);
    assert.deepEqual(calls.splice(0), ["resolve", "sign"]);
    for (const [roleAttestation, expectedCalls] of [
      [{ ...live, extra: true }, []], [{ ...live, attestor: { ...live.attestor, extra: true } }, []],
      [{ ...live, now: "20" }, []], [null, []], [undefined, []], [{ ...live, now: 60 }, ["resolve"]],
      [attested(attestor, next).roleAttestation, ["resolve"]],
      [attested(attestor, root, "holder").roleAttestation, ["resolve"]],
      [{ ...live, attestor: { ...live.attestor, publicKey: next.publicKey } }, ["resolve"]],
    ] as const) {
      assert.deepEqual(await entry.invoke(backend, entry.input, { roleAttestation }), refusal("invalid_role_attestation"));
      assert.deepEqual(calls.splice(0), expectedCalls);
    }
    const optOut = await entry.invoke(backend, entry.input, {});
    if (entry.kind.endsWith("attested_grant")) assert.deepEqual(optOut, refusal("invalid_role_attestation"));
    else assert.ok(optOut.ok);
  }
});

test("checkReportGrant checks all major and extended grant forms in refusal order", async () => {
  const { holder, root, next, grantInput, grant, offline, delegatedInput } = await profileCases();
  const v1 = take(await signGrant({ ...grantInput, operations: [{ name: operation, selectors: [
    { kind: "equals", path: ["count"], value: { t: "int", v: 3 } },
  ] }] }, edHandle(root, { keyId, role: "issuer" }))).grant;
  const child = take(await signDelegatedGrant(delegatedInput, custody({ key: holder, keyId, purposes: ["delegated_grant"] }).backend)).grant;
  const ec = ecKey();
  const v3 = take(await signV3Grant({ ...grantInput, holderThumbprint: ec.thumbprint }, ecHandle(ec, { keyId, role: "issuer" }))).grant;
  for (const [major, grantCompact, publicKey, wrongKey] of [
    [1, v1, holder.publicKey, next.publicKey], [2, grant, holder.publicKey, next.publicKey],
    [2, offline, holder.publicKey, next.publicKey], [2, child, next.publicKey, holder.publicKey],
    [3, v3, ec.publicKey, ecKey().publicKey],
  ] as const) {
    const input = { grantCompact, operation, invocationId, targetUri, method: "POST", castArguments: args() };
    const opts = { major, issuedAt, holderPublicKey: publicKey };
    const changed = { ...input, operation: "absent", castArguments: { t: "null" } as const };
    assert.deepEqual(checkReportGrant(input, opts), { ok: true, value: undefined });
    assert.deepEqual(checkReportGrant({ ...input, grantCompact: new Uint8Array(1) }, { ...opts, holderPublicKey: wrongKey }), refusal("invalid_report"));
    assert.deepEqual(checkReportGrant(changed, { ...opts, holderPublicKey: wrongKey, issuedAt: 60 }), refusal("holder_key_mismatch"));
    assert.deepEqual(checkReportGrant(changed, { ...opts, issuedAt: 60 }), refusal("grant_window_mismatch"));
    assert.deepEqual(checkReportGrant(changed, opts), refusal("operation_mismatch"));
    assert.deepEqual(checkReportGrant({ ...input, castArguments: changed.castArguments }, opts), refusal("selector_mismatch"));
    if (major === 1) assert.ok(checkReportGrant({ ...input, targetUri: "http://127.0.0.1/invoke", nonce: "loopback" }, opts).ok);
  }
});

test("classifier covers real messages, both approval suites, and malformed signing inputs", async () => {
  const { cases, holder, root, grantInput } = await profileCases();
  const seen = new Set<SigningPurpose>();
  const classify = (message: Uint8Array, purpose: SigningPurpose) => {
    assert.equal(signingPurpose(message), purpose);
    seen.add(purpose);
  };
  for (const entry of cases) {
    const { backend, messages } = custody({ key: entry.key, keyId, purposes: [entry.purpose] });
    assert.ok((await entry.invoke(backend)).ok);
    classify(messages[0]!, entry.purpose);
  }
  const issuerHandle = edHandle(root, { keyId, role: "issuer" });
  const grant = take(await signGrant({ ...grantInput, operations: [{ name: operation, selectors: ["all"] }] }, issuerHandle)).grant;
  const counted = (purpose: SigningPurpose) => ({
    ...edHandle(holder, { keyId }), sign(message: Uint8Array) { classify(message, purpose); return holder.sign(message); },
  });
  assert.ok((await signAnchor({ anchorId: "anchor", chainId: "chain", sequence: 0, chainHash: new Uint8Array(32) },
    counted("chain_anchor"), { anchoredAt: issuedAt })).ok);
  assert.ok((await signKeyTransition({ transitionId: "transition", chainId: "chain", effectiveAt: issuedAt, nextKeyId: "next",
    nextPublicKey: root.publicKey }, counted("key_transition"))).ok);
  assert.ok((await signLocalLoopbackReport({ grantCompact: grant, operation, invocationId, method: "POST", castArguments: args(),
    targetUri: "http://127.0.0.1/invoke", nonce: "challenge" }, counted("loopback_proof"), options)).ok);
  const ec = ecKey();
  for (const [suite, key, signer] of [["eddsa", holder, signContentAssertion], ["es256", ec, signEs256ContentAssertion]] as const) {
    for (const profile of ["catalogue/1", "bap-action-approval/1"]) {
      const bytes = strUtf8("catalogue");
      const result = await signer({ jti: "assertion-1", iss: issuer, aud: audience, sub: "catalogue",
        profile, profileDigest: sha256(strUtf8(profile)), contentDigest: take(contentAssertion.contentDigest(bytes)),
        gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 11, exp: 60 }, {
        resolve: () => ({ suite, keyVersion: "v1", keyId, publicKey: key.publicKey }),
        sign(_snap, message) { classify(message, profile === "catalogue/1" ? "content_assertion" : "action_approval"); return key.sign(message); },
      });
      assert.ok(result.ok);
    }
  }
  classify(strUtf8("bounded-authority-report-adapter doctor synthetic probe"), "diagnostic_probe");
  assert.equal(seen.size, 17);

  const encode = (s: string) => Buffer.from(s).toString("base64url");
  const unsupported = encode('{"alg":"ES256","typ":"ba+cap-offline"}');
  const grantHeader = encode('{"alg":"EdDSA","typ":"ba+cap"}');
  const rfc7797 = encode('{"alg":"EdDSA","b64":false,"crit":["b64"],"kid":"key"}');
  for (const invalid of [strUtf8(`${unsupported}.e30`), strUtf8(`${grantHeader}.e31`),
    strUtf8(`${grantHeader}.${encode('{"v":2,"v":2}')}`),
    strUtf8(`${rfc7797}.{"purpose":"another-purpose"}`), strUtf8(`${grantHeader}.e30.extra`),
    strUtf8(`${grantHeader}.${"e30".repeat(10923)}`), new Uint8Array(65537), randomBytes(100)]) {
    assert.equal(signingPurpose(invalid), undefined);
  }
});

test("holder profiles reject unsupported grant kinds and invalid projections before resolving custody", async () => {
  const { cases, offline, holder, delegatedInput } = await profileCases();
  const child = take(await signDelegatedGrant(delegatedInput, custody({ key: holder, keyId, purposes: ["delegated_grant"] }).backend)).grant;
  for (const entry of cases.filter(entry => ["query_projection", "permission_answer", "session_proof", "detached_artifact"].includes(entry.kind))) {
    const { backend, calls } = custody({ key: entry.key, keyId, purposes: [entry.purpose] });
    assert.ok((await entry.invoke(backend)).ok);
    calls.length = 0;
    for (const grantCompact of entry.kind === "detached_artifact" ? [child] : [offline, child]) {
      assert.deepEqual(await entry.invoke(backend, { ...entry.input, grantCompact }), refusal("invalid_report"), entry.kind);
      assert.deepEqual(calls, []);
    }
    if (entry.kind === "query_projection") {
      assert.deepEqual(await entry.invoke(backend, { ...entry.input, query: {} }), refusal("producer_error"));
    }
    if (entry.kind === "permission_answer") {
      assert.deepEqual(await entry.invoke(backend, { ...entry.input, request: { operation, sessionId: "\u007f", castArguments: args() } }),
        refusal("producer_error"));
    }
    if (entry.kind === "session_proof") {
      assert.deepEqual(await entry.invoke(backend, { ...entry.input, nonce: "" }), refusal("invalid_report"));
    }
    assert.deepEqual(calls, []);
  }
});
