---
title: "Sign content assertions and action approvals"
category: How-to
---

# Sign content assertions and action approvals

Use this guide to sign standalone content assertions and approvals for exact request revisions.
It covers both Ed25519 and ES256 custody and the receiver checks that use the signed output.

A content assertion binds application-defined content bytes and a profile digest to an audience
and a signed validity window. Select Ed25519 with `signContentAssertion` or P-256 with
`signEs256ContentAssertion`. Use the corresponding verifier namespace for the selected suite.
For an assertion lineage, start with generation one and 32 zero predecessor bytes. Each successor
uses the digest of the verified predecessor compact. Keep the suite fixed across the lineage.

An action approval binds one independently prepared request revision. Use `signActionApproval`
for Ed25519 or `signEs256ActionApproval` for P-256. Both return the exact canonical record bytes
and the compact that binds them. The signer derives the assertion subject from `requestId` and
uses the published action-approval profile digest. Each approval starts at generation one.
Present both byte arrays together.

| Operation | Public verifier |
|---|---|
| `signContentAssertion` | `contentAssertion.verifyAssertion` |
| `signEs256ContentAssertion` | `contentAssertionEs256.verifyAssertion` |
| `signActionApproval` | `actionApproval.verifyEddsa` |
| `signEs256ActionApproval` | `actionApproval.verifyEs256` |

## Custody contract

Provide a `SigningBackend` over your existing custody. Resolve the suite, immutable key version,
public key, key ID and assigned approver role in one operation. Route signing to that exact version,
even if the active alias rotates. An approval's record role must match the captured approver role.
For Ed25519 approvals, supply a canonical, non-small-order public key in the prime-order
subgroup, as required by the [protocol's torsion-free check](https://bounded-authority-protocol.hexdocs.pm/1.5.0/BoundedAuthorityProtocol.Ed25519.html#torsion_free?/1).
The signer returns `invalid_key_handle` for a refused public key before it calls custody to sign.

The backend emits a plain signature over a copy of the exact JWS signing input. Ed25519 signs the
original bytes. For ES256, supply the original bytes to a backend that hashes them, or one SHA-256
digest to a backend that accepts a digest. Adapt DER to the 64-byte raw `r || s` form inside the
backend. The signer checks scalar ranges, normalizes S and verifies the compact using the captured
public key. A refusal returns a closed result with no artifact.

### Browser example backend

The API reference examples share this demonstration backend. It creates a non-extractable
WebCrypto signing key and keeps the key in the page while the example runs.

<!-- readme-sample: file-dom content-signing-backend.ts -->
```ts
import type { SigningBackend, SigningKeySnapshot } from "@bounded-authority-protocol/signer";

export async function demoBackend(
  suite: SigningKeySnapshot["suite"],
  keyId: string,
  approverRole?: string,
): Promise<SigningBackend> {
  const algorithm = suite === "eddsa" ? { name: "Ed25519" } : { name: "ECDSA", namedCurve: "P-256" };
  const pair = await generatePair(algorithm);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const keyVersion = "example-v1";
  const signatureAlgorithm = suite === "eddsa" ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
  return {
    resolve: () => ({ suite, keyVersion, keyId, publicKey, ...(approverRole === undefined ? {} : { approverRole }) }),
    async sign(snapshot, message) {
      if (snapshot.keyVersion !== keyVersion) throw new Error("unexpected key version");
      return new Uint8Array(await crypto.subtle.sign(signatureAlgorithm, pair.privateKey, new Uint8Array(message)));
    },
  };
}

async function generatePair(algorithm: Algorithm | EcKeyGenParams): Promise<CryptoKeyPair> {
  // WebKit for Linux can transiently refuse key generation.
  for (let attempt = 0; attempt < 3; attempt++) {
    try { return await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]) as CryptoKeyPair; }
    catch (error) { if ((error as { name?: string }).name !== "OperationError" || attempt === 2) throw error; }
  }
  throw new Error("key generation failed");
}
```

## Sign a catalog assertion

Use your application's canonical bytes and its independently pinned profile digest. This example
generates a non-extractable demonstration key and signs a catalog update with Ed25519.

<!-- readme-sample: run -->
```ts
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { signContentAssertion, type SigningBackend } from "@bounded-authority-protocol/signer";
import { boundsMaximum, contentAssertion, sha256 } from "@bounded-authority-protocol/verifier";

const pair = (await webcrypto.subtle.generateKey(
  { name: "Ed25519" }, false, ["sign", "verify"],
)) as unknown as webcrypto.CryptoKeyPair;
const publicKey = new Uint8Array(await webcrypto.subtle.exportKey("raw", pair.publicKey));
const backend: SigningBackend = {
  resolve: () => ({ suite: "eddsa", keyVersion: "catalogue-v1", keyId: "catalogue", publicKey }),
  async sign(snapshot, message) {
    assert.equal(snapshot.keyVersion, "catalogue-v1");
    return new Uint8Array(await webcrypto.subtle.sign("Ed25519", pair.privateKey, new Uint8Array(message)));
  },
};
const encode = (s: string) => new TextEncoder().encode(s);
const bounds = boundsMaximum();
const wire = encode('{"dataset":"canopy","revision":4}');
const digest = contentAssertion.contentDigest(wire, bounds);
assert.ok(digest.ok);
const profileDigest = sha256(encode("example catalogue schema revision 1"));
const signed = await signContentAssertion({
  jti: "catalogue-4", iss: "registry", aud: "catalogue-reader", sub: "canopy",
  profile: "catalogue/1", profileDigest, contentDigest: digest.value,
  gen: 1, prev: new Uint8Array(32), iat: 10, nbf: 15, exp: 40,
}, backend, { bounds });
assert.ok(signed.ok);
assert.ok(contentAssertion.verifyAssertion(signed.value.contentAssertion, {
  attestor: { keyId: "catalogue", publicKey, validFrom: 10, validBefore: 40 },
  issuer: "registry", audience: "catalogue-reader", subject: "canopy", profile: "catalogue/1",
  profileDigest, contentDigest: digest.value, now: 20, bounds,
}).ok);
console.log("catalogue assertion verified");
```
<!-- readme-output -->
```text
catalogue assertion verified
```

## Sign an exact maintenance request

Record the request ID, revision digest, subject, action and exact resource set. Canonical resource
order is unsigned UTF-8 byte order. Use `canonicalizeResources: true` only when authoring a set
whose source order is arbitrary. The verifier compares exact canonical bytes and exact resource
sets. It applies the active window and trusted-key snapshot age from independent host inputs.

This mechanics demo signs and verifies in one process. To treat a verified approval as the
approver's assent, the host must independently enroll the approver's identity and key, isolate
signing custody from the requesting application, and require the approver to confirm the exact
request shown to them each time they sign. Bind that confirmation to the exact record bytes.

Derive verification context from the operation the host will execute and its enrolled keys and
roles. The host operation policy decides whether to require approval and which roles qualify.
See the verifier's [approval guide](https://github.com/baselabs/bounded_authority_protocol_typescript/blob/main/docs/topics/content-assertions.md#approve-one-request-revision)
for the execution checks.

<!-- readme-sample: run -->
```ts
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { signEs256ActionApproval, type SigningBackend } from "@bounded-authority-protocol/signer";
import { actionApproval, boundsMaximum, sha256 } from "@bounded-authority-protocol/verifier";

const pair = await webcrypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"],
);
const publicKey = new Uint8Array(await webcrypto.subtle.exportKey("raw", pair.publicKey));
const backend: SigningBackend = {
  resolve: () => ({
    suite: "es256", keyVersion: "engineering-v1", keyId: "engineering",
    publicKey, approverRole: "safety-reviewer",
  }),
  async sign(snapshot, message) {
    assert.equal(snapshot.keyVersion, "engineering-v1");
    const signature = await webcrypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new Uint8Array(message),
    );
    return new Uint8Array(signature);
  },
};
const bounds = boundsMaximum();
const revisionDigest = sha256(new TextEncoder().encode("lab-ventilation revision 3"));
const signed = await signEs256ActionApproval({
  jti: "review-3", iss: "facilities-review", aud: "maintenance",
  iat: 10, nbf: 15, exp: 40,
  record: {
    requestId: "service-request-3", revisionDigest, subject: "lab-ventilation",
    action: "inspect", resources: ["filter-b", "filter-a"], approverRole: "safety-reviewer",
  },
}, backend, { bounds, canonicalizeResources: true });
assert.ok(signed.ok);
const { record, contentAssertion: compact } = signed.value;
const context: actionApproval.ApprovalContext = {
  trustDomain: "laboratory", audience: "maintenance", requestId: "service-request-3",
  revisionDigest, subject: "lab-ventilation", action: "inspect",
  resources: ["filter-a", "filter-b"], roles: ["safety-reviewer"], now: 20,
  maxStaleness: 5, maxLifetime: 30, maxActive: 25, bounds, recordBounds: {},
  snapshot: {
    trustDomain: "laboratory", suite: "es256", provenance: "enrolled-keys", asOf: 15,
    entries: [{
      issuer: "facilities-review", roles: ["safety-reviewer"],
      key: { keyId: "engineering", publicKey, validFrom: 10, validBefore: 40 },
    }],
  },
};
const verified = actionApproval.verifyEs256(record, compact, context);
assert.ok(verified.ok);
assert.equal(verified.value.trust, "not_evaluated");
const enlarged = actionApproval.verifyEs256(record, compact, {
  ...context, resources: ["filter-a", "filter-b", "filter-c"],
});
assert.ok(!enlarged.ok);
assert.equal(enlarged.code, "scope_mismatch");
console.log("exact maintenance request verified; enlarged set refused");
```
<!-- readme-output -->
```text
exact maintenance request verified; enlarged set refused
```

Keep verifier diagnostic codes local to the host. The host supplies the current revision,
trusted-key snapshot and time and owns the operation policy and any execution state.

Use `signActionApproval` or `signEs256ActionApproval` for the reserved `bap-action-approval/1`
profile. `signContentAssertion` and `signEs256ContentAssertion` accept the profile in signer 3.x.
Signer 4.0.0 will return `producer_error` for it in both functions before resolving custody.
`signingPurpose` classifies its signing input as `action_approval` for either suite.
