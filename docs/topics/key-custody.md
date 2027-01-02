---
title: "The key-handle contract"
category: Topics
---

# The key-handle contract

This page explains how the signer uses a handle for developers who implement their own key
custody. The [generated reference](https://baselabs.github.io/bounded_authority_signer_typescript/api/)
defines `KeyHandle` and `Es256KeyHandle`. For a handle backed by a remote signing service, see
[Keys in a KMS or HSM](../how-to/remote-custody.md).

What the library does with a handle:

- **Which methods it calls.** Every signer calls `sign()`. Report signers read `publicKey()`;
  anchor and key-transition signers read `keyIdentity()`; grant signers read `signingIdentity()`.
  `thumbprint()` is for you: put the holder's thumbprint in the grant's `holderThumbprint`.
- **The issuer-role gate.** A grant signer reads `signingIdentity()` once and fails closed with
  `invalid_key_handle`, before `sign()` is ever called, unless the snapshot's own `role` is
  `"issuer"`. A handle advertising the holder role is refused. The role is a local declaration; the resource independently chooses which issuer keys to trust. `role`, `keyId` and `publicKey` count
  only as the snapshot's own data properties, never inherited ones or getters.
- **Key checks before signing.** An Ed25519 key must be 32 bytes, canonical and not small-order; a
  P-256 key must be the 65-byte uncompressed point on the curve. Anything else is
  `invalid_key_handle`, and `sign()` is not called.
- **The wrong-key guard.** Every signature is verified against the resolved public key before
  assembly, with the verifier's strict checks (`verifyStrict` for Ed25519; for ES256 the library
  first normalizes `s` to low-S, then `es256VerifyStrict` checks it). A handle whose `sign()` used a
  different key (a rotation race, a misconfigured signing service) gets `signing_failed`, never a
  compact that only the verifier would reject.
- **Copies.** `sign()` receives its own copy of the message, and the library keeps private copies of
  the message, the key and the signature, so nothing the handle still holds can change what is
  checked or assembled.
- **Faults.** A handle method or getter that throws, a `null` snapshot or a Proxy-wrapped key is
  `invalid_key_handle`; a `sign()` that throws or returns anything but a 64-byte `Uint8Array` is
  `signing_failed`. An `onEvent` listener that throws is ignored.

An ES256 custodian may return a high `s`: the library replaces it with `n − s`, so every emitted
signature has `0 < s ≤ (n−1)/2` and cannot be re-spelled into a second valid encoding. An `r` or
`s` outside `(0, n)` is `signing_failed`.

## Purpose-scoped custody

The Ed25519 profile signers take a `PurposeSigningBackend`. Resolve the key ID, public key,
immutable version and duplicate-free list of purposes together. The signer refuses an
unassigned purpose before asking custody to sign. It independently classifies the exact bytes
with `signingPurpose` and checks the signature against the captured public key.

When you receive a signing call, select the captured version in your own registry. Check the
requested purpose against both that version's permissions and the message. Retain an old
version if you still accept in-flight work for it. Remove a retired version from the registry
and refuse outstanding signing calls for it. A custody refusal returns `signing_failed`.
For one non-extractable WebCrypto key, use the [WebCrypto factory](../how-to/webcrypto.md#purpose-scoped-ed25519-custody).

This example keeps two versions briefly in a caller-owned registry. A retained key signs an
in-flight message. After retirement the same snapshot fails.

<!-- readme-sample: run-dom -->
```ts
import { signingPurpose, type PurposeSigningBackend, type SigningPurpose } from "@bounded-authority-protocol/signer";
import { signedResponse, sha256, strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const old = await profileKey("response-old", ["signed_response"]);
const next = await profileKey("response-new", ["signed_response"]);
const scopes = new Map<string, readonly SigningPurpose[]>([["v1", ["signed_response"]], ["v2", ["signed_response"]]]);
const keys = new Map([["v1", old], ["v2", next]]);
let active = "v1";
const custody: PurposeSigningBackend = {
  resolve() {
    const key = keys.get(active);
    const purposes = scopes.get(active);
    if (key === undefined || purposes === undefined) throw new Error("version unavailable");
    return { keyVersion: active, keyId: key.keyId, publicKey: key.publicKey.slice(), purposes: [...purposes] };
  },
  async sign(snapshot, purpose, message) {
    const key = keys.get(snapshot.keyVersion);
    const scopesForVersion = scopes.get(snapshot.keyVersion);
    if (key === undefined || key.keyId !== snapshot.keyId || !scopesForVersion?.includes(purpose) ||
        signingPurpose(message) !== purpose) throw new Error("version or purpose refused");
    return new Uint8Array(await crypto.subtle.sign("Ed25519", key.pair.privateKey, new Uint8Array(message)));
  },
};
const snapshot = await custody.resolve();
active = "v2";
const content = strUtf8("record");
const prepared = take(signedResponse.responseSigningInput({
  responderKeyId: snapshot.keyId, iss: "records", aud: "reader", iat: 20, status: 200,
  requestDigest: sha256(strUtf8("request")), contextDigest: sha256(strUtf8("context")), content, provenance: [],
}));
const message = strUtf8(utf8Str(prepared.protectedSegment) + "." + utf8Str(prepared.payloadSegment));
const signed = take(signedResponse.assembleCompact(prepared, await custody.sign(snapshot, "signed_response", message)));
take(signedResponse.verifyResponse(signed, {
  responder: { keyId: snapshot.keyId, publicKey: snapshot.publicKey, validFrom: 10, validBefore: 60 },
  issuer: "records", audience: "reader", status: 200, content,
  requestDigest: sha256(strUtf8("request")), contextDigest: sha256(strUtf8("context")),
}));
keys.delete("v1");
scopes.delete("v1");
let retired = false;
try { await custody.sign(snapshot, "signed_response", message); } catch { retired = true; }
if (!retired) throw new Error("retired version signed");
console.log("Retained version verified. Retired version refused.");
```

<!-- readme-output -->
```text
Retained version verified. Retired version refused.
```

## Require an issuer-role attestation

Use `signAttestedGrant` for major 1, `signV2AttestedGrant` for major 2, or
`signV3AttestedGrant` for major 3. All three require `roleAttestation: { compact, attestor, now? }`.
Choose the trusted attestor and supply its public key and validity window. The signer checks
that the attestation names the captured key ID and public key, covers the evaluation time and
attests the `issuer` role. `now` defaults to the current Unix time in seconds.

For major 3, pass an `Es256KeyHandle` whose `signingIdentity()` returns the issuer role, key ID
and P-256 public key together. Supply a `bap-role-attestation-es256/1` compact and a P-256
attestor. The verifier exposes this profile through `roleAttestationEs256`.

The `roleAttestation` option has no effect in `signGrant`, `signV2Grant` or `signV3Grant`.
Signer 4.0.0 will refuse the option in those functions. The Ed25519 offline grant and both
budget signers also accept an optional attestation.

This example uses Ed25519 for majors 1 and 2.

<!-- readme-sample: run-dom -->
```ts
import { signAttestedGrant, signV2AttestedGrant } from "@bounded-authority-protocol/signer";
import { roleAttestation, strUtf8, utf8Str, v2, verifyGrant } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const attestor = await profileKey("enrollment", []);
const issuer = await profileKey("catalogue-issuer", ["grant"]);
const holder = await profileKey("catalogue-reader", []);
const proof = take(roleAttestation.attestationSigningInput({
  keyId: attestor.keyId, subjectKeyId: issuer.keyId, subjectPublicKey: issuer.publicKey,
  jti: "catalogue-issuer-role", role: "issuer", notBefore: 10, expiresAt: 60,
}));
const message = strUtf8(utf8Str(proof.protectedSegment) + "." + utf8Str(proof.payloadSegment));
const compact = take(roleAttestation.assembleAttestationCompact(proof, await attestor.handle.sign(message)));
const options = {
  roleAttestation: { compact, attestor: { keyId: attestor.keyId, publicKey: attestor.publicKey, validFrom: 0, validBefore: 70 }, now: 20 },
};
const input = {
  issuer: "catalogue", grantId: "catalogue-read", audiences: ["reader"], issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: await holder.handle.thumbprint(), operations: [{ name: "read", selectors: ["all" as const] }],
};
const key = { keyId: issuer.keyId, publicKey: issuer.publicKey };
const expected = { issuer: input.issuer, audience: "reader", evaluationTime: 20, clockSkew: 0 };
take(verifyGrant(take(await signAttestedGrant(input, issuer.backend, options)).grant, key, expected));
take(v2.verifyGrant(take(await signV2AttestedGrant(input, issuer.backend, options)).grant, key, expected));
console.log("Attested grants verified for majors 1 and 2");
```

<!-- readme-output -->
```text
Attested grants verified for majors 1 and 2
```
