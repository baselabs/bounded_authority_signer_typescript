---
title: "Upgrade the signer"
category: How-to
---

# Upgrade the signer

This guide helps developers move an existing signer integration to the current package line.
Check the [compatibility page](../topics/compatibility.md) for the verifier requirement and
security floors. Read the [changelog](../../CHANGELOG.md) for release history.

## Update imports, keys and selectors

1. Install the signer and verifier versions in [Compatibility](../topics/compatibility.md).
2. Import signer APIs from `@bounded-authority-protocol/signer`. The package exports its root
   and `./package.json`.
3. Replace weak or noncanonical Ed25519 keys through your custodian. Reissue holder-bound grants
   when the holder key changes. Select the verifier for each artifact's existing wire major until
   you reissue it under another major.
4. Change integral selector values tagged `float` to `int`, including zero. Review
   [selector refusals](errors.md#float-tagged-integral-selector-values) for examples.

This check exercises root imports, refusal of a weak key and signing with a replacement key.

<!-- readme-sample: run -->
```ts
import { signAnchor } from "@bounded-authority-protocol/signer";
import { testKeyHandle } from "./key-handle.js";
const identity = new Uint8Array(32); identity[0] = 1;
const weak = { sign: () => { throw new Error("must not sign"); }, publicKey: () => identity,
  thumbprint: () => "unused", keyIdentity: () => ({ keyId: "weak", publicKey: identity }) };
const input = { anchorId: "urn:example:anchor:0", chainId: "urn:example:chain:1", sequence: 0, chainHash: new Uint8Array(32) };
const before = await signAnchor(input, weak, { anchoredAt: 1500 });
if (before.ok || before.error !== "invalid_key_handle") throw new Error("weak key accepted");
const after = await signAnchor(input, testKeyHandle("new-key"), { anchoredAt: 1500 });
if (!after.ok) throw new Error(after.error);
const legacy = "@bounded-authority-protocol/signer/dist/src/api.js";
let closed = false;
try { await import(legacy); } catch (error) {
  closed = (error as { code?: string }).code === "ERR_PACKAGE_PATH_NOT_EXPORTED";
}
if (!closed) throw new Error("deep import is open");
console.log("legacy deep import refused; weak key refused; replacement key signs");
```
<!-- readme-output -->
```text
legacy deep import refused; weak key refused; replacement key signs
```

## Adopt the Ed25519 profiles

Use the [signing API overview](../topics/api-overview.md#ed25519-profiles) to select a profile.
For those signers, configure a versioned `PurposeSigningBackend` and handle
`ProfileSignerErrorCode` exhaustively. Existing signer calls continue to return
`SignerErrorCode`. Call `checkReportGrant` before proof signing to check grant coverage.

## Require an issuer-role attestation

Switch to `signAttestedGrant`, `signV2AttestedGrant` or `signV3AttestedGrant` for the major
you sign. Pass the [attestation and trusted attestor](../topics/key-custody.md#require-an-issuer-role-attestation)
and handle `invalid_role_attestation`.

## Input copies in 3.2

The grant, report, anchor and key transition signers copy their input and options before they ask the
key handle for a key. Two results differ from 3.1:

- Nested data that is malformed or refers to itself returns `producer_error` before any key handle
  call. Earlier releases asked the handle first.
- A report signer returns a copy of `grantCompact` in `grant`. Compare the bytes, not the array objects.
