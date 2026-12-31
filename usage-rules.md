---
title: "Signer usage rules"
category: Package policies
---

# Signer usage rules

Follow these rules when writing TypeScript that signs Bounded Authority Protocol artifacts.
Check [Compatibility](docs/topics/compatibility.md) for package versions and runtime requirements.

## Choose the wire major at both ends

Import from the package root. Use the signing and verification functions for the same
[contract major](docs/topics/contract-majors.md). The local-loopback profile requires explicit
selection, a server-issued nonce and a literal loopback target.

<!-- readme-sample: types -->
```ts
// Correct: use the root export for a major-3 proof.
import { signV3Report } from "@bounded-authority-protocol/signer";

// Incorrect: import the same signer through an internal file.
// @ts-expect-error Package subpaths are closed.
import { signV3Report as internalSigner } from "@bounded-authority-protocol/signer/dist/src/apiV3.js";
```

## Keep keys in caller-owned custody

Pass a [key handle](docs/topics/key-custody.md) with public facts and a signing method. Return
the suite's raw signature from custody. Use an atomic issuer-role identity for grants and the
assigned approver role and captured key version for approvals. Use a canonical prime-order
Ed25519 key other than the identity for approvals. Rebuild handles on rotation and treat a
weak-key or wrong-key error as a refusal.

<!-- readme-sample: types -->
```ts
import { signGrant, type GrantInput, type KeyHandle } from "@bounded-authority-protocol/signer";

export function issue(input: GrantInput, issuer: KeyHandle) {
  // Correct: ask caller-owned custody to sign.
  return signGrant(input, issuer);
}

export function issueIncorrectly(input: GrantInput, privateBytes: Uint8Array) {
  // Incorrect: pass private key bytes to the signer.
  // @ts-expect-error The signer takes a KeyHandle.
  return signGrant(input, privateBytes);
}
```

## Bind the actual request and handle refusals

Pass the actual method, canonical URI, operation, invocation ID and typed arguments. Tag
integral selector numbers `int` and fractional numbers `float`. Check `ok` before using a
result. Keep compacts and sensitive inputs out of logs.

<!-- readme-sample: types -->
```ts
import { signReport, type KeyHandle, type ReportInput } from "@bounded-authority-protocol/signer";

export async function readyProof(request: ReportInput, holder: KeyHandle) {
  const result = await signReport(request, holder);
  // Incorrect: access a proof before checking the result.
  // @ts-expect-error A refusal carries no artifact.
  const unchecked = result.value.proof;
  // Correct: branch on the discriminator.
  if (!result.ok) throw new Error(result.error);
  return result.value.proof;
}
```

## Leave admission and effects to the host

Use [verified facts](docs/topics/concepts.md) as input to the host's trust, policy, revocation and
atomic replay checks. Treat browser verification as display-only. A script that can reach a
non-extractable key can still use it. Keep deadlines, retries, transport, storage and key lifecycle
in the host.

## Restrict custody by artifact purpose

For the [Ed25519 profiles](docs/topics/api-overview.md#ed25519-profiles), pass a
`PurposeSigningBackend`. Resolve the public identity and immutable version together.
Sign with that version after checking its own purpose assignment and `signingPurpose(message)`.
Refuse retired versions. Use the approval functions for `bap-action-approval/1` and use
`checkReportGrant` to check local coverage before signing a report.
