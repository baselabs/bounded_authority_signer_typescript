---
title: "Errors"
category: How-to
---

# Errors

Use this guide to diagnose a failed signer or key-handle call. The generated API documents the
closed `SignerErrorCode` type. The table maps those codes to corrective actions.

| Code | Returned by | Meaning | Fix |
|---|---|---|---|
| `invalid_report` | report signers | a field is missing, empty or the wrong type, or the loopback `nonce` is missing | pass every `ReportInput` field |
| `invalid_grant` | grant signers | a field is missing or the wrong type (non-array `audiences` or `operations`, non-integer times, empty strings) | pass every `GrantInput` field |
| `invalid_anchor` | anchor signers | an empty id, a non-integer `sequence`, or a `chainHash` that is not 32 bytes | pass every `AnchorInput` field |
| `invalid_transition` | key-transition signers | an empty id, a non-integer `effectiveAt`, or a `nextPublicKey` of the wrong width | pass every `TransitionInput` field |
| `invalid_key_handle` | every signer, both factories | the handle is unusable: a method or getter threw; a key of the wrong width, or one the suite refuses (non-canonical or small-order Ed25519, mixed-order Ed25519 for an approval, or a P-256 key off the curve); no `keyIdentity()` for an anchor or transition; no `signingIdentity()`, or a role other than `"issuer"`, for a grant; a factory check failed | fix the handle; a holder handle cannot sign grants |
| `signing_failed` | every signer | `sign()` threw, returned something other than a 64-byte `Uint8Array`, or returned a signature that does not verify against the handle's public key | make `sign()` use the key that `publicKey()` reports |
| `producer_error` | every signer | the protocol refused an input: a non-UUID `invocationId`, a malformed identifier or URI, no audiences or operations, `expiresAt` not after `notBefore`, a negative `sequence`, an exceeded bound, a selector value holding a float-tagged integral number (`0.0`, `-0.0`, `10.0`; see [below](errors.md#float-tagged-integral-selector-values)), a loopback target other than `127.0.0.1` or `[::1]` over `http`; or no `proofId` could be generated | correct the value (an integral selector value is an `int`); pass `proofId` on a plain-HTTP page |

The type is closed, so a `switch` over it is checked for exhaustiveness. Here a holder handle
tries to sign a grant:

<!-- readme-sample: run -->
```ts
import { signGrant, type SignerErrorCode } from "@bounded-authority-protocol/signer";
import { testKeyHandle } from "./key-handle.js";

function advice(code: SignerErrorCode): string {
  switch (code) {
    case "invalid_report":
    case "invalid_grant":
    case "invalid_anchor":
    case "invalid_transition":
      return "a required input field is missing or has the wrong type";
    case "invalid_key_handle":
      return "the key handle cannot be used for this operation";
    case "signing_failed":
      return "the custodian's signature does not match the handle's public key";
    case "producer_error":
      return "the protocol refused an input value";
  }
}

const agent = testKeyHandle("agent-key-1"); // role "holder"
const result = await signGrant({
  issuer: "https://issuer.example", grantId: "urn:example:grant:self",
  audiences: ["https://code.example"],
  issuedAt: 1_767_225_600, notBefore: 1_767_225_600, expiresAt: 1_767_232_800,
  holderThumbprint: await agent.thumbprint(),
  operations: [{ name: "read_file", selectors: [{ kind: "all" }] }],
}, agent);
if (!result.ok) console.log(`${result.error}: ${advice(result.error)}`);
```

<!-- readme-output -->
```text
invalid_key_handle: the key handle cannot be used for this operation
```

## Profile refusals

`ProfileSignerErrorCode` includes the codes above and the codes below. The profile signers
use their input-specific code for an invalid option, except malformed `roleAttestation`
which uses `invalid_role_attestation`. An unavailable or unassigned custody purpose returns
`invalid_key_handle`. If custody refuses a captured version or returns a wrong signature,
the result is `signing_failed`.

| Code | Meaning and next action |
|---|---|
| `invalid_budget_assertion` | Pass the required cumulative spending fields. |
| `invalid_budget_window` | Pass the required allotment, timing and grant fields. |
| `invalid_signed_response` | Pass the exact body, request and context digests, status and provenance. |
| `invalid_terminal_receipt` | Supply a canonical nonzero SHA-256 digest and a Unix time in the supported range. |
| `invalid_role_attestation` | Supply an attestation from the trusted attestor for this key ID, public key and issuer role at the evaluation time. |
| `holder_key_mismatch` | Use the holder key named by the grant. |
| `grant_window_mismatch` | Use a grant valid at the intended proof issuance time. |
| `operation_mismatch` | Select a grant that includes the operation. |
| `selector_mismatch` | Use typed arguments covered by the grant, or obtain a grant for the request. |

The last four codes come from `checkReportGrant`, which returns `invalid_report` for a
malformed report or undecodable grant.

### Float-tagged integral selector values

The grant signers, including the offline, delegated and attested forms, return
`producer_error`, before `sign()` is called, when a selector value holds a float-tagged number with
no fractional part (`{ t: "float", v: 30 }`, which is how `30.0`, `-0.0` and an underflowing
`1e-400` arrive), at any depth: an `equals` value, a `one_of` member, or an `lte` or `gte` bound.
Canonical JSON (RFC 8785) writes such a number as integer text, which decodes integer-tagged, so the
signed grant would carry a different type.

Tag an integral value as `int` and a value with a
fractional part as `float`. See the [security floors](../topics/compatibility.md#security-floors)
for the protocol erratum and affected versions.

Here a backup agent may keep snapshots for at most 30 days:

<!-- readme-sample: run -->
```ts
import { signGrant, signV2Grant, signV3Grant } from "@bounded-authority-protocol/signer";
import type { Tagged } from "@bounded-authority-protocol/verifier";
import { testEs256KeyHandle, testKeyHandle } from "./key-handle.js";

const issuer = testKeyHandle("backup-issuer-1", "issuer");
const es256Issuer = testEs256KeyHandle("backup-issuer-2", "issuer");
const agent = testKeyHandle("backup-agent-1");

const base = {
  issuer: "https://backup.example", grantId: "urn:example:grant:retention",
  audiences: ["https://snapshots.example"],
  issuedAt: 1_767_225_600, notBefore: 1_767_225_600, expiresAt: 1_767_312_000,
  holderThumbprint: await agent.thumbprint(),
};
const days = (value: Tagged) => ({ path: ["days"], value });
const results = {
  "signGrant, equals 30.0": await signGrant({ ...base, operations: [{ name: "set_retention", selectors: [{ kind: "equals", ...days({ t: "float", v: 30.0 }) }] }] }, issuer),
  "signV2Grant, lte 30.0": await signV2Grant({ ...base, operations: [{ name: "set_retention", selectors: [{ kind: "lte", ...days({ t: "float", v: 30.0 }) }] }] }, issuer),
  "signV3Grant, lte 30.0": await signV3Grant({ ...base, operations: [{ name: "set_retention", selectors: [{ kind: "lte", ...days({ t: "float", v: 30.0 }) }] }] }, es256Issuer),
  "signV3Grant, lte 30 (int)": await signV3Grant({ ...base, operations: [{ name: "set_retention", selectors: [{ kind: "lte", ...days({ t: "int", v: 30 }) }] }] }, es256Issuer),
  "signV3Grant, lte 30.5": await signV3Grant({ ...base, operations: [{ name: "set_retention", selectors: [{ kind: "lte", ...days({ t: "float", v: 30.5 }) }] }] }, es256Issuer),
};
for (const [label, result] of Object.entries(results)) console.log(`${label}: ${result.ok ? "signed" : result.error}`);
```

<!-- readme-output -->
```text
signGrant, equals 30.0: producer_error
signV2Grant, lte 30.0: producer_error
signV3Grant, lte 30.0: producer_error
signV3Grant, lte 30 (int): signed
signV3Grant, lte 30.5: signed
```
