---
title: "FAQ"
category: Topics
---

# FAQ

These answers cover common signing, retry and runtime questions for signer integrators.

## Does signing mean the operation is allowed?

No. Signing produces bytes and checks the returned signature against the handle's public key.
Resource verification returns facts; host policy, revocation and replay reservation decide execution.

## Can I reuse a proof?

The signer stores no replay state. A resource may reserve a proof or invocation once. For a retry,
follow that host's protocol; do not infer safety from another successful cryptographic verification.

## Why did a valid-looking key fail?

Check suite and width, atomic identity and issuer role. A WebCrypto factory also requires a real,
matching non-extractable pair. See [errors](../how-to/errors.md) and [WebCrypto](../how-to/webcrypto.md).

## Why does 30.0 fail as a bound?

JavaScript has already made it integral. Canonical JSON would erase its float tag. Use an int-tagged
30. Fractional values retain the float tag. See the [executed upgrade check](../how-to/errors.md#float-tagged-integral-selector-values).

## Are a browser and a worker different authorization models?

No. Both are host environments. A worker can hold a CryptoKey or a handle; neither substitutes for
resource-side trust or policy. See [recipes](../how-to/recipes.md).

## Does WebKit CI certify Safari?

Use the [browser support table](compatibility.md#packages-and-runtimes) to choose deployment engines.
The table distinguishes the Linux WebKit qualification lane from Safari support.

## Can a custodian refuse a different kind of artifact?

Assign purposes to each immutable key version in [purpose-scoped custody](key-custody.md#purpose-scoped-custody).
Use `signingPurpose` to independently classify the bytes at the signing boundary.

## Can I catch a selector mismatch before creating a proof?

Call [`checkReportGrant`](../tutorials/getting-started.md#check-grant-coverage-before-signing)
with the report, contract major, holder public key and intended proof time. The receiver still
checks the signature, trust and live policy.
