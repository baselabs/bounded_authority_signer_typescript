---
title: "Signing API overview"
category: Topics
---

# Signing API overview

Use this page to find the signer function for an artifact. The
[generated TypeScript reference](https://baselabs.github.io/bounded_authority_signer_typescript/api/)
defines the signatures, option defaults, types and return values.

## Signers

| Artifact | Contract major 1 | Contract major 2 | Contract major 3 | Integration guide |
|---|---|---|---|---|
| Grant | `signGrant` | `signV2Grant` | `signV3Grant` | [Choose a contract major](contract-majors.md) |
| Request proof | `signReport` | `signV2Report` | `signV3Report` | [Sign and verify a request](../tutorials/getting-started.md) |
| Proof for a loopback listener | `signLocalLoopbackReport` | | | [Sign for a local app](../how-to/local-loopback.md) |
| Boundary anchor | `signAnchor` | `signV2Anchor` | `signV3Anchor` | [Anchor and rotate a chain](../how-to/rotate-keys.md) |
| Key transition | `signKeyTransition` | `signV2KeyTransition` | `signV3KeyTransition` | [Anchor and rotate a chain](../how-to/rotate-keys.md) |

Use `signContentAssertion` or `signEs256ContentAssertion` for an application-defined content
profile. Use `signActionApproval` or `signEs256ActionApproval` for one exact request revision.
See [content signing](../how-to/content-signing.md) for both suites.

## Inputs

Derive `castArguments` from the request the holder sends. Use the verifier's `Tagged` type for
request arguments and selector values. The signer exports `V2OperationInput`, `V2SelectorInput`,
`V3OperationInput` and `V3SelectorInput`. Import the unprefixed `OperationInput` and
`SelectorInput` for major 1 from the verifier.

For `KeyHandle` and `Es256KeyHandle`, see [key custody](key-custody.md). For the
`ed25519KeyHandle` and `es256KeyHandle` factories, see [WebCrypto handles](../how-to/webcrypto.md).
The [error guide](../how-to/errors.md) maps `SignerErrorCode` values to troubleshooting steps.
