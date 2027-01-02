---
title: "Cheatsheet"
category: Topics
---

# Cheatsheet

Use this table to find the guide for a signing task or failure.

| Task | Use | Read |
|---|---|---|
| First issuer → holder → resource integration | `signGrant`, `signReport`, `checkEnvelope` | [Getting started](../tutorials/getting-started.md) |
| Bounded numeric arguments | `signV2Grant` / `signV3Grant` | [Contract majors](contract-majors.md) |
| Browser custody | `ed25519KeyHandle` / `es256KeyHandle` | [WebCrypto](../how-to/webcrypto.md) |
| Remote custody encodings | Ed25519 raw or ES256 raw r concatenated with s | [Remote custody](../how-to/remote-custody.md) |
| Local app proof | `signLocalLoopbackReport`, required nonce | [Loopback](../how-to/local-loopback.md) |
| Chain checkpoint or handover | Suite-specific anchor/transition signer | [Rotation](../how-to/rotate-keys.md) |
| Purpose-scoped custody | `ed25519PurposeBackend` or `PurposeSigningBackend` | [Custody](key-custody.md#purpose-scoped-custody) |
| Sign a file, query or response | `signDetachedArtifact`, `signQueryProjection`, `signSignedResponse` | [Files, queries and responses](../how-to/files-queries-responses.md) |
| Delegate or budget offline work | `signOfflineGrant`, `signDelegatedGrant`, `signBudgetAssertion`, `signBudgetWindow` | [Offline grants and budgets](../how-to/offline-delegation.md) |
| Bind an agent session | `signPermissionAnswer`, `signSessionProof`, `signEnforcementAcknowledgment`, `signTerminalReceipt` | [Agent sessions](../how-to/agent-sessions.md) |
| Require proof of the issuer role | `signAttestedGrant`, `signV2AttestedGrant`, `signV3AttestedGrant` | [Role attestation](key-custody.md#require-an-issuer-role-attestation) |
| Check grant coverage before signing a proof | `checkReportGrant` | [Check grant coverage](../tutorials/getting-started.md#check-grant-coverage-before-signing) |
| Handle a refusal | Check `ok`, branch on the closed error code | [Errors](../how-to/errors.md) |
| Measure safely | Per-call onEvent closure, bounded labels | [Telemetry](telemetry.md) |
| Move from earlier releases | Root imports, valid keys, int-tagged integral values | [Upgrading](../how-to/upgrading.md) |
