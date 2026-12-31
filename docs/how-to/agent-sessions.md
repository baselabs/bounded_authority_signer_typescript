---
title: "Sign agent sessions"
category: How-to
---

# Sign agent sessions

Use these Ed25519 signers to bind a permission answer, request a bounded session, acknowledge
enforcement or sign the terminal entry for a federation envelope.

| Artifact | Signer | Custody purpose |
|---|---|---|
| Permission answer | `signPermissionAnswer` | `permission_answer_proof` |
| Session proof | `signSessionProof` | `holder_proof` |
| Enforcement acknowledgment | `signEnforcementAcknowledgment` | `enforcement_acknowledgment` |
| Terminal entry | `signTerminalReceipt` | `federation_envelope` |

## Bind the pending answer and the session bounds

A permission answer binds the pending request, session ID and exact selected option. Pass
`proofId` on that input. A session proof binds the host's nonce, the intent and the digests from
the verified bounds statement. Both take a standard major-2 grant.

<!-- readme-sample: run-dom -->
```ts
import { signEnforcementAcknowledgment, signPermissionAnswer, signSessionProof, signV2Grant } from "@bounded-authority-protocol/signer";
import { permissionAnswer, sessionBounds, strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const root = await profileKey("workspace-issuer", [], "issuer");
const holder = await profileKey("agent", ["permission_answer_proof", "holder_proof"]);
const host = await profileKey("workspace-host", ["enforcement_acknowledgment"]);
const issuer = "workspace";
const audience = "session-service";
const evaluationTime = 20;
const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const targetUri = "https://workspace.example/session";
const nonce = "session-challenge";
const { grant } = take(await signV2Grant({
  issuer, grantId: "workspace-session", audiences: [audience], issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: await holder.handle.thumbprint(),
  operations: [{ name: "ba.acp.permission.approve", selectors: ["all"] }, { name: "ba.acp.session.create", selectors: ["all"] }],
}, root.handle));
const trustedIssuer = { keyId: root.keyId, publicKey: root.publicKey, validFrom: 0, validBefore: null };
const request = { sessionId: "session-1", operation: "read_file", castArguments: { t: "null" as const } };
const answer = take(await signPermissionAnswer({
  grantCompact: grant, invocationId, proofId: "answer-1", request, selectedOption: "once", nonce,
}, holder.backend, { issuedAt: evaluationTime }));
take(permissionAnswer.checkEnvelope(answer, {
  trustedIssuer: { keyId: root.keyId, publicKey: root.publicKey }, issuer, audience, invocationId, request,
  allowedOptions: ["once", "deny"], evaluationTime, clockSkew: 0, proofMaxAge: 10, nonce: { kind: "required", value: nonce },
}));

const sandboxBounds: sessionBounds.SandboxBounds = { fileSystemRoots: [{ path: "/work", mode: "read" }], commandPatterns: [], networkDestinations: [] };
const source = take(sessionBounds.boundsStatementSigningInput({
  issuerKeyId: root.keyId, issuer, audience, buildIdentity: "build-1", decisionId: "request-1", nonce,
  issuedAt: 10, notBefore: 11, expiresAt: 60, sandboxBounds,
}));
const statementMessage = strUtf8(utf8Str(source.protectedSegment) + "." + utf8Str(source.payloadSegment));
const boundsStatement = take(sessionBounds.assembleBoundsStatement(source, await root.handle.sign(statementMessage)));
const statementContext = { trustedIssuer, issuer, audience, buildIdentity: "build-1", decisionId: "request-1",
  nonce, evaluationTime, clockSkew: 0, seenNonces: [] };
const checked = take(sessionBounds.checkBoundsStatement(boundsStatement, statementContext));
const sessionContext = { workingDirectory: "/work/records", roots: [{ path: "/work/records", mode: "read" as const }], toolServers: [] };
const { boundsDigest, statementDigest } = checked;
const intent = { ...sessionContext, boundsDigest, statementDigest };
const session = take(await signSessionProof({
  ...intent, grantCompact: grant, invocationId, targetUri, nonce,
}, holder.backend, { issuedAt: evaluationTime, proofId: "session-proof-1" }));
take(sessionBounds.checkSessionProof(session, {
  trustedIssuer: { keyId: root.keyId, publicKey: root.publicKey }, issuer, audience, targetUri, invocationId,
  proofMaxAge: 10, intent, boundsStatement, statementContext,
}));

const ack = take(await signEnforcementAcknowledgment({
  boundsDigest, statementDigest, invocationId, sessionId: request.sessionId,
  mechanisms: [
    { member: "/publication", mechanism: "deny-all" },
    { member: "/network_destinations", mechanism: "deny-all" },
    { member: "/file_system_roots", mechanism: "filesystem-mediation" },
    { member: "/file_system_roots/0", mechanism: "filesystem-mediation" },
    { member: "/command_patterns", mechanism: "deny-all" },
  ],
}, host.backend, { issuedAt: evaluationTime }));
take(sessionBounds.checkEnforcementAcknowledgment(ack.enforcementAcknowledgment, {
  trustedHost: { keyId: host.keyId, publicKey: host.publicKey, validFrom: 0, validBefore: null },
  invocationId, sessionId: request.sessionId, boundsStatement, statementContext, sessionContext,
}));
console.log("Permission, session and enforcement bindings verified");
```

<!-- readme-output -->
```text
Permission, session and enforcement bindings verified
```

The acknowledgment is a signed statement by the host. Inspect it against the expected policy
and session. The host must apply the mechanisms it declares.

## Sign a terminal entry

A terminal receipt closes a delegated task in an Agent Blueprint Protocol federation envelope.
It signs the envelope digest and issuance time as an RFC 7797 signature entry. Your host builds
the envelope, computes its digest and adds the returned `signature` object to its `signatures`
list. Sign one final outcome for each task.

The TypeScript verifier has no federation envelope verifier. The receiver checks the envelope with
the Elixir [`agent_blueprint_protocol`](https://hex.pm/packages/agent_blueprint_protocol) package.

<!-- readme-sample: run-dom -->
```ts
import { signTerminalReceipt } from "@bounded-authority-protocol/signer";
import { base64urlEncode, sha256, strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const host = await profileKey("session-host", ["federation_envelope"]);
const contentDigest = "sha-256:" + utf8Str(base64urlEncode(sha256(strUtf8("receipt content"))));
const { signature } = take(await signTerminalReceipt({ contentDigest }, host.backend, { issuedAt: 20 }));
if (signature.protected.b64 !== false || signature.signed_attributes.content_digest !== contentDigest) {
  throw new Error("receipt binding");
}
console.log("Terminal entry ready for the envelope");
```

<!-- readme-output -->
```text
Terminal entry ready for the envelope
```
