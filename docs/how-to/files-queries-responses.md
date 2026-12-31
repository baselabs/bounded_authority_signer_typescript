---
title: "Sign files, queries and responses"
category: How-to
---

# Sign files, queries and responses

Use this guide to bind file bytes, a schema-resolved query, or an HTTP response to its original
request. These profiles use Ed25519. The receiver supplies its own trusted key and request
context when it verifies the result.

| Artifact | Signer | Custody purpose | Receiver check |
|---|---|---|---|
| File or tool-call artifact | `signDetachedArtifact` | `artifact_proof` | `detachedArtifact.checkEnvelope` |
| Query projection | `signQueryProjection` | `artifact_proof` | `detachedArtifact.checkEnvelope` with arguments from `queryProjection.decode` |
| HTTP response | `signSignedResponse` | `signed_response` | `signedResponse.verifyResponse` |

## Bind a file and a query

Hash the exact bytes you transfer. For tool calls, use the verifier's `toolCallArtifact` namespace
to prepare the artifact your tool and receiver expect. For a query, supply the normalized query
after schema resolution. The signer returns the canonical artifact along with the proof.

<!-- readme-sample: run-dom -->
```ts
import { signDetachedArtifact, signQueryProjection, signV2Grant } from "@bounded-authority-protocol/signer";
import { detachedArtifact, queryProjection, strUtf8 } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const root = await profileKey("issuer", [], "issuer");
const holder = await profileKey("holder", ["artifact_proof"]);
const issuer = "catalogue-issuer";
const audience = "catalogue";
const { grant } = take(await signV2Grant({
  issuer, grantId: "catalogue-read", audiences: [audience],
  issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: await holder.handle.thumbprint(),
  operations: [{ name: "read_file", selectors: ["all"] }, { name: "list_records", selectors: ["all"] }],
}, root.handle));

const invocationId = "123e4567-e89b-42d3-a456-426614174001";
const expected = {
  trustedIssuer: { keyId: root.keyId, publicKey: root.publicKey }, issuer, audience,
  evaluationTime: 20, clockSkew: 0, proofMaxAge: 10, nonce: { kind: "not_required" as const },
};
const artifactDigest = take(detachedArtifact.artifactDigest(strUtf8("exact file bytes")));
const artifactFormat = "text/plain";
const castArguments = { t: "null" as const };
const file = take(await signDetachedArtifact({
  grantCompact: grant, invocationId, operation: "read_file", castArguments, artifactFormat, artifactDigest,
}, holder.backend, { issuedAt: 20, proofId: "file-1" }));
take(detachedArtifact.checkEnvelope(file.grant, file.proof, {
  ...expected, invocationId, operation: "read_file", castArguments, artifactFormat, artifactDigest,
}));

const queryId = "123e4567-e89b-42d3-a456-426614174002";
const query = take(await signQueryProjection({
  grantCompact: grant, invocationId: queryId, operation: "list_records",
  query: { resource: "records", field: "list", arguments: [], filter: ["true"], selections: [["name"]], sort: [], page: {} },
}, holder.backend, { issuedAt: 20, proofId: "query-1" }));
take(detachedArtifact.checkEnvelope(query.grant, query.proof, {
  ...expected, invocationId: queryId, operation: "list_records", artifactFormat: "io.bounded-authority/query-projection",
  artifactDigest: take(detachedArtifact.artifactDigest(query.artifact)),
  castArguments: take(queryProjection.decode(query.artifact)),
}));
console.log("File and query bindings verified");
```

<!-- readme-output -->
```text
File and query bindings verified
```

Detached proofs can also bind an offline grant. When the artifact is a consumption record, call
`detachedArtifact.consumptionRecord.check` with the independent journal entry. The ordinary
detached check and query projection require a standard major-2 grant.

## Sign an HTTP response

Use the exact response body before content coding. Supply the request and context digests
independently at the receiver, along with the expected status and responder public key.

<!-- readme-sample: run-dom -->
```ts
import { signSignedResponse } from "@bounded-authority-protocol/signer";
import { sha256, signedResponse, strUtf8 } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const key = await profileKey("response", ["signed_response"]);
const content = strUtf8("catalogue revision 4");
const requestDigest = sha256(strUtf8("request record"));
const contextDigest = sha256(strUtf8("catalogue context"));
const result = take(await signSignedResponse({
  iss: "catalogue", aud: "reader", iat: 20, status: 200, content, requestDigest, contextDigest,
  provenance: ["source=catalogue"],
}, key.backend));
take(signedResponse.verifyResponse(result.signedResponse, {
  responder: { keyId: key.keyId, publicKey: key.publicKey, validFrom: 10, validBefore: 60 },
  issuer: "catalogue", audience: "reader", status: 200, content, requestDigest, contextDigest,
}));
console.log("Exact response verified");
```

<!-- readme-output -->
```text
Exact response verified
```
