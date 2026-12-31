---
title: "Sign offline grants, delegation and budgets"
category: How-to
---

# Sign offline grants, delegation and budgets

Use these profiles to set offline limits, pass part of a grant to another holder, or sign a
spend or allotment statement. The accepting service owns usage counters, reservation and
the highest sequence it accepts.

| Signer | Signing key | Custody purpose |
|---|---|---|
| `signOfflineGrant` | Issuer | `offline_grant` |
| `signDelegatedGrant` | Parent holder | `delegated_grant` |
| `signBudgetAssertion` | Issuer | `budget_assertion` |
| `signBudgetWindow` | Budget attestor | `budget_window` |

## Issue and delegate an offline grant

Set `limits.value` in the currency's minor unit. `freshness` sets the maximum age of withdrawal
evidence in seconds. The child can set `offline: null` for online use or give tighter offline
limits. Set `depth: 0` when the child may produce no further links.

<!-- readme-sample: run-dom -->
```ts
import { signContentAssertion, signDelegatedGrant, signOfflineGrant } from "@bounded-authority-protocol/signer";
import { base64urlEncode, contentAssertion, delegation, offlineGrant, sha256, strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const root = await profileKey("parts-issuer", ["offline_grant", "content_assertion"]);
const tablet = await profileKey("field-tablet", ["delegated_grant"]);
const scanner = await profileKey("parts-scanner", []);
const issuer = "parts-depot";
const audience = "parts-counter";
const fields = {
  issuer, audiences: [audience], issuedAt: 10, notBefore: 11, expiresAt: 60,
  operations: [{ name: "order_part", selectors: ["all" as const] }],
};
const limits = { count: 3, currency: "USD", value: 5000, windowEnd: 55, freshness: 10 };
const parent = take(await signOfflineGrant({
  ...fields, grantId: "tablet", holderThumbprint: await tablet.handle.thumbprint(), limits,
}, root.backend));
const trusted = { keyId: root.keyId, publicKey: root.publicKey, validFrom: 0, validBefore: null };
take(offlineGrant.verifyGrant(parent.grant, trusted, { issuer, audience, evaluationTime: 20, clockSkew: 0 }));
const child = take(await signDelegatedGrant({
  ...fields, grantId: "scanner", holderThumbprint: await scanner.handle.thumbprint(),
  parentCompact: parent.grant, depth: 0, offline: { ...limits, count: 2, value: 2000, windowEnd: 50 },
}, tablet.backend));

const rootDigest = sha256(parent.grant);
const withdrawalContent = take(delegation.withdrawalContent(rootDigest, []));
const profile = "io.bounded-authority/withdrawal-list";
const withdrawn = take(await signContentAssertion({
  jti: "parts-withdrawals", iss: issuer, aud: audience, sub: utf8Str(base64urlEncode(rootDigest)),
  profile, profileDigest: sha256(strUtf8(profile)), contentDigest: take(contentAssertion.contentDigest(withdrawalContent)),
  gen: 1, prev: new Uint8Array(32), iat: 15, nbf: 15, exp: 50,
}, {
  async resolve() { return { ...await root.backend.resolve(), suite: "eddsa" }; },
  async sign(snapshot, message) {
    return root.backend.sign({ ...snapshot, purposes: ["content_assertion"] }, "content_assertion", message);
  },
}));
take(delegation.checkChain({
  grants: [parent.grant, child.grant], withdrawalContent, withdrawalAssertion: withdrawn.contentAssertion,
}, { rootKeys: [trusted], issuer, audience, maxDepth: 1, maxWithdrawalAge: 10, evaluationTime: 20, clockSkew: 0 }));
console.log("Offline grant and delegated chain verified");
```

<!-- readme-output -->
```text
Offline grant and delegated chain verified
```

The receiver checks attenuation, each signature and the issuer's withdrawal evidence.
Use `delegation.checkEnvelope` when it also has the leaf holder's request proof.

## Sign a spending ceiling and an allotment

A cumulative budget assertion binds the exact grant and gives the cap, amount spent and
sequence. A budget window allocates a fixed amount of a named unit to one audience for
one window. Use the verifier's headroom functions after verification.

<!-- readme-sample: run-dom -->
```ts
import { signBudgetAssertion, signBudgetWindow, signV2Grant } from "@bounded-authority-protocol/signer";
import { budgetAssertion, budgetWindow, sha256 } from "@bounded-authority-protocol/verifier";
import { profileKey, take } from "./profile-keys.js";

const key = await profileKey("budget-issuer", ["budget_assertion", "budget_window"], "issuer");
const holder = await profileKey("inventory-reader", []);
const issuer = "inventory";
const audience = "inventory-reader";
const { grant } = take(await signV2Grant({
  issuer, grantId: "read-inventory", audiences: [audience], issuedAt: 10, notBefore: 11, expiresAt: 60,
  holderThumbprint: await holder.handle.thumbprint(), operations: [{ name: "read_inventory", selectors: ["all"] }],
}, key.handle));
const grantDigest = sha256(grant);
const attestor = { keyId: key.keyId, publicKey: key.publicKey, validFrom: 0, validBefore: null };
const common = { iss: issuer, aud: audience, grantDigest, windowStart: 15, windowEnd: 55, iat: 16, seq: 1 };

const assertion = take(await signBudgetAssertion({ ...common, jti: "spend-1", currency: "USD", cap: 100, spent: 25 }, key.backend));
const facts = take(budgetAssertion.verify(assertion.budgetAssertion, grant, { rootKeys: [attestor], issuer, audience, minSeq: 1, now: 20 }));
const remaining = take(budgetAssertion.headroom(assertion.budgetAssertion, facts, 25));

const budget = "inventory-reads";
const unit = "requests";
const allotment = take(await signBudgetWindow({ ...common, jti: "allot-1", budget, unit, allot: 10, nbf: 17, exp: 50 }, key.backend));
const window = take(budgetWindow.verifyAttestation(allotment.budgetWindow, {
  attestor, issuer, audience, grantDigest, budget, unit, minSeq: 1, maxAge: 10, now: 20,
}));
console.log(`Spend headroom: ${remaining}. Window headroom: ${take(budgetWindow.allotmentHeadroom(window, 8))}.`);
```

<!-- readme-output -->
```text
Spend headroom: 50. Window headroom: 2.
```

To require a separate issuer-role attestation for an offline grant, assertion or window, supply
`roleAttestation` as described in [Role attestation](../topics/key-custody.md#require-an-issuer-role-attestation).
