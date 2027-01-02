---
title: "Compatibility"
category: Topics
---

# Compatibility

This page helps signer integrators choose their runtime, verifier release and signing suite.
The signer is ESM-only. Package versions follow SemVer and wire majors follow the
[protocol's wire contract](contract-majors.md).

## Package versioning

A package major marks a breaking API change. A protocol soundness repair ships as a package
minor when it only rejects inputs a conforming producer cannot emit and preserves every
certified corpus verdict. See the [protocol governance policy](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/governance.md#soundness-repairs)
for the conditions. Select the wire major independently of the package version.

## Packages and runtimes

| Package or runtime | Supported range or qualification lane | Floor | Reason |
|---|---|---|---|
| Signer | 3.x (current npm `latest` release line) | 3.2.0 | Fixes land on the current line. See the [security floors](#security-floors) for older installations. |
| Verifier | `^3.3.0` | 3.3.0 | Supplies the producers, assemblers and verification used by the signer, including ES256 role attestation. |
| Node.js | `>=22` (ESM) | 22 | The package declares this engine floor and qualifies under both verifier backends. |
| Deno | Qualified at 2.5.6 | 2.5.6 is the tested baseline | Uses the portable verifier backend. Use a WebCrypto handle for ES256. |
| Bun | Qualified at 1.3.14 | 1.3.14 is the tested baseline | Uses the portable verifier backend. The runtime lane exercises WebCrypto and caller-owned handles. |
| Browsers and workers, caller-owned handles | Chromium, Firefox and WebKit via Playwright on Linux | No browser-version floor is declared for the package | The portable backend avoids Node APIs and runs under the CSP below. |
| Browsers and workers, Ed25519 WebCrypto handles | Secure contexts with Ed25519 WebCrypto | Chrome 137, Edge 137, Firefox 129, Safari 17 | The factory needs Ed25519 key generation, signing and public-key export. |
| Browsers and workers, ES256 WebCrypto handles | Secure contexts with P-256 WebCrypto | P-256 support for key generation, signing and public-key export | The factory uses WebCrypto ECDSA. |

The Deno and Bun baselines are qualified versions. Linux WebKit results cover that engine build.
Check Safari and other deployment engines against their own WebCrypto capabilities.
[WebCrypto compatibility data](https://github.com/mdn/browser-compat-data/blob/main/api/SubtleCrypto.json)

## Protocol coverage

The signer covers contract majors 1, 2 and 3, the local-loopback profile, content assertions and
action approvals. With Ed25519 it also signs detached files and tool-call artifacts, query
projections, HTTP responses, offline and delegated grants, budget assertions and windows,
permission answers, session proofs, enforcement acknowledgments and terminal receipt entries.
See the [signing API overview](api-overview.md) for each entry point and its guide.

## Security floors

| Affected signer versions | Floor | Reason |
|---|---|---|
| Before 0.4.0 | 0.4.0 | These npm releases are deprecated. See [GHSA-wxxg-7cx6-m8qj](https://github.com/baselabs/bounded_authority_signer_typescript/security/advisories/GHSA-wxxg-7cx6-m8qj) for small-order and noncanonical Ed25519 keys. |
| Before 2.0.0 | 2.0.0 | A grant can contain an integral selector value encoded as a float. The verifier reads it as an integer. Affected releases stay installable. Protocol [erratum 6](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/topics/project/errata.md) records the soundness repair. |
| Before 3.2.0 | 3.2.0 | The grant, report, anchor and key transition signers read their input again after the key handle answered. Code in the same process that changed the input in between could change what was signed. |

Move earlier integrations to the current line using the [upgrading guide](../how-to/upgrading.md).

## Backend selection

The verifier selects its own backend through its package import conditions. Node defaults to
`"node"` and selects `"portable"` with `--conditions=bap-portable`. Deno, Bun, browsers and
workers use `"portable"`.

<!-- readme-sample: run -->
```ts
import { BACKEND_ID } from "@bounded-authority-protocol/verifier";

// "node" or "portable": which verifier backend this build resolved. Signing behaves the same in both.
if (BACKEND_ID !== "node" && BACKEND_ID !== "portable") throw new Error("unknown backend");
console.log("verifier backend recognized");
```

<!-- readme-output -->
```text
verifier backend recognized
```

## Runtime details

Deno's Node compatibility layer returns DER for P-256 even when the caller asks for
`ieee-p1363`. Use the [WebCrypto factories](../how-to/webcrypto.md) on Deno, Bun and the web.
The `node:crypto` handle in the [tutorial](../tutorials/getting-started.md) is for Node.js.

The package runs under `default-src 'none'; script-src 'self'; connect-src 'self'` with no
`'unsafe-eval'`. The default `proofId` uses `crypto.randomUUID()`, available in browser secure
contexts such as HTTPS or localhost. Pass `proofId` explicitly on plain HTTP to avoid
`producer_error`. See [integration security](security.md) for the browser trust boundary.

On the qualified Linux WebKit 27.2 build, Ed25519 key generation returned `OperationError` in 19
of 2,000 attempts, compared with zero for P-256. The [WebCrypto guide](../how-to/webcrypto.md)
shows how to retry key generation. Node 24 emits a deprecation warning when
`KeyObject.from(key).export()` exports a non-extractable private key.
