# Bounded Authority Protocol™ TypeScript signer

[![CI](https://github.com/baselabs/bounded_authority_signer_typescript/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/bounded_authority_signer_typescript/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@bounded-authority-protocol/signer)](https://www.npmjs.com/package/@bounded-authority-protocol/signer)
[![API docs](https://img.shields.io/badge/TypeDoc-API-blue)](https://baselabs.github.io/bounded_authority_signer_typescript/api/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/LICENSE)

`@bounded-authority-protocol/signer` is the TypeScript signing library for developers who issue
bounded grants or attach request proofs to calls from agents, apps or services. It signs grants,
proofs, chain anchors, key transitions and the [signing profiles](docs/topics/api-overview.md#ed25519-profiles) through
caller-owned custody.

## Why use the signer with the agents you already run

Keep your existing prompts, tools and transport. Give the signer a handle to your key store and
pass the signed artifact to a receiver that verifies it independently.

| Concern | Signing in agent code | With the signer |
|---|---|---|
| Key access | The application chooses how its code reaches the signing key. | The handle calls your KMS, HSM or WebCrypto key. Private key bytes stay in custody. |
| Request binding | The integration defines which bytes its signature covers. | A proof commits to the grant, HTTP method, target URI, invocation ID, operation and typed arguments. |
| Rotation | The integration checks whether a custodian still signs with the expected key. | The signer checks the returned signature against the public key it used to compose the artifact. |

An agent has a grant to read files in one repository. It signs a proof for a request in a
different repository. The receiving service checks the exact request and the grant's selector,
then refuses the call because the requested repository falls outside the grant.

If your integration already produces these protocol bytes and checks custody signatures, the
signer adds little. The receiver uses the
[verifier](https://www.npmjs.com/package/@bounded-authority-protocol/verifier) and owns trusted-key
selection, replay protection, revocation and the decision to act.

## Install

<!-- readme-sample: setup -->
```bash
npm install @bounded-authority-protocol/signer@3.1.0 @bounded-authority-protocol/verifier@3.1.0
```

## Sign one grant

Run this in an ESM TypeScript project. The example generates throwaway Ed25519 keys and signs a
grant for one read operation. Use the [tutorial setup](docs/tutorials/getting-started.md#quickstart)
if you need a project to run it in.

<!-- readme-sample: run -->
```ts
import { webcrypto } from "node:crypto";
import { ed25519KeyHandle, signGrant } from "@bounded-authority-protocol/signer";
import { strUtf8 } from "@bounded-authority-protocol/verifier";

async function newKey(): Promise<webcrypto.CryptoKeyPair> {
  return await webcrypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]) as webcrypto.CryptoKeyPair;
}
const issuer = await ed25519KeyHandle(await newKey(), { keyId: "issuer-1", role: "issuer" });
const holder = await ed25519KeyHandle(await newKey());
if (!issuer.ok || !holder.ok) throw new Error("Could not create signing handles");

const result = await signGrant({
  issuer: "https://issuer.example",
  grantId: "urn:example:grant:read",
  audiences: ["https://code.example"],
  issuedAt: 1_767_225_600,
  notBefore: 1_767_225_600,
  expiresAt: 1_767_229_200,
  holderThumbprint: await holder.value.thumbprint(),
  operations: [{
    name: "read_file",
    selectors: [{ kind: "equals", path: ["repository"], value: { t: "string", v: strUtf8("example/website") } }],
  }],
}, issuer.value);

if (!result.ok) throw new Error(result.error);
console.log("Signed a grant for read_file");
```

<!-- readme-output -->
```text
Signed a grant for read_file
```

## Documentation

- Tutorials. [Sign and verify your first request](docs/tutorials/getting-started.md),
  run a [Deno notebook](docs/tutorials/notebooks.md) or try the
  [envelope playground](https://baselabs.github.io/bounded_authority_signer_typescript/).
- Topics. [Signing and trust boundaries](docs/topics/concepts.md),
  [contract majors](docs/topics/contract-majors.md) and [key custody](docs/topics/key-custody.md).
- How-to. [Use WebCrypto](docs/how-to/webcrypto.md), [connect a KMS or HSM](docs/how-to/remote-custody.md),
  [sign files and queries](docs/how-to/files-queries-responses.md), [delegate offline grants](docs/how-to/offline-delegation.md),
  [sign agent sessions](docs/how-to/agent-sessions.md) or [upgrade](docs/how-to/upgrading.md).
- Reference. [TypeScript API](https://baselabs.github.io/bounded_authority_signer_typescript/api/),
  [signing errors](docs/how-to/errors.md) and [usage rules](usage-rules.md).

See [Compatibility](docs/topics/compatibility.md) for supported runtimes, package ranges and security floors.

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See [LICENSE](LICENSE), [NOTICE](NOTICE)
and [IPR.md](IPR.md) for contributions and use of the name.
