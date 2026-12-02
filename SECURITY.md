---
title: "Security policy"
category: Package policies
---

# Security policy

This policy explains how to report a vulnerability in the TypeScript signer and verify a released
npm archive. See [Compatibility](docs/topics/compatibility.md) for supported releases and fixes.

## Reporting a vulnerability

Report vulnerabilities through this repository's **Security** tab. Choose
[Report a vulnerability](https://github.com/baselabs/bounded_authority_signer_typescript/security/advisories/new).
Use that private channel for details of an unfixed issue. Keep keys, credentials and production
data out of the report.

Name the affected version or commit, the property that breaks, and the outcome you expect. Include
a minimal reproduction with generated keys if you can. A signer that emits an artifact despite a
wrong-key signature or includes nonce values in an error is in scope. Report a flaw in a custom
key handle or its custodian to the provider responsible for it.

Report dependency issues through the [verifier security policy](https://github.com/baselabs/bounded_authority_protocol_typescript/security/advisories/new)
or the [protocol security policy](https://github.com/baselabs/bounded_authority_protocol/security/advisories/new).
We coordinate fixes and disclosure through the private advisory.

## Verify a release

Verify npm registry provenance for the installed package with `npm audit signatures`. Download
`package.tgz` and `SHA256SUMS` from the matching
[GitHub release](https://github.com/baselabs/bounded_authority_signer_typescript/releases),
then run `sha256sum --check SHA256SUMS` in the download directory. The release archive matches
the bytes read back from npm. Find the tag naming and provenance history in the [changelog](CHANGELOG.md).
