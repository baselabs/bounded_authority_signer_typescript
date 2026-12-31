---
title: "Contributing"
category: Package policies
---

# Contributing

This guide covers documentation, qualification and release checks for contributors and maintainers
of the TypeScript signer. Read the [usage rules](usage-rules.md) for integration boundaries.

## Build and test

Prepare changes and commit named paths locally. Builds, tests and documentation generation run
in GitHub qualification on Ubuntu. A maintainer pushes the candidate to `kci/<sha>` and moves
`main` to that exact commit after the final `qualified` job passes.

CI installs the pnpm version from [package.json](package.json) through Corepack. The executable
[toolchain reader](scripts/toolchain.sh) reads the [runtime pins](.tool-versions). Setup steps use
its exact outputs and verify each installed runtime immediately after setup. CI installs
dependencies with frozen locks. The `gate` job runs the edit checks before the proof jobs.
The covering command, `pnpm quality [BASE_REF]`, runs the edit checks through the
[covering declaration], then selects proofs for changed paths. Use Python 3.11 or later
with PyYAML for the parity check.

[covering declaration]:
  https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/.github/covering.toml

| Check | What it covers |
|---|---|
| `pnpm typecheck`, `pnpm typecheck:browser`, `pnpm typecheck:web`, `pnpm lint`, `pnpm test:source` | TypeScript, lint and source contracts. |
| `pnpm build`, `pnpm test`, `pnpm test:portable` | Library build and signer behavior with both verifier backends. |
| `pnpm guard:browser`, `pnpm size` | Prohibited browser globals, CSP and bundle budgets. |
| `pnpm test:runtimes`, `pnpm test:browser` | Real Node, Deno, Bun and browser engines, backend identity, sign-then-verify and refusal batteries. |
| `pnpm test:network`, `pnpm check:currency` | Public conformance oracles, verifier registry identity and dependency currency. |
| `pnpm test:tarball`, `pnpm test:playground` | Installed candidate declarations and documentation samples, with exact recorded outputs for executable examples. |
| `pnpm docs:api`, `pnpm site --source=commit` | Generated API validation and the full playground and API site. |
| `pnpm notebooks:local` | Candidate notebook journeys in real Deno Jupyter kernels. |

The verifier checks artifacts using its independent API. The ES256 tests also verify exact RFC 7515
inputs with Node crypto. Refusal tests exercise the issuer-role check, wrong-key returns, loopback
context, atomic identity, low-S normalization and on-curve public keys. See
[Compatibility](docs/topics/compatibility.md) for consumer runtime details.

The browser jobs run Chromium, Firefox and WebKit through Playwright. WebCrypto tests use each
engine's keys and cover extractability, algorithm and pair validation, inherited options, method
replacement after load and keys from other JavaScript contexts. The non-secure-origin lane checks closed failures
when the factories lack WebCrypto or a proof lacks a default ID. The tarball tests typecheck its
installed declarations with `skipLibCheck: false`.

The site pipeline typechecks and builds the playground, scans its bundle, builds and checks the API
and then validates site version claims. The candidate job runs before any library build. Commit mode
clones HEAD locally without tags or hardlinks and checks claims against HEAD's package version.
The release mode uses the tag matching npm latest. Each API build uses that checkout's own frozen
TypeDoc installation and fails if it is missing. `release.json` records the source and commit.

## Write and check documentation

Add TypeDoc project documents under `docs/tutorials/`, `docs/how-to/` or `docs/topics/` and
register them in [typedoc.json](typedoc.json). Document public signatures and types in TSDoc.
Keep README focused on installation and a first use. Record behavior, dependency and contract
changes in [CHANGELOG.md](CHANGELOG.md).

Give executable examples a `readme-sample` marker and `readme-output` text fence. Use
`run` or `run-dom` for Node and browser samples, `file NAME.ts` or `file-dom NAME.ts`
for helpers, `types` for typechecking and `setup` for npm installation. Sample discovery
reads tracked Markdown, TSDoc and playground HTML. Use real cryptography and real services.

## Check notebooks

Keep notebooks and their [registry](docs/tutorials/notebooks/registry.json) in
`docs/tutorials/notebooks/`. The registry lists each notebook's file and title, the package
identity and the exact npm pins. Its file list matches the directory. The edit gate checks
notebook formatting with Deno, validates notebook source and checks the Python lock before
the execution job starts.

`scripts/check_notebooks.py` installs the inspected candidate tarball in local mode. Published
mode instead checks the registry package, tarball URL and SHA-512 integrity. Both modes compare
the installed package with the archive and verify that the kernel resolves `npm:` imports to
those inspected bytes.

The notebook runner uses nbclient and a fresh Deno kernel for each notebook. It compares saved
semantic output cell by cell and removes scratch state on success or failure. Keep assertions in
the cells. Persist no keys, signatures, nonces or wall-clock times.

## Publication and Pages

Maintainers qualify release commits, then dispatch the separate publication and Pages workflows
from `main`. Publication builds and inspects one archive, requires an existing npm
package and an unused release tag, then stages the archive with npm provenance. If the version is
already served, the job requires matching SHA-512 and archive bytes and checks deprecation.

The upload job waits up to ten minutes for npm to serve the inspected archive after approval.
An approval still pending ends the upload with output `publication=staged` and its SHA-512. After
approval, a maintainer can dispatch the same commit for read-back. The keyless `published-notebooks`
job runs only once the upload job confirms the exact bytes. Its commands are
`pnpm notebooks:published` and `pnpm docs:checks:published`.

A maintainer tags the published commit after read-back, then dispatches Pages, which runs
the [site pipeline](#build-and-test) in release mode and compares claims with npm latest.
Contributors leave release tags, workflow dispatches, publication and deployment to maintainers.
See [SECURITY.md](SECURITY.md#verify-a-release) for consumer archive verification.

## Contributions and reporting

Contributions are licensed under Apache-2.0, as section 5 of the license describes. Every commit
carries a Developer Certificate of Origin sign-off (`git commit -s`). See [IPR.md](IPR.md).
Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Git hooks

Install the tracked hooks with `bash scripts/install-hooks.sh`. The hooks print an inactive notice
unless a maintainer has configured the local identifier check. Contributors need no configuration.
