# Working on the signer

This guide is for contributors and coding agents working on the public npm package
`@bounded-authority-protocol/signer`. Read [CONTRIBUTING.md](CONTRIBUTING.md),
[usage-rules.md](usage-rules.md) and the [signing overview](docs/topics/api-overview.md)
before changing code or documentation.

Keep signing in caller-owned custody. Import only public verifier APIs. Keep authorization,
replay and revocation state in the host. Keep private key bytes, secrets and private deployment
information out of the repository. Use real keys and services in tests.

## Build and test

Edit, inspect and commit named paths locally. Run builds, tests, TypeScript, Deno, Jupyter,
pnpm scripts and documentation generation only in GitHub qualification CI on `ubuntu-24.04`.
A maintainer pushes the candidate to `kci/<sha>` and moves `main` to that exact commit after
the final `qualified` job passes. See [Contributing](CONTRIBUTING.md#build-and-test) for the checks.

Run `pnpm quality [BASE_REF]` in the qualification environment with the exact gate toolchain
and full Git history. It runs `scripts/quality_gate.sh` first, then selects proofs from the
merge-base diff, including staged, unstaged and untracked paths. The base defaults to
`origin/main`. Stage new source and documentation files so the tracked-file checks see them.
Shared inputs select all proofs.

Preserve owner-dispatched publication and Pages triggers, environments and keys. Contributors
leave pushing, landing, publication, tags, deploys and dispatches to maintainers. Preserve the
shared toolchain reader byte for byte. Keep workflow action pins, checkout credential settings,
frozen installs and the installed-version check after each matching toolchain setup.

### CI-only qualification checks

| Job or step | Reason |
|---|---|
| `gate` checkout, tool provisioning and Node matrix outputs | Actions provides the exact candidate, full history and pinned runtimes, then passes the declared Node lanes to the verification matrix. The covering command runs the same edit checks. |
| `verify` Node matrix | Qualification builds and runs both verifier backends, the Node runtime lanes, TypeDoc and public oracle checks on every supported Node lane. Covering runs the affected proofs on the pinned default toolchain. |
| `bundle` and `bundle-size` artifact handoff | Qualification passes same-run measured minified and gzip byte counts to the limit assertion. Covering measures and checks the counts in the same checkout. |
| `runtimes`, `package`, `notebooks-local`, `supply-chain` and `dependency-currency` outside their covering slices | Qualification always runs the runtime, installed-package, Deno kernel and live registry proofs. |
| `browser` engine matrix and container pin check | Qualification runs Chromium, Firefox and WebKit from the pinned digest and checks the installed Playwright version. Covering uses the provisioned browser engines for the affected proof files. |
| `site` commit-mode site build and checks | Qualification tests the exact commit clone and its generated API identity. Covering builds and checks the changed sources in the current checkout. |
| `qualified` | Actions provides every required job result for the final verdict. |
