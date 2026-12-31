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
and full Git history. It runs `python3 scripts/covering_parity.py gate` first, then selects
proofs from the merge-base diff, including staged, unstaged and untracked paths. The base
defaults to `origin/main`. Stage new source and documentation files so the tracked-file checks see them.
Shared inputs select all proofs.

Preserve maintainer-dispatched publication and Pages triggers, environments and keys. Contributors
leave pushing, landing, publication, tags, deploys and dispatches to maintainers. Preserve the
shared toolchain reader byte for byte. Keep workflow action pins, checkout credential settings,
frozen installs and the installed-version check after each matching toolchain setup.

The [covering declaration](.github/covering.toml) lists the shared checks and CI-only gate steps.
