#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )); then
  echo 'usage: pnpm quality [BASE_REF]' >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"
ref=${1:-origin/main}
export QUALITY_BASE="$ref"
python3 scripts/covering_parity.py gate
base=$(git merge-base HEAD "$ref")
changed=$(mktemp)
trap 'rm -f -- "$changed"' EXIT
git diff --name-only --no-renames -z "$base" -- > "$changed"
git ls-files --others --exclude-standard -z >> "$changed"

declare -A proofs=()
tests=()
all_proofs() {
  for proof in unit bundle runtimes package browser playground notebooks docs network registry; do
    proofs[$proof]=1
  done
}

while IFS= read -r -d '' path; do
  case "$path" in
    docs/tutorials/notebooks/*|scripts/check_notebooks.py)
      proofs[notebooks]=1
      proofs[package]=1
      proofs[docs]=1
      ;;
    test/*.source.ts|scripts/{private_identifier_guard,test_private_identifier_guard}.py|.gitleaks.toml|knip.json)
      ;;
    test/*.test.ts)
      if [[ -f "$path" ]]; then
        tests+=("$path")
      else
        proofs[unit]=1
      fi
      ;;
    test/*.network.ts)
      proofs[network]=1
      ;;
    test/{reader,tarball}.ts)
      proofs[package]=1
      ;;
    test/{runtimes,lanes/runtime}.ts)
      proofs[runtimes]=1
      ;;
    browser/*|test/browser.ts)
      proofs[browser]=1
      ;;
    test/{playground,sample-runner}.ts|tools/documentation.*|web/*)
      proofs[package]=1
      proofs[playground]=1
      proofs[docs]=1
      ;;
    test/bundle-size.ts|tools/{bundle-size.mjs,bundle-size-limits.json})
      proofs[bundle]=1
      ;;
    tools/check-currency.mjs)
      proofs[registry]=1
      ;;
    docs/*|README.md|usage-rules.md|CHANGELOG.md|CONTRIBUTING.md|IPR.md|SECURITY.md)
      proofs[package]=1
      proofs[playground]=1
      proofs[docs]=1
      ;;
    *)
      # Shared sources, fixtures, workflows and build inputs can affect every proof.
      all_proofs
      ;;
  esac
done < "$changed"

if [[ ${proofs[unit]:-} ]]; then
  pnpm test:files test/*.test.ts
  pnpm test:files:portable test/*.test.ts
elif (( ${#tests[@]} > 0 )); then
  pnpm test:files "${tests[@]}"
  pnpm test:files:portable "${tests[@]}"
fi
if [[ ${proofs[bundle]:-} ]]; then
  pnpm size
  pnpm guard:browser
fi
if [[ ${proofs[runtimes]:-} ]]; then
  pnpm test:runtimes
fi
if [[ ${proofs[package]:-} ]]; then
  pnpm test:tarball
fi
if [[ ${proofs[playground]:-} || ${proofs[docs]:-} ]]; then
  pnpm build:site
fi
if [[ ${proofs[playground]:-} ]]; then
  pnpm build
fi
if [[ ${proofs[browser]:-} && ${proofs[playground]:-} ]]; then
  pnpm test:browser:qualification
elif [[ ${proofs[browser]:-} ]]; then
  pnpm test:browser
elif [[ ${proofs[playground]:-} ]]; then
  pnpm test:playground
fi
if [[ ${proofs[notebooks]:-} ]]; then
  pnpm notebooks:local
fi
if [[ ${proofs[docs]:-} ]]; then
  pnpm guard:site
  pnpm docs:api
fi
if [[ ${proofs[network]:-} ]]; then
  pnpm test:network
fi
if [[ ${proofs[registry]:-} ]]; then
  pnpm audit --audit-level=high
  npm audit signatures
  pnpm check:currency
fi
