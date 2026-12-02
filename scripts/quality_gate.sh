#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
base=$(git merge-base HEAD "${1:-${QUALITY_BASE:-origin/main}}")

run() {
  printf '\n$' >&2
  printf ' %q' "$@" >&2
  printf '\n' >&2
  "$@"
}

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git ls-files --others --exclude-standard -z > "$scratch/untracked"
{
  git diff --name-only --no-renames -z "$base" HEAD --
  git diff --name-only --no-renames -z --cached --
  git diff --name-only --no-renames -z --
  cat "$scratch/untracked"
} > "$scratch/edited"
while IFS= read -r -d '' path; do
  case "${path##*/}" in
    .env|.env.*) echo 'The candidate edits an environment file.' >&2; exit 1 ;;
  esac
done < "$scratch/edited"

run git diff --check "$base" --
run scripts/toolchain.sh --self-test
pins=$(scripts/toolchain.sh)
declare -A tool=()
while IFS='=' read -r name value; do
  tool[$name]=$value
done <<< "$pins"
run scripts/toolchain.sh --installed "nodejs=${tool[nodejs]}" "deno=${tool[deno]}" \
  "python=${tool[python]}" "uv=${tool[uv]}"
manager=$(node -p 'require("./package.json").packageManager')
version=$(pnpm --version)
test "$manager" = "pnpm@$version"

notebooks=docs/tutorials/notebooks
cp -R "$notebooks" "$scratch/notebooks"
# Deno 2.5.6 fmt --check misreports notebooks on a cold cache.
find "$scratch/notebooks" -type f -name '*.ipynb' -print0 > "$scratch/notebooks.list"
mapfile -d '' -t notebook_files < "$scratch/notebooks.list"
test "${#notebook_files[@]}" -gt 0
run deno fmt "${notebook_files[@]}"
run diff -qr "$notebooks" "$scratch/notebooks"
run uv lock --check
run pnpm install --frozen-lockfile --lockfile-only --ignore-scripts

install_tool() {
  local name=$1 url=$2 checksum=$3
  run curl -fsSLo "$scratch/$name.tar.gz" "$url"
  printf '%s  %s\n' "$checksum" "$scratch/$name.tar.gz" | sha256sum --check
  run tar -xzf "$scratch/$name.tar.gz" -C "$scratch" "$name"
}

install_tool actionlint \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
  8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
run "$scratch/actionlint"

install_tool gitleaks \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
scan=("$scratch/gitleaks" --config "$root/.gitleaks.toml" --redact=100 --no-banner)
run "${scan[@]}" git --log-opts "$base..HEAD" .
run "${scan[@]}" git --staged .
run "${scan[@]}" git --pre-commit .
if [[ -s "$scratch/untracked" ]]; then
  mkdir "$scratch/new-files"
  while IFS= read -r -d '' path; do
    if [[ -f "$path" && ! -L "$path" ]]; then
      cp --parents -- "$path" "$scratch/new-files"
    fi
  done < "$scratch/untracked"
  (
    cd "$scratch/new-files"
    run "${scan[@]}" dir .
  )
fi

run pnpm install --frozen-lockfile
run pnpm lint
run pnpm test:source
run pnpm dlx knip@5.80.2 --include dependencies --no-progress
run pnpm typecheck
run pnpm typecheck:browser
run pnpm typecheck:web
run uv sync --frozen
run pnpm notebooks:source
run python3 scripts/test_private_identifier_guard.py
