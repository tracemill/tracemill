#!/usr/bin/env bash
# Check min_cli_version in library.json against the min_engine_version values
# declared in content files. With a base commit, also check that a raise of
# min_cli_version since that commit is declared by a file.
#
# Usage: scripts/check-engine-versions.sh [base-commit]

set -euo pipefail

if [[ ! -f library.json ]]; then
  echo "error: must be run from the library root (library.json not found in $PWD)" >&2
  exit 2
fi
for dep in jq yq; do
  command -v "$dep" >/dev/null 2>&1 || { echo "error: $dep is required but not found in PATH" >&2; exit 127; }
done
base="${1:-}"

# Engines before this release reject a file that carries min_engine_version.
field_since=0.12.0

failures=0
fail() {
  failures=$((failures + 1))
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::error file=$1::$2"
  else
    echo "FAIL: $1 ($2)" >&2
  fi
}
is_version() { [[ "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; }
older() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

min="$(jq -r '.min_cli_version // ""' library.json)"
if ! is_version "$min"; then
  fail library.json "min_cli_version '$min' is not MAJOR.MINOR.PATCH"
  exit 1
fi

dirs=()
for dir in event-types scenarios pools jobs; do
  [[ -d "$dir" ]] && dirs+=("$dir")
done
if [[ ${#dirs[@]} -eq 0 ]]; then
  echo "error: no content directories found in $PWD" >&2
  exit 2
fi

highest=""
declared=0
while IFS= read -r file; do
  if ! has="$(yq 'has("min_engine_version")' "$file")"; then
    fail "$file" "cannot be read as YAML"
    continue
  fi
  [[ "$has" == "true" ]] || continue
  declared=$((declared + 1))
  version="$(yq -r '.min_engine_version' "$file")"
  if ! is_version "$version"; then
    fail "$file" "min_engine_version '$version' is not MAJOR.MINOR.PATCH"
    continue
  fi
  if older "$version" "$field_since"; then
    fail "$file" "min_engine_version $version is below $field_since, the first engine that accepts the field"
  fi
  if older "$min" "$version"; then
    fail "$file" "min_engine_version $version is above min_cli_version $min in library.json"
  fi
  if [[ -z "$highest" ]] || older "$highest" "$version"; then
    highest="$version"
  fi
done < <(grep -rl --include='*.yaml' min_engine_version "${dirs[@]}" | LC_ALL=C sort)

if [[ -n "$base" ]]; then
  base_min="$(git show "$base:library.json" | jq -r '.min_cli_version // ""')"
  if ! is_version "$base_min"; then
    echo "error: min_cli_version '$base_min' at $base is not MAJOR.MINOR.PATCH" >&2
    exit 2
  fi
  if older "$base_min" "$min" && [[ "$min" != "$highest" ]]; then
    fail library.json "min_cli_version was raised from $base_min to $min, but the highest min_engine_version in a content file is ${highest:-not set}; declare it in the file that needs the newer engine"
  fi
fi

echo "min_cli_version $min, $declared files declare min_engine_version, $failures errors"
[[ "$failures" -eq 0 ]]
