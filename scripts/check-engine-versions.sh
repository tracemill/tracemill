#!/usr/bin/env bash
# Usage: scripts/check-engine-versions.sh [base-commit]
# With a base commit, a raise of min_cli_version since it must be declared by a file.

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
# Prints a JSON value back if it is a version. jq checks it because $(...) would
# strip a trailing newline that the engine rejects.
as_version='def as_version: if type == "string" and test("\\A(0|[1-9][0-9]*)([.](0|[1-9][0-9]*)){2}\\z") then . else "" end;'
older() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }

min="$(jq -r "$as_version .min_cli_version | as_version" library.json)"
if [[ -z "$min" ]]; then
  fail library.json "min_cli_version $(jq -c .min_cli_version library.json) is not MAJOR.MINOR.PATCH"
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

# Only the first document counts, as in the engine.
if ! found="$(find "${dirs[@]}" ! -type d \( -name '*.yaml' -o -name '*.yml' \) -print0 | xargs -0 yq -N -r \
  'select(document_index == 0 and has("min_engine_version")) | [filename, .min_engine_version] | @json')"; then
  echo "error: could not read every content file" >&2
  exit 1
fi
rows="$(jq -r "$as_version select(length == 2) | [.[0], (.[1] | as_version), (.[1] | tojson)] | join(\"|\")" <<< "$found")"

highest=""
declared=0
while IFS='|' read -r file version raw; do
  [[ -n "$file" ]] || continue
  declared=$((declared + 1))
  if [[ -z "$version" ]]; then
    fail "$file" "min_engine_version $raw is not MAJOR.MINOR.PATCH"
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
done <<< "$rows"

if [[ -n "$base" ]]; then
  base_min="$(git show "$base:library.json" | jq -r "$as_version .min_cli_version | as_version")"
  if [[ -z "$base_min" ]]; then
    echo "error: min_cli_version at $base is not MAJOR.MINOR.PATCH" >&2
    exit 2
  fi
  if older "$base_min" "$min" && [[ "$min" != "$highest" ]]; then
    fail library.json "min_cli_version was raised from $base_min to $min, but the highest min_engine_version in a content file is ${highest:-not set}; declare it in the file that needs the newer engine"
  fi
fi

echo "min_cli_version $min, $declared files declare min_engine_version, $failures errors"
[[ "$failures" -eq 0 ]]
