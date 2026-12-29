#!/usr/bin/env bats

setup() {
  unset GITHUB_ACTIONS
  repo_root="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  script="$repo_root/scripts/check-engine-versions.sh"
  cd "$BATS_TEST_TMPDIR"
  mkdir -p event-types/example jobs/example scenarios/example pools
  echo 'type: event-type' > event-types/example/v1.yaml
  echo 'type: job' > jobs/example/a.yaml
  set_min 0.12.0
  git init -q
  commit
}

commit() {
  git add -A
  git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm x
}
set_min() { printf '{"min_cli_version":"%s"}\n' "$1" > library.json; }
declare_version() { echo "min_engine_version: $2" >> "$1"; }

@test "passes when no file declares a version" {
  run "$script" HEAD
  [ "$status" -eq 0 ]
  [[ "$output" == *"0 files declare"* ]]
}

@test "passes when declared versions are at or below min_cli_version" {
  set_min 0.12.10
  declare_version jobs/example/a.yaml 0.12.10
  declare_version event-types/example/v1.yaml '"0.12.9"'
  run "$script" HEAD
  [ "$status" -eq 0 ]
  [[ "$output" == *"2 files declare"* ]]
}

@test "fails when a file needs more than min_cli_version" {
  set_min 0.12.9
  declare_version jobs/example/a.yaml 0.12.10
  run "$script"
  [ "$status" -eq 1 ]
  [[ "$output" == *"jobs/example/a.yaml (min_engine_version 0.12.10 is above min_cli_version 0.12.9"* ]]
}

@test "fails when a declared version predates the field" {
  declare_version jobs/example/a.yaml 0.11.13
  run "$script"
  [ "$status" -eq 1 ]
  [[ "$output" == *"0.11.13 is below 0.12.0"* ]]
}

@test "fails on a malformed declared version" {
  for version in 0.12 v0.12.0 0.12.0-rc1 '""' ''; do
    echo 'type: job' > jobs/example/a.yaml
    declare_version jobs/example/a.yaml "$version"
    run "$script"
    [ "$status" -eq 1 ]
    [[ "$output" == *"is not MAJOR.MINOR.PATCH"* ]]
  done
}

@test "fails on a missing or malformed min_cli_version" {
  set_min latest
  run "$script"
  [ "$status" -eq 1 ]
  echo '{}' > library.json
  run "$script"
  [ "$status" -eq 1 ]
}

@test "fails when a raise is not declared by any file" {
  set_min 0.12.1
  run "$script" HEAD
  [ "$status" -eq 1 ]
  [[ "$output" == *"raised from 0.12.0 to 0.12.1"*"not set"* ]]
}

@test "fails when a raise goes past the highest declared version" {
  set_min 0.13.0
  declare_version jobs/example/a.yaml 0.12.1
  run "$script" HEAD
  [ "$status" -eq 1 ]
  [[ "$output" == *"highest min_engine_version in a content file is 0.12.1"* ]]
}

@test "does not judge a raise without a base commit" {
  set_min 0.12.1
  run "$script"
  [ "$status" -eq 0 ]
}

@test "fails when the base commit cannot be read" {
  run "$script" no-such-commit
  [ "$status" -ne 0 ]
}

@test "ignores the name in comments, nested fields and other directories" {
  echo '# min_engine_version: 9.9.9' >> jobs/example/a.yaml
  printf 'schema:\n  min_engine_version: 9.9.9\n' >> event-types/example/v1.yaml
  mkdir -p scripts/tests/fixtures
  declare_version scripts/tests/fixtures/a.yaml 9.9.9
  run "$script"
  [ "$status" -eq 0 ]
  [[ "$output" == *"0 files declare"* ]]
}

@test "fails when a file that names the field is not valid YAML" {
  printf 'type: [job\nmin_engine_version: 0.12.0\n' > jobs/example/a.yaml
  run "$script"
  [ "$status" -eq 1 ]
  [[ "$output" == *"jobs/example/a.yaml (cannot be read as YAML)"* ]]
}

@test "annotates the file in CI" {
  declare_version jobs/example/a.yaml 0.13.0
  GITHUB_ACTIONS=true run "$script"
  [ "$status" -eq 1 ]
  [[ "$output" == *"::error file=jobs/example/a.yaml::"* ]]
}
