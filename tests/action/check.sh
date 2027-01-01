#!/usr/bin/env bash
# Checks the action's script refuses bad inputs. Runs on a GitHub runner,
# after the action created tfrun.
set -euo pipefail
script=$(cd "$(dirname "$0")/../../scripts" && pwd)/action-apply.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_OUTPUT=$tmp/out GITHUB_ENV=$tmp/env
refused() { # refused TEXT VAR=VALUE... -- STEP
  local want=$1 env=(); shift
  while [ "$1" != -- ]; do env+=("$1"); shift; done
  if env "${env[@]}" "$script" "$2" > "$tmp/log" 2>&1; then
    echo "not refused: ${env[*]}"; cat "$tmp/log"; exit 1
  fi
  grep -qF -- "$want" "$tmp/log" || { echo "wrong message for ${env[*]}:"; cat "$tmp/log"; exit 1; }
}
refused "outside the repository" INPUT_DIRECTORY=../.. -- settings
refused "doesn't exist" INPUT_DIRECTORY=nope -- settings
refused "outside the repository" INPUT_DIRECTORY=tests/action/stack INPUT_CONFIG=../../../../../etc/passwd -- settings
refused "set the region" INPUT_DIRECTORY=tests/action/modules/queue AWS_REGION= -- settings
refused "apply must be true or false" INPUT_APPLY=yes -- plan
refused "tool must be" INPUT_APPLY=false INPUT_TOOL=/bin/sh -- plan
echo "ok"
