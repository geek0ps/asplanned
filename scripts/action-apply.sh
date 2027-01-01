#!/usr/bin/env bash
# The steps of the GitHub Action geek0ps/asplanned/apply (apply/action.yml):
# init and plan as the user tfrun with the plan role's credentials, then
# `asplanned apply`.
#
# Inputs arrive in environment variables, never in the script text, so a
# value can't add commands. Terraform and its providers only ever run as
# tfrun, in a copy of the repository: tfrun can't read this job's
# environment (the OIDC token request variables) or the workspace.
#
# Usage: action-apply.sh install|settings|plan|apply|cleanup
set -euo pipefail
# Set by apply/action.yml for the steps that use them.
: "${REGION:=}" "${CONFIG:=}" "${TOOL:=}" "${DIRECTORY:=}"
set -f # inputs are split on spaces below, without expanding * or ?
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
user=tfrun
bindir=/usr/local/lib/asplanned/bin
plan=asplanned.tfplan
die() { echo "::error::asplanned: $*" >&2; exit 1; }
out() { # out NAME VALUE: a step output, on one line
  case "$2" in *$'\n'*) die "$1 has more than one line" ;; esac
  printf '%s=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
}

install_() {
  local v=${VERSION:-}
  if [ "$v" = installed ]; then # for asplanned's own tests
    command -v asplanned >/dev/null || die "version is installed, but asplanned isn't on PATH"
    return
  fi
  if [ -z "$v" ]; then
    v=latest
    if [[ "${ACTION_REF:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then v=$ACTION_REF; fi
  fi
  "$here/install.sh" "$v" "$RUNNER_TEMP/asplanned-bin"
  echo "$RUNNER_TEMP/asplanned-bin" >> "$GITHUB_PATH"
}

# inside PATH WHAT: PATH resolved, if it is in the workspace.
inside() {
  local p root
  root=$(realpath "$GITHUB_WORKSPACE")
  p=$(realpath -e -- "$root/$1") || die "$2 $1 doesn't exist in the repository"
  case "$p/" in "$root/"*) ;; *) die "$2 $1 is outside the repository" ;; esac
  printf '%s' "$p"
}

settings() {
  local dir config region work root
  root=$(realpath "$GITHUB_WORKSPACE")
  dir=$(inside "${INPUT_DIRECTORY:-.}" directory)
  [ -d "$dir" ] || die "directory ${INPUT_DIRECTORY} isn't a directory"
  # The settings come from the workspace, which tfrun can't change, not from
  # the copy that init and plan run in.
  config=""
  if [ -n "${INPUT_CONFIG:-}" ]; then
    config=$(inside "$INPUT_CONFIG" config)
  elif [ -e "$dir/asplanned.toml" ]; then
    config=$dir/asplanned.toml
  fi
  region=${INPUT_REGION:-}
  if [ -z "$region" ] && [ -n "$config" ]; then
    region=$(sed -nE 's/^[[:space:]]*region[[:space:]]*=[[:space:]]*"([a-z0-9-]+)".*/\1/p' "$config" | head -n 1)
  fi
  region=${region:-${AWS_REGION:-}}
  [[ "$region" =~ ^[a-z0-9-]+$ ]] || die "set the region input, or region in asplanned.toml"

  # A copy of the whole repository, so ../modules works. .git is left out:
  # actions/checkout can keep the job's token there. So are the credential
  # files google-github-actions/auth writes to the workspace.
  work=$(mktemp -d /tmp/asplanned-work.XXXXXX)
  out work "$work"
  tar -C "$root" --exclude=.git --exclude='gha-creds-*.json' -cf - . | tar -C "$work" -xf -
  # tfrun owns it; this user can read it; no one else can.
  sudo chown -hR "$user:$(id -gn)" "$work"
  sudo chmod -R u+rwX,g+rX,o-rwx "$work"
  out directory "$work${dir#"$root"}"
  out config "$config"
  out region "$region"
}

# install_tool puts a copy of Terraform or OpenTofu where tfrun can run it:
# setup actions put it under the runner's home, which is closed to tfrun.
# They also put a wrapper script in front of it, which is skipped.
install_tool() {
  local tool=${INPUT_TOOL:-} bin real
  case "$tool" in
    terraform|tofu) ;;
    "")
      if command -v terraform >/dev/null && command -v tofu >/dev/null; then
        die "both terraform and tofu are installed; set the tool input"
      fi
      if command -v tofu >/dev/null; then tool=tofu; else tool=terraform; fi ;;
    *) die "tool must be terraform or tofu" ;;
  esac
  bin=$(command -v "$tool") || die "$tool isn't installed. Add hashicorp/setup-terraform or opentofu/setup-opentofu before this step"
  bin=$(realpath "$bin")
  real=$(dirname "$bin")/$tool-bin
  if [ -x "$real" ]; then bin=$(realpath "$real"); fi
  if [ "$(head -c 2 "$bin" | tr -d '\0')" = '#!' ]; then
    die "$bin is a script, not the $tool program. Use hashicorp/setup-terraform or opentofu/setup-opentofu"
  fi
  sudo install -D -o root -g root -m 755 "$bin" "$bindir/$tool"
  printf '%s' "$tool"
}

# pass_names: the variables Terraform gets for init and plan. TF_ variables
# that hold credentials are passed only if pass-env names them, as asplanned
# does for the apply.
pass_names() {
  local v
  for v in $(compgen -e); do
    case "$v" in
      TF_TOKEN_*|TF_HTTP_USERNAME|TF_HTTP_PASSWORD) ;;
      TF_*|AWS_REGION|AWS_DEFAULT_REGION|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN) echo "$v" ;;
      HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy|SSL_CERT_FILE|SSL_CERT_DIR|LANG|LC_ALL|TZ) echo "$v" ;;
    esac
  done
  if [ -n "${INPUT_PASS_ENV:-}" ]; then
    [[ "$INPUT_PASS_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*(,[A-Za-z_][A-Za-z0-9_]*)*$ ]] || die "pass-env must be variable names separated by commas"
    case ",$INPUT_PASS_ENV," in *,ACTIONS_*|*,PLAN_*) die "pass-env can't pass the job's own credentials" ;; esac
    tr ',' '\n' <<< "$INPUT_PASS_ENV"
  fi
}

# as_user CMD...: run as tfrun with a fresh home and only pass_names.
as_user() {
  local home keep rc=0
  # Callers use || on this function, which turns off -e inside it.
  home=$(sudo -n -u "$user" mktemp -d /tmp/asplanned-home.XXXXXX) || die "can't make a home directory for $user"
  keep=$(pass_names | sort -u | paste -sd, -) || die "can't list the variables for Terraform"
  sudo -n -u "$user" --preserve-env="$keep" -- /usr/bin/env \
    -u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME -u XDG_RUNTIME_DIR \
    HOME="$home" "$@" || rc=$?
  # Nothing init or plan started may outlive it.
  sudo -n -u "$user" pkill -KILL -u "$user" || true
  sudo rm -rf -- "$home"
  return $rc
}

common() { # the flags for asplanned, in the array flags
  flags=(--tool "$1" --region "$REGION")
  if [ -n "$CONFIG" ]; then flags+=(--config "$CONFIG"); fi
  if [ -n "${INPUT_ROLE:-}" ]; then flags+=(--role "$INPUT_ROLE"); fi
}

plan() {
  local tool rc=0 init_args plan_args flags
  case "$INPUT_APPLY" in true|false) ;; *) die "apply must be true or false" ;; esac
  tool=$(install_tool)
  out tool "$tool"
  read -r -a init_args <<< "${INPUT_INIT_ARGS:-}"
  read -r -a plan_args <<< "${INPUT_PLAN_ARGS:-}"
  if [ -n "${PLAN_ACCESS_KEY_ID:-}" ]; then
    export AWS_ACCESS_KEY_ID=$PLAN_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY=$PLAN_SECRET_ACCESS_KEY AWS_SESSION_TOKEN=$PLAN_SESSION_TOKEN
  fi
  export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION TF_IN_AUTOMATION=1 TF_INPUT=0
  cd "$DIRECTORY"
  if [ -n "${TF_CLI_CONFIG_FILE:-}" ] && ! sudo -n -u "$user" test -r "$TF_CLI_CONFIG_FILE"; then
    echo "::warning::asplanned: Terraform can't use $TF_CLI_CONFIG_FILE, because $user can't read it. For a private registry, use pass-env with a TF_TOKEN_ variable"
    unset TF_CLI_CONFIG_FILE
    echo "TF_CLI_CONFIG_FILE=" >> "$GITHUB_ENV"
  fi
  as_user "$bindir/$tool" init -input=false ${init_args[@]+"${init_args[@]}"}
  as_user "$bindir/$tool" plan -input=false -detailed-exitcode -out="$plan" ${plan_args[@]+"${plan_args[@]}"} || rc=$?
  case $rc in
    0) out changes false; echo "No changes."; return ;;
    2) out changes true ;;
    *) exit "$rc" ;;
  esac
  if [ "$INPUT_APPLY" = false ]; then
    common "$tool"
    PATH="$bindir:$PATH" ASPLANNED_RUN_AS=$user asplanned policy "${flags[@]}" "$plan"
  fi
}

apply() {
  local flags args pass=()
  common "$TOOL"
  read -r -a args <<< "${INPUT_ARGS:-}"
  if [ -n "${INPUT_PASS_ENV:-}" ]; then pass=(--run-as-env "$INPUT_PASS_ENV"); fi
  export PATH="$bindir:$PATH" TF_IN_AUTOMATION=1
  cd "$DIRECTORY"
  exec asplanned apply --github-oidc --run-as "$user" "${flags[@]}" ${pass[@]+"${pass[@]}"} ${args[@]+"${args[@]}"} "$plan"
}

cleanup() {
  case "${WORK:-}" in
    /tmp/asplanned-work.*) sudo rm -rf -- "$WORK" ;;
  esac
}

case "${1:-}" in
  install) install_ ;;
  settings|plan|apply|cleanup) "$1" ;;
  *) die "usage: action-apply.sh install|settings|plan|apply|cleanup" ;;
esac
