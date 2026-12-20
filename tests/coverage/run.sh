#!/usr/bin/env bash
# Runs public Terraform modules through `asplanned exec` (apply, a small
# update, destroy) and reports which resource types and actions fail.
# See docs/coverage.md.
#
# Usage: tests/coverage/run.sh [options] [SCENARIO...]
#
#   --cloud aws|azure|all       which scenarios to run (default all)
#   --out DIR                   output directory (default ./coverage-out/<time>)
#   --tf tofu|terraform         Terraform binary (default tofu; lock files are for OpenTofu)
#   --asplanned PATH            asplanned binary (default: build this checkout)
#   --run-id ID                 names resources asplanned-coverage-ci-ID-... (default random)
#   --include-billable          also run scenarios marked billable in scenarios.tsv
#   --run-as USER               run Terraform and providers as this OS user, through
#                               sudo, so they can't read this process's environment
#                               (in CI: the OIDC request token). Needs passwordless sudo.
#   --no-cleanup-fallback       if a scoped destroy fails, don't destroy with unscoped credentials
#   --update-locks              write provider lock files back into the scenarios
#
# AWS:
#   --aws-role ARN              apply role asplanned assumes (required for AWS)
#   --aws-oidc                  assume it with a GitHub Actions OIDC token (asplanned --github-oidc)
#                               instead of this process's AWS credentials
#   --aws-region R              default eu-west-1
#   --no-tag                    don't pass --tag (resources outside the exact tier get actions only)
#   --aws-boundary ARN          permissions boundary every scenario role gets (asplanned --boundary);
#                               the CI apply role requires it (docs/coverage.md)
#   --expect-aws-account ID     refuse to run unless the plan credentials and --aws-role are in this account
#   --plan-aws-profile P        credentials for terraform plan and decoding messages
#                               (default: this process's AWS credentials)
#
# Azure:
#   --azure-client-id ID        apply identity (no role assignments of its own)
#   --azure-tenant-id T
#   --azure-subscription S
#   --azure-oidc                sign in the apply identity with GitHub OIDC; otherwise
#                               ASPLANNED_AZURE_CLIENT_SECRET must be set
#   --azure-location L          default northeurope
#   --plan-azure-config-dir D   Azure CLI config dir for terraform plan (default: the granter's)
#   --expect-azure-subscription S  refuse to run unless the granter's login and --azure-subscription match S
#   The granter is whatever Azure CLI login AZURE_CONFIG_DIR (or ~/.azure) holds.
#
# Exit codes: 0 finished (gaps are in the report), 2 usage, 4 something was left behind.
set -euo pipefail
# (The body is wrapped in main() and called on the last line, so bash has
# read the whole file before it starts: editing it during a run is safe.)
main() {
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

cloud=all out="" tf=tofu asplanned="" run_id="" include_billable=0 run_as="" cleanup_fallback=1 update_locks=0
aws_role="" aws_oidc=0 aws_region=eu-west-1 use_tag=1 plan_aws_profile="" aws_boundary="" expect_account="" expect_sub=""
az_client="" az_tenant="" az_sub="" az_oidc=0 az_location=northeurope plan_az_dir=""
scenarios=()

die() { echo "run.sh: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --cloud) cloud=$2; shift ;;
    --out) out=$2; shift ;;
    --tf) tf=$2; shift ;;
    --asplanned) asplanned=$2; shift ;;
    --run-id) run_id=$2; shift ;;
    --include-billable) include_billable=1 ;;
    --run-as) run_as=$2; shift ;;
    --no-cleanup-fallback) cleanup_fallback=0 ;;
    --update-locks) update_locks=1 ;;
    --aws-role) aws_role=$2; shift ;;
    --aws-oidc) aws_oidc=1 ;;
    --aws-region) aws_region=$2; shift ;;
    --no-tag) use_tag=0 ;;
    --aws-boundary) aws_boundary=$2; shift ;;
    --expect-aws-account) expect_account=$2; shift ;;
    --expect-azure-subscription) expect_sub=$2; shift ;;
    --plan-aws-profile) plan_aws_profile=$2; shift ;;
    --azure-client-id) az_client=$2; shift ;;
    --azure-tenant-id) az_tenant=$2; shift ;;
    --azure-subscription) az_sub=$2; shift ;;
    --azure-oidc) az_oidc=1 ;;
    --azure-location) az_location=$2; shift ;;
    --plan-azure-config-dir) plan_az_dir=$2; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do scenarios+=("$1"); shift; done; break ;;
    -*) die "unknown option $1" ;;
    *) scenarios+=("$1") ;;
  esac
  shift
done

case "$cloud" in aws|azure|all) ;; *) die "--cloud is aws, azure or all" ;; esac
for s in ${scenarios[@]+"${scenarios[@]}"}; do
  [[ "$s" =~ ^((aws|azure)/)?[a-z0-9][a-z0-9-]*$ ]] || die "invalid scenario name $s"
done
case "$tf" in tofu|terraform) ;; *) die "--tf is tofu or terraform" ;; esac
[[ -z "$run_id" ]] && run_id=$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
[[ "$run_id" =~ ^[a-z0-9]{1,8}$ ]] || die "--run-id must be 1-8 lowercase letters or digits"
[[ -z "$run_as" || "$run_as" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "--run-as must be a user name"
[[ -n "$run_as" && $update_locks = 1 ]] && die "--update-locks reads files the other user wrote; don't use it with --run-as"
prefix="asplanned-coverage-ci-$run_id"
tf_path=$(command -v "$tf") || die "$tf not found"
command -v jq >/dev/null || die "jq not found"
[ -z "$out" ] && out="$PWD/coverage-out/$(date -u +%Y%m%dT%H%M%SZ)-$run_id"
mkdir -p "$out"/{bin,results,work}
out=$(cd "$out" && pwd)
# Logs and binaries are for this user only. With --run-as the other user
# needs to reach work/ and the provider cache, nothing else.
chmod 700 "$out/bin" "$out/results"
# Variables files: written by this user only, readable by the other.
vars="$out/vars"
mkdir -p "$vars" && chmod 755 "$vars"
if [ -n "$run_as" ]; then chmod 711 "$out"; else chmod 700 "$out"; fi

# Which scenarios to run.
selected=()
while IFS=$'\t' read -r c name cost _; do
  [[ -z "$c" || "$c" == \#* ]] && continue
  [[ "$cloud" != all && "$cloud" != "$c" ]] && continue
  if [ ${#scenarios[@]} -gt 0 ]; then
    match=0
    for s in "${scenarios[@]}"; do [[ "$s" == "$name" || "$s" == "$c/$name" ]] && match=1; done
    [ $match = 1 ] || continue
  elif [[ "$cost" != free && $include_billable = 0 ]]; then
    continue
  fi
  selected+=("$c/$name")
done < "$here/scenarios.tsv"
[ ${#selected[@]} -gt 0 ] || die "no scenarios selected"
want_aws=0 want_azure=0
for s in "${selected[@]}"; do case "$s" in aws/*) want_aws=1 ;; azure/*) want_azure=1 ;; esac; done
if [ $want_aws = 1 ]; then
  [[ "$aws_role" =~ ^arn:aws[a-z-]*:iam::[0-9]{12}:role/ ]] || die "AWS scenarios need --aws-role ARN"
fi
if [ $want_azure = 1 ]; then
  [[ -n "$az_client" && -n "$az_tenant" && -n "$az_sub" ]] || die "Azure scenarios need --azure-client-id, --azure-tenant-id and --azure-subscription"
  if [ $az_oidc = 0 ] && [ -z "${ASPLANNED_AZURE_CLIENT_SECRET:-}" ]; then
    die "set ASPLANNED_AZURE_CLIENT_SECRET or use --azure-oidc"
  fi
  command -v az >/dev/null || die "az not found"
fi

log() { echo "[$(date -u +%H:%M:%S)] $*" >&2; }

# --- Binaries -------------------------------------------------------------

if [ -z "$asplanned" ]; then
  log "building asplanned from $repo"
  (cd "$repo" && go build -o "$out/bin/asplanned" ./cmd/asplanned)
  asplanned="$out/bin/asplanned"
fi
(cd "$repo" && go build -o "$out/bin/coverage-report" ./tests/coverage/report)

# One provider cache for every scenario. Not with --run-as: the other user
# could replace a cached provider for later scenarios.
cache=""
if [ -z "$run_as" ]; then
  cache="${TF_PLUGIN_CACHE_DIR:-$out/plugin-cache}"
  mkdir -p "$cache"
fi

# The Terraform that asplanned starts. Its name starts with the binary's name
# so asplanned also uses it for `show -json`. With --run-as it switches user
# first, passing on only the variables Terraform and the providers need.
pass_vars="AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION,AWS_DEFAULT_REGION,AWS_CONFIG_FILE,AWS_SHARED_CREDENTIALS_FILE,AWS_EC2_METADATA_DISABLED,ARM_CLIENT_ID,ARM_TENANT_ID,ARM_SUBSCRIPTION_ID,ARM_CLIENT_SECRET,ARM_USE_OIDC,ARM_OIDC_TOKEN,ARM_USE_CLI,ARM_USE_MSI,ARM_RESOURCE_PROVIDER_REGISTRATIONS,AZURE_CONFIG_DIR,TF_PLUGIN_CACHE_DIR,TF_IN_AUTOMATION,TF_INPUT"
wrapper="$out/bin/$tf"
if [ -n "$run_as" ]; then
  id "$run_as" >/dev/null || die "user $run_as doesn't exist"
  sudo -n -u "$run_as" true || die "can't sudo to $run_as without a password"
  sudo -n -u "$run_as" test -x "$tf_path" || die "$run_as can't run $tf_path"
  # Each call gets a fresh, empty home and a CLI config file the other user
  # can't change, so nothing one stage writes (~/.tofurc dev_overrides,
  # provider_installation) affects the next. work/ stays this user's; each
  # scenario's directory is handed over in prepare.
  : > "$out/tofurc"
  chmod 644 "$out/tofurc"
  chmod 711 "$out/work"
  cat > "$wrapper" <<EOF
#!/usr/bin/env bash
h=\$(sudo -n -u '$run_as' mktemp -d /tmp/tfrun-home.XXXXXX) || exit 1
exec sudo -n -u '$run_as' --preserve-env=$pass_vars -- /usr/bin/env HOME="\$h" TF_CLI_CONFIG_FILE='$out/tofurc' '$tf_path' "\$@"
EOF
else
  cat > "$wrapper" <<EOF
#!/usr/bin/env bash
exec '$tf_path' "\$@"
EOF
fi
chmod 755 "$wrapper"

# --- Credentials ----------------------------------------------------------
#
# Each command gets only the variables in its own list, set in a subshell
# that clears everything else, so credentials never appear on a command line.

base_vars=(PATH HOME LANG TMPDIR)
plan_aws=()   # K=V for terraform plan (read-only use) and decoding
plan_az=()
if [ $want_aws = 1 ]; then
  if [ -n "$plan_aws_profile" ]; then
    creds=$(aws configure export-credentials --profile "$plan_aws_profile" --format env-no-export) || die "no credentials for profile $plan_aws_profile"
  else
    creds=$(aws configure export-credentials --format env-no-export) || die "no AWS credentials for terraform plan"
  fi
  while IFS= read -r l; do [[ "$l" == AWS_* ]] && plan_aws+=("$l"); done <<< "$creds"
  unset creds
  plan_aws+=("AWS_REGION=$aws_region" "AWS_DEFAULT_REGION=$aws_region" "AWS_CONFIG_FILE=/dev/null" "AWS_SHARED_CREDENTIALS_FILE=/dev/null" "AWS_EC2_METADATA_DISABLED=true")
fi
if [ $want_azure = 1 ]; then
  plan_az=("ARM_USE_CLI=true" "ARM_SUBSCRIPTION_ID=$az_sub" "ARM_TENANT_ID=$az_tenant" "AZURE_CONFIG_DIR=${plan_az_dir:-${AZURE_CONFIG_DIR:-$HOME/.azure}}")
  [ -n "$run_as" ] && [ -z "$plan_az_dir" ] && die "--run-as needs --plan-azure-config-dir (a read-only login the other user can read)"
fi

# with_env "K=V"... -- CMD...: run CMD with only the base variables and these.
with_env() {
  local kv=()
  while [ "$1" != -- ]; do kv+=("$1"); shift; done
  shift
  (
    keep=" ${base_vars[*]} "
    for v in $(compgen -e); do [[ "$keep" == *" $v "* ]] || unset "$v"; done
    for x in ${kv[@]+"${kv[@]}"}; do export "${x?}"; done
    if [ -n "$cache" ]; then export TF_PLUGIN_CACHE_DIR="$cache"; fi
    export TF_IN_AUTOMATION=1 TF_INPUT=0
    exec "$@"
  )
}

# Refuse to run in the wrong account or subscription. IDs aren't printed.
if [ -n "$expect_account" ] && [ $want_aws = 1 ]; then
  got=$(with_env "${plan_aws[@]}" -- aws sts get-caller-identity --query Account --output text) || die "can't check the AWS account"
  role_account=$(cut -d: -f5 <<< "$aws_role")
  [ "$got" = "$expect_account" ] && [ "$role_account" = "$expect_account" ] ||
    die "the plan credentials or --aws-role are not in the expected AWS account"
fi
if [ -n "$expect_sub" ] && [ $want_azure = 1 ]; then
  got=$(az account show --subscription "$az_sub" --query id -o tsv) || die "can't check the Azure subscription"
  [ "$got" = "$expect_sub" ] && [ "$az_sub" = "$expect_sub" ] || die "the granter's login or --azure-subscription is not the expected subscription"
fi

# AWS credentials of the apply role without a session policy, only to clean
# up after a failed scoped destroy.
unscoped_aws() {
  local token j
  if [ $aws_oidc = 1 ]; then
    # The request token and the JWT go through stdin and a private file,
    # never on a command line (other users can read /proc/PID/cmdline).
    token=$(mktemp "$out/bin/jwt.XXXXXX")
    printf 'header = "Authorization: Bearer %s"\nurl = "%s&audience=sts.amazonaws.com"\n' \
      "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL" | curl -fsS --config - | jq -r .value > "$token"
    j=$(aws sts assume-role-with-web-identity --role-arn "$aws_role" --role-session-name "asplanned-coverage-cleanup" \
      --web-identity-token "file://$token" --duration-seconds 3600 --region "$aws_region" --output json) || { rm -f "$token"; return 1; }
    rm -f "$token"
  else
    j=$(aws sts assume-role --role-arn "$aws_role" --role-session-name "asplanned-coverage-cleanup" --region "$aws_region" --output json)
  fi
  jq -r '.Credentials | "AWS_ACCESS_KEY_ID=\(.AccessKeyId)\nAWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)\nAWS_SESSION_TOKEN=\(.SessionToken)"' <<< "$j"
}

# --- Stages ---------------------------------------------------------------

# stage DIR RESULTDIR NAME CMD...: run CMD in DIR. Stdout (Terraform's -json
# lines) goes to NAME.jsonl, stderr to NAME.log, the exit code to NAME.exit.
stage() {
  local dir=$1 res=$2 name=$3; shift 3
  local rc=0
  (cd "$dir" && "$@") > "$res/$name.jsonl" 2> "$res/$name.log" || rc=$?
  if [ -n "$run_as" ]; then
    # Nothing the code under test started may outlive its stage: a leftover
    # process could read the next stage's credentials.
    sudo -n pkill -KILL -u "$run_as" 2>/dev/null || true
    if pgrep -u "$run_as" >/dev/null 2>&1; then echo "processes of $run_as survived; stopping" >&2; exit 5; fi
  fi
  echo "$rc" > "$res/$name.exit"
  if [ $rc = 0 ]; then log "  $name: ok"; else log "  $name: FAILED (exit $rc)"; fi
  return $rc
}

tfplan() { # tfplan DIR RES NAME CLOUD [extra plan args]
  local dir=$1 res=$2 name=$3 c=$4; shift 4
  local envs=()
  if [ "$c" = aws ]; then envs=(${plan_aws[@]+"${plan_aws[@]}"}); else envs=(${plan_az[@]+"${plan_az[@]}"}); fi
  stage "$dir" "$res" "$name" with_env ${envs[@]+"${envs[@]}"} -- "$wrapper" plan -json -input=false -lock=false -var-file="$vars/$c/$(basename "$dir").tfvars.json" "$@"
}

exec_aws() { # exec_aws DIR RES NAME PLANFILE
  # The wrapper switches to --run-as itself (asplanned starts it as
  # Terraform), so asplanned runs it as its own user.
  local args=(exec --allow-same-user --role "$aws_role" --plan "$4" --region "$aws_region")
  [ $use_tag = 1 ] && args+=(--tag "asplanned-coverage-run=$run_id")
  [ $aws_oidc = 1 ] && args+=(--github-oidc)
  [ -n "$aws_boundary" ] && args+=(--boundary "$aws_boundary")
  stage "$1" "$2" "$3" "$asplanned" "${args[@]}" -- "$wrapper" apply -json -input=false "$4"
}

exec_azure() { # exec_azure DIR RES NAME PLANFILE
  local args=(exec --allow-same-user --azure-client-id "$az_client" --azure-tenant-id "$az_tenant" --azure-subscription "$az_sub" --plan "$4")
  [ $az_oidc = 1 ] && args+=(--github-oidc)
  stage "$1" "$2" "$3" "$asplanned" "${args[@]}" -- "$wrapper" apply -json -input=false "$4"
}

# prepare CLOUD NAME WORKNAME: copy the scenario into a fresh working
# directory with the shared file and its variables, and init it.
prepare() {
  local c=$1 name=$2 wname=$3
  local src="$here/scenarios/$c/$name" dir="$out/work/$c/$wname" res="$out/results/$c/$wname"
  local vf="$vars/$c/$wname.tfvars.json"
  mkdir -p "$res" "$dir" "$vars/$c"
  cp "$src"/*.tf "$here/scenarios/$c/_common/common.tf" "$dir/"
  [ -f "$src/.terraform.lock.hcl" ] && cp "$src/.terraform.lock.hcl" "$dir/"
  if [ "$c" = aws ]; then
    jq -n --arg p "$prefix-$name" --arg r "$aws_region" --arg t "$run_id" --arg b "$aws_boundary" \
      '{prefix: $p, region: $r, tag_value: $t} + (if $b == "" then {} else {boundary_arn: $b} end)' > "$vf"
  else
    jq -n --arg p "$prefix-$name" --arg s "$az_sub" --arg g "$prefix-rg" --arg l "$az_location" \
      '{prefix: $p, subscription_id: $s, resource_group_name: $g, location: $l}' > "$vf"
  fi
  [ -n "$run_as" ] && sudo -n chown -R "$run_as" "$dir"
  local lockmode=()
  [ -f "$src/.terraform.lock.hcl" ] && [ $update_locks = 0 ] && [ "$tf" = tofu ] && lockmode=(-lockfile=readonly)
  # Provider downloads fail now and then; try once more.
  stage "$dir" "$res" init with_env -- "$wrapper" init -input=false -no-color ${lockmode[@]+"${lockmode[@]}"} ||
    stage "$dir" "$res" init with_env -- "$wrapper" init -input=false -no-color ${lockmode[@]+"${lockmode[@]}"} || return 1
  if [ $update_locks = 1 ] && [ "$tf" = tofu ]; then
    cp "$dir/.terraform.lock.hcl" "$src/.terraform.lock.hcl"
  fi
}

# set_stage DIR VALUE: the apply or update variant of the scenario.
set_stage() { # set_stage CLOUD WORKNAME apply|update
  local f="$vars/$1/$2.tfvars.json" tmp
  tmp=$(jq --arg s "$3" '. + {stage: $s}' "$f") && printf '%s\n' "$tmp" > "$f"
}

# rmwork PATH...: remove files in the work directory, as the user that owns them.
rmwork() {
  if [ -n "$run_as" ]; then sudo -n rm -rf "$@" || true; else rm -rf "$@" || true; fi
}

left=0  # set when a cleanup fails

# lifecycle CLOUD NAME WORKNAME: apply, update, destroy (and clean up).
lifecycle() {
  local c=$1 name=$2 wname=$3 run=exec_$1
  local dir="$out/work/$c/$wname" res="$out/results/$c/$wname"
  log "$c/$wname"
  if ! prepare "$c" "$name" "$wname"; then rmwork "$dir/.terraform"; return; fi
  local applied=0 attempted=0
  if tfplan "$dir" "$res" plan-apply "$c" -out=apply.tfplan; then
    attempted=1
    $run "$dir" "$res" apply apply.tfplan && applied=1
    if [ $applied = 1 ] && [[ "$name" != _rg ]]; then
      set_stage "$c" "$wname" update || true
      tfplan "$dir" "$res" plan-update "$c" -out=update.tfplan && $run "$dir" "$res" update update.tfplan || true
      set_stage "$c" "$wname" apply || true
    fi
  fi
  # Destroy whatever exists, even after a failed apply.
  if [ $attempted = 0 ]; then
    log "  nothing was applied"
    rmwork "$dir/.terraform"
    return
  fi
  local destroyed=0
  if tfplan "$dir" "$res" plan-destroy "$c" -destroy -out=destroy.tfplan; then
    if [ "$(jq -rs '[.[] | select(.type == "change_summary") | .changes.remove] | last // 0' "$res/plan-destroy.jsonl" 2>/dev/null)" = 0 ]; then
      destroyed=1
      log "  nothing to destroy"
    else
      $run "$dir" "$res" destroy destroy.tfplan && destroyed=1
    fi
  fi
  if [ $destroyed = 0 ]; then
    if [ $cleanup_fallback = 1 ]; then
      log "  scoped destroy failed; destroying with unscoped credentials"
      cleanup "$c" "$dir" "$res" "$name" || { left=1; log "  CLEANUP FAILED: resources of $c/$wname are left; see $res/cleanup.log"; }
    else
      left=1
      log "  resources of $c/$wname are left (--no-cleanup-fallback)"
    fi
  fi
  # Keep logs and state; drop providers and modules to save space.
  rmwork "$dir/.terraform" "$dir/apply.tfplan" "$dir/update.tfplan" "$dir/destroy.tfplan"
}

cleanup() { # cleanup CLOUD DIR RES NAME
  local c=$1 dir=$2 res=$3 name=$4
  if [ "$c" = aws ]; then
    local u=()
    while IFS= read -r l; do u+=("$l"); done < <(unscoped_aws)
    [ ${#u[@]} = 3 ] || { echo 1 > "$res/cleanup.exit"; return 1; }
    stage "$dir" "$res" cleanup with_env "${u[@]}" "AWS_REGION=$aws_region" "AWS_DEFAULT_REGION=$aws_region" \
      "AWS_CONFIG_FILE=/dev/null" "AWS_SHARED_CREDENTIALS_FILE=/dev/null" "AWS_EC2_METADATA_DISABLED=true" -- \
      "$wrapper" destroy -json -auto-approve -input=false -lock=false -var-file="$vars/$c/$(basename "$dir").tfvars.json"
  elif [ "$name" = _rg ]; then
    # The granter's login (or the cleanup identity in CI) deletes the group.
    # Not from the work directory: az is Python and would import from it.
    stage "$out" "$res" cleanup az group delete --subscription "$az_sub" --name "$prefix-rg" --yes
  else
    # Resources in the group go with it in the _rg cleanup.
    echo "deferred to the resource group cleanup" > "$res/cleanup.log"
    echo 0 > "$res/cleanup.exit"
  fi
}

{
  echo "run_id=$run_id"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "asplanned=$("$asplanned" version 2>/dev/null || echo unknown)"
  echo "terraform=$("$tf_path" version 2>/dev/null | head -1)"
  echo "aws_region=$aws_region"
  echo "aws_tag=$([ $use_tag = 1 ] && echo on || echo off)"
  echo "azure_location=$az_location"
  echo "run_as=${run_as:-same user}"
} > "$out/run.env"
log "run $run_id: ${#selected[@]} scenarios; output in $out"

# --- Leftovers and report, on every exit (errors, cancels, timeouts) -------

finished=0
finish() {
  local rc=$?
  [ $finished = 1 ] && return $rc
  finished=1
  set +e
  [ -n "$run_as" ] && sudo -n pkill -KILL -u "$run_as" 2>/dev/null
  : > "$out/leftovers.txt"
  if [ $want_aws = 1 ]; then
    with_env ${plan_aws[@]+"${plan_aws[@]}"} -- aws resourcegroupstaggingapi get-resources --tag-filters "Key=asplanned-coverage-run,Values=$run_id" \
      --query 'ResourceTagMappingList[].ResourceARN' --output text >> "$out/leftovers.txt" 2>/dev/null || echo "couldn't list tagged AWS resources" >> "$out/leftovers.txt"
    with_env ${plan_aws[@]+"${plan_aws[@]}"} -- aws iam list-roles --query "Roles[?starts_with(RoleName, '$prefix')].Arn" --output text >> "$out/leftovers.txt" 2>/dev/null || true
    with_env ${plan_aws[@]+"${plan_aws[@]}"} -- aws iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$prefix')].Arn" --output text >> "$out/leftovers.txt" 2>/dev/null || true
  fi
  if [ $want_azure = 1 ]; then
    az group list --subscription "$az_sub" --query "[?starts_with(name, '$prefix')].name" -o tsv >> "$out/leftovers.txt" 2>/dev/null || echo "couldn't list Azure resource groups" >> "$out/leftovers.txt"
  fi
  sed -i.bak '/^[[:space:]]*$/d; /^None$/d' "$out/leftovers.txt" && rm -f "$out/leftovers.txt.bak"
  # The tagging API can list deleted resources for a while; say so rather than fail.
  if [ -s "$out/leftovers.txt" ]; then
    log "possibly left behind (the AWS tagging API can lag after deletes):"
    sed 's/[0-9]\{12\}/{account}/g' "$out/leftovers.txt" >&2
  fi


  with_env ${plan_aws[@]+"${plan_aws[@]}"} -- "$out/bin/coverage-report" $([ $want_aws = 1 ] && echo -decode-aws) "$out" || true
  log "report: $out/report.md"
  if [ $rc != 0 ] && [ $rc != 4 ]; then
    log "stopped early (exit $rc); the Azure resource group and anything listed above may need deleting by hand"
  fi
  return $rc
}
trap finish EXIT
trap 'exit 130' INT TERM

# --- Run ------------------------------------------------------------------

azure_rg=0
for s in "${selected[@]}"; do
  c=${s%%/*} name=${s#*/}
  if [ "$c" = azure ] && [ $azure_rg = 0 ]; then
    # One resource group for all Azure scenarios, created on its own first.
    azure_rg=1
    prepare azure _rg _rg && tfplan "$out/work/azure/_rg" "$out/results/azure/_rg" plan-apply azure -out=apply.tfplan &&
      exec_azure "$out/work/azure/_rg" "$out/results/azure/_rg" apply apply.tfplan || azure_rg=2
    if [ $azure_rg = 2 ]; then
      log "resource group not created; skipping Azure scenarios"
      continue
    fi
  fi
  [ "$c" = azure ] && [ $azure_rg = 2 ] && continue
  lifecycle "$c" "$name" "$name" || { left=1; log "$c/$name stopped early; check what it left"; }
done

if [ $azure_rg -ge 1 ]; then
  # Destroy the resource group last.
  d="$out/work/azure/_rg" r="$out/results/azure/_rg"
  log "azure/_rg"
  [ -d "$d/.terraform" ] || stage "$d" "$r" init with_env -- "$wrapper" init -input=false -no-color || true
  if tfplan "$d" "$r" plan-destroy azure -destroy -out=destroy.tfplan && exec_azure "$d" "$r" destroy destroy.tfplan; then
    :
  elif [ $cleanup_fallback = 1 ]; then
    cleanup azure "$d" "$r" _rg || left=1
  else
    left=1
  fi
  rmwork "$d/.terraform"
fi

[ $left = 0 ] || exit 4
}
# One line, so bash parses it whole and exits before reading past it.
main "$@"; exit $?
