#!/usr/bin/env bash
# Steps of .github/workflows/coverage.yml that are easier to review as a
# script. Only for GitHub-hosted Ubuntu runners.
set -euo pipefail

case "${1:-}" in
  require)
    # Fail with the names of the environment secrets that aren't set.
    shift
    missing=()
    for name in "$@"; do [ -n "${!name:-}" ] || missing+=("$name"); done
    if [ "${#missing[@]}" -gt 0 ]; then
      echo "::error::The coverage environment is missing these secrets: ${missing[*]}. See docs/coverage.md."
      exit 1
    fi
    ;;
  validate)
    # Scenario names come from a workflow_dispatch input: allow only names.
    set -f # no glob expansion of the input
    for s in ${2:-}; do
      [[ "$s" =~ ^(aws/|azure/)?[a-z0-9][a-z0-9-]*$ ]] || { echo "invalid scenario name: $s" >&2; exit 1; }
    done
    ;;
  user)
    # Terraform and providers run as tfrun: a user without sudo that can't
    # read the runner user's processes (/proc/PID/environ holds the OIDC
    # request token) or files.
    sudo useradd --system --create-home --shell /usr/sbin/nologin tfrun
    sudo chmod 700 "$HOME"
    # setup-opentofu installs into RUNNER_TEMP, under that home, so give
    # tfrun a root-owned copy it can run, first on PATH for later steps.
    if tf=$(command -v tofu); then
      sudo install -o root -g root -m 755 "$tf" /usr/local/bin/tofu
      echo /usr/local/bin >> "$GITHUB_PATH"
      sudo -n -u tfrun /usr/local/bin/tofu version >/dev/null || { echo "tfrun can't run tofu" >&2; exit 1; }
    fi
    # Where tfrun works: outside the runner's home, which it can't enter.
    sudo install -d -o "$(id -un)" -m 711 /srv/coverage
    # Cloud metadata endpoints (Azure IMDS and WireServer on GitHub-hosted
    # runners, and EC2's) are refused for tfrun.
    for ip in 169.254.169.254 168.63.129.16 fd00:ec2::254; do
      if [[ "$ip" == *:* ]]; then
        sudo ip6tables -A OUTPUT -m owner --uid-owner tfrun -d "$ip" -j REJECT
      else
        sudo iptables -A OUTPUT -m owner --uid-owner tfrun -d "$ip" -j REJECT
      fi
    done
    # Check it took effect.
    if sudo -n -u tfrun curl -s -m 3 -H Metadata:true "http://169.254.169.254/metadata/instance?api-version=2021-02-01" >/dev/null; then
      echo "metadata endpoint still reachable for tfrun" >&2; exit 1
    fi
    if sudo -n -u tfrun cat "/proc/$$/environ" >/dev/null 2>&1; then
      echo "tfrun can read the runner's environment" >&2; exit 1
    fi
    ;;
  azdirs)
    # Two Azure CLI config directories, so each login is used only where
    # it's meant to be.
    install -d -m 700 "$2" "$3"   # both in RUNNER_TEMP, which tfrun can't enter
    { echo "READER_DIR=$2"; echo "GRANTER_DIR=$3"; } >> "$GITHUB_ENV"
    ;;
  share)
    # tfrun gets its own copy of the reader login (Reader role only) for
    # terraform plan. The runner user never runs az with a directory tfrun
    # can write: az loads extensions and config from it.
    sudo cp -a "$2" "$3"
    sudo chown -R tfrun "$3"
    sudo chmod 700 "$3"
    ;;
  summary)
    if [ -f "$2/report.md" ]; then cat "$2/report.md" >> "$GITHUB_STEP_SUMMARY"; else echo "No report was written." >> "$GITHUB_STEP_SUMMARY"; fi
    if [ -s "$2/leftovers.txt" ]; then
      { echo; echo "## Possibly left behind"; echo; sed 's/[0-9]\{12\}/{account}/g; s/^/- /' "$2/leftovers.txt"; } >> "$GITHUB_STEP_SUMMARY"
    fi
    ;;
  *)
    echo "usage: ci-setup.sh require|validate|user|azdirs|share|summary ..." >&2; exit 2 ;;
esac
