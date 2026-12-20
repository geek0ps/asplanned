#!/usr/bin/env bash
# Creates the OS user asplanned runs Terraform as on a Linux runner, and a
# working directory it can use. Used by the GitHub Action (action.yml); the
# same steps as `tests/coverage/ci-setup.sh user`.
#
# On Linux, every process of a user can read the environment of the user's
# other processes through /proc/PID/environ. In GitHub Actions that
# environment holds the OIDC token request variables, so Terraform and its
# providers must run as a user that can't read the runner's processes.
#
# Usage: run-as-setup.sh USER WORKDIR
set -euo pipefail
user=${1:?user}
workdir=${2:?working directory}
[ "$(uname -s)" = Linux ] || { echo "run-as-setup.sh: Linux only" >&2; exit 1; }

# A system user with no sudo and no login shell.
id "$user" >/dev/null 2>&1 || sudo useradd --system --create-home --shell /usr/sbin/nologin "$user"
# The runner's home (and the workspace inside it) is closed to that user.
sudo chmod 700 "$HOME"
# A working directory outside it: owned by the user, writable by the
# runner's group too, so the job can copy its configuration in.
sudo install -d -o "$user" -g "$(id -gn)" -m 2770 "$workdir"
# Cloud metadata endpoints (Azure IMDS and WireServer on GitHub-hosted
# runners, and EC2's) are refused for the user.
if command -v iptables >/dev/null; then
  for ip in 169.254.169.254 168.63.129.16 fd00:ec2::254; do
    if [[ "$ip" == *:* ]]; then
      sudo ip6tables -A OUTPUT -m owner --uid-owner "$user" -d "$ip" -j REJECT || true
    else
      sudo iptables -A OUTPUT -m owner --uid-owner "$user" -d "$ip" -j REJECT
    fi
  done
fi
# Check it took effect.
if sudo -n -u "$user" cat "/proc/$$/environ" >/dev/null 2>&1; then
  echo "run-as-setup.sh: $user can read the runner's environment" >&2; exit 1
fi
if command -v curl >/dev/null && sudo -n -u "$user" curl -s -m 3 -H Metadata:true "http://169.254.169.254/metadata/instance?api-version=2021-02-01" >/dev/null; then
  echo "run-as-setup.sh: the metadata endpoint is still reachable for $user" >&2; exit 1
fi
if [ -n "${GITHUB_ENV:-}" ]; then
  { echo "ASPLANNED_RUN_AS=$user"; echo "ASPLANNED_WORKDIR=$workdir"; } >> "$GITHUB_ENV"
fi
echo "asplanned will run Terraform as $user; work in $workdir"
