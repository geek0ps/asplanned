#!/usr/bin/env bash
# Creates the OS user asplanned runs Terraform as on a Linux runner. Used by
# the GitHub Action (action.yml); the same steps as
# `tests/coverage/ci-setup.sh user`.
#
# On Linux, every process of a user can read the environment of the user's
# other processes through /proc/PID/environ. In GitHub Actions that
# environment holds the OIDC token request variables, so Terraform and its
# providers must run as a user that can't read the runner's processes.
#
# Usage: run-as-setup.sh USER
set -euo pipefail
user=${1:?user}
marker="asplanned run-as user"
[ "$(uname -s)" = Linux ] || { echo "run-as-setup.sh: Linux only" >&2; exit 1; }
for cmd in iptables ip6tables; do
  command -v "$cmd" >/dev/null || { echo "run-as-setup.sh: $cmd is needed to block cloud metadata endpoints for $user" >&2; exit 1; }
done

if id "$user" >/dev/null 2>&1; then
  # Only a user this script created: never an existing account that a
  # person or another service uses.
  IFS=: read -r _ _ uid _ gecos _ shell < <(getent passwd "$user")
  if [ "$gecos" != "$marker" ] || [ "$uid" = 0 ]; then
    echo "run-as-setup.sh: $user exists and isn't a dedicated asplanned user; choose another name" >&2; exit 1
  fi
  case "$shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;; *)
    echo "run-as-setup.sh: $user has the login shell $shell" >&2; exit 1 ;;
  esac
  for g in $(id -nG "$user"); do
    case "$g" in root|sudo|wheel|admin|adm|docker|lxd|libvirt|disk)
      echo "run-as-setup.sh: $user is in the privileged group $g" >&2; exit 1 ;;
    esac
  done
else
  # A system user with no sudo, no login shell and no home directory
  # (asplanned gives it a fresh, empty one for each run).
  sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "$marker" "$user"
fi
# The lock asplanned takes so two runs, started by any OS user, can't share
# the user at once. Owned by root so no user can replace it.
sudo install -d -o root -g root -m 755 /run/asplanned
sudo install -o root -g root -m 644 /dev/null "/run/asplanned/$user.lock"
# The runner's home (and the workspace inside it) is closed to that user.
sudo chmod 700 "$HOME"
# Cloud metadata endpoints are refused for the user: EC2's (IPv4 and IPv6),
# and on GitHub-hosted runners Azure's IMDS (169.254.169.254) and WireServer
# (168.63.129.16).
for ip in 169.254.169.254 168.63.129.16; do
  sudo iptables -C OUTPUT -m owner --uid-owner "$user" -d "$ip" -j REJECT 2>/dev/null ||
    sudo iptables -A OUTPUT -m owner --uid-owner "$user" -d "$ip" -j REJECT
done
sudo ip6tables -C OUTPUT -m owner --uid-owner "$user" -d fd00:ec2::254 -j REJECT 2>/dev/null ||
  sudo ip6tables -A OUTPUT -m owner --uid-owner "$user" -d fd00:ec2::254 -j REJECT
# Check it took effect.
if sudo -n -u "$user" cat "/proc/$$/environ" >/dev/null 2>&1; then
  echo "run-as-setup.sh: $user can read the runner's environment" >&2; exit 1
fi
if ! LC_ALL=C sudo -n -l -U "$user" 2>&1 | grep -q "User $user is not allowed to run sudo"; then
  echo "run-as-setup.sh: $user has sudo rules (sudo -l -U $user)" >&2; exit 1
fi
if command -v curl >/dev/null; then
  for url in "http://169.254.169.254/metadata/instance?api-version=2021-02-01" "http://168.63.129.16/?comp=versions"; do
    if sudo -n -u "$user" curl -s -m 3 -H Metadata:true "$url" >/dev/null; then
      echo "run-as-setup.sh: $url is still reachable for $user" >&2; exit 1
    fi
  done
fi
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "ASPLANNED_RUN_AS=$user" >> "$GITHUB_ENV"
fi
echo "asplanned will run Terraform as $user"
