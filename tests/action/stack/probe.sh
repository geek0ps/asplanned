#!/usr/bin/env bash
# Prints what this user can see and shouldn't, for main.tf.
leaks=""
for v in $(compgen -e); do
  # The runner image sets some paths for every user of the machine.
  if grep -q "^$v=" /etc/environment; then continue; fi
  case "$v" in ACTIONS_*|GITHUB_*|RUNNER_*|TF_TOKEN_*|PLAN_*|INPUT_*) leaks+="$v " ;; esac
done
for p in /proc/[0-9]*/environ; do
  if [ -O "$p" ]; then continue; fi
  if head -c 1 "$p" >/dev/null 2>&1; then leaks+="$p "; fi
done
if ls /home/runner >/dev/null 2>&1; then leaks+="/home/runner "; fi
if [ -e ../../../.git ]; then leaks+=".git "; fi
if sudo -n true 2>/dev/null; then leaks+="sudo "; fi
printf '{"leaks":"%s"}\n' "$leaks"
