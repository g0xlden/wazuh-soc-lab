#!/usr/bin/env bash
# Replays the sample logs in tests/logtest/ through wazuh-logtest and checks
# that every expected SOC lab rule fires.
#   tests/logtest.sh [container]   (default: the running lab manager)
set -euo pipefail

container="${1:-wazuh-soc-lab-wazuh.manager-1}"
here="$(cd "$(dirname "$0")/logtest" && pwd)"

declare -A expected=(
  [ssh-bruteforce.log]="100100 100101"
  [sudo.log]="100110 100111 100112 100113"
  [user.log]="100120 100121"
)

failed=0
for log in "${!expected[@]}"; do
  fired="$(docker exec -i "$container" /var/ossec/bin/wazuh-logtest < "$here/$log" 2>&1 \
    | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | sort -u | tr '\n' ' ')"
  for id in ${expected[$log]}; do
    if [[ " $fired " == *" $id "* ]]; then
      echo "PASS $log -> rule $id"
    else
      echo "FAIL $log -> rule $id did not fire (fired: $fired)"
      failed=1
    fi
  done
done
exit "$failed"
