#!/usr/bin/env bash
# End-to-end check for a running lab: runs the simulator on the endpoint and
# waits until every SOC lab rule shows up as an alert in the Wazuh indexer.
set -euo pipefail

expected=(100100 100101 100110 100111 100112 100113 100120 100121 100130 100131 100132)
timeout_s="${E2E_TIMEOUT:-300}"

dc() { docker compose "$@"; }

for _ in $(seq 1 30); do
  dc exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -q 'lab-ubuntu-01.*Active' && break
  sleep 5
done
dc exec -T wazuh.manager /var/ossec/bin/agent_control -l
dc exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -q 'lab-ubuntu-01.*Active' \
  || { echo "FAIL: agent lab-ubuntu-01 is not active"; exit 1; }

# Give the agent's FIM baseline time to finish, otherwise the first changes are not reported.
sleep "${E2E_WARMUP:-30}"
dc exec -T wazuh.agent lab-simulate cleanup >/dev/null
# Only count alerts from this run, not from cleanup or earlier runs.
since_ms="$(($(date +%s) * 1000))"
dc exec -T wazuh.agent lab-simulate all

query='{"size":0,"query":{"bool":{"filter":[{"match":{"rule.groups":"soc_lab"}},{"range":{"timestamp":{"gte":'"$since_ms"',"format":"epoch_millis"}}}]}},"aggs":{"r":{"terms":{"field":"rule.id","size":50}}}}'
deadline=$((SECONDS + timeout_s))
while :; do
  found="$(dc exec -T wazuh.indexer curl -sk -u admin:SecretPassword \
      -H 'Content-Type: application/json' -d "$query" \
      'https://localhost:9200/wazuh-alerts-*/_search' \
    | grep -o '"key":"[0-9]*"' | grep -o '[0-9]*' | tr '\n' ' ' || true)"
  missing=()
  for id in "${expected[@]}"; do
    [[ " $found " == *" $id "* ]] || missing+=("$id")
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "PASS: all ${#expected[@]} SOC lab rules indexed (${found})"
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "FAIL: missing rules after ${timeout_s}s: ${missing[*]} (found: ${found})"
    exit 1
  fi
  sleep 10
done
