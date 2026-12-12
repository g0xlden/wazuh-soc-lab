# Playbook: SSH brute force (rules 100100, 100101)

**Severity:** 100100 = level 10 (high), 100101 = level 13 (critical: a guess may have worked).
**MITRE:** T1110.001 Password Guessing, T1078 Valid Accounts.

## 1. Validate
1. Open the alert and note `data.srcip`, `data.dstuser`, `agent.name` and the time window.
2. Filter events: `rule.groups:authentication_failed and data.srcip:<ip>`. How many attempts, against which users?
3. Is the source IP internal (scanner, admin jump host) or external? Check it in an IP reputation service (AbuseIPDB, VirusTotal).

## 2. Scope
1. Did any login succeed from that IP? Look for rule 100101 or `rule.id:5715 and data.srcip:<ip>`.
2. Did the same IP hit other agents? Remove the `agent.name` filter.
3. If a login succeeded: what did the account do next (sudo alerts 1001xx, new users, FIM)?

## 3. Contain
- Only failures, external IP: block the IP at the firewall; confirm password auth can be disabled (`PasswordAuthentication no`).
- A success after brute force: treat as a compromised account. Disable it, kill its sessions (`pkill -u <user>`), reset the password, escalate to L2/IR.

## 4. Document
Source IP, targeted users, number of attempts, success yes/no, actions taken, ticket number.

**Lab:** `docker compose exec wazuh.agent lab-simulate ssh-bruteforce` (attacker IP is `127.0.0.1`).
