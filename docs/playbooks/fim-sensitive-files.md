# Playbook: sensitive file changed, FIM (rules 100130–100132)

**Severity:** 100130 level 10, 100131 level 12, 100132 level 12.
**MITRE:** T1136.001 Create Local Account, T1098 Account Manipulation, T1548.003 Sudo and Sudo Caching, T1098.004 SSH Authorized Keys.

## 1. Validate
1. Note `syscheck.path`, `syscheck.event` (added/modified/deleted), `syscheck.uname_after` and the hashes before/after.
2. For sudoers and SSH files the alert includes the diff (`syscheck.diff`): read exactly what was added. `/etc/shadow` is monitored without diff on purpose (it holds password hashes).
3. Is there a change ticket or config-management run (Ansible, Puppet) at that time?

## 2. Scope
1. Correlate by time on the same agent: sudo alerts (who had root), new users (100120) and SSH logins.
2. An `authorized_keys` change: which account, which key comment, and did a key login follow?
3. A sudoers change: which user got rights, with or without `NOPASSWD`?

## 3. Contain
- Not authorized: restore the file from a known good copy, remove the added key or sudoers line, lock the affected account, escalate to L2/IR.
- Keep a copy of the modified file as evidence before restoring.

## 4. Document
File, change, who made it, related alerts, restore action.

**Lab:** `docker compose exec wazuh.agent lab-simulate fim`, then `lab-simulate cleanup`.
