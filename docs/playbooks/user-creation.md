# Playbook: new local user / privileged group change (rules 100120, 100121)

**Severity:** 100120 level 10, 100121 level 12.
**MITRE:** T1136.001 Create Local Account, T1098 Account Manipulation, T1078.003 Local Accounts.

## 1. Validate
1. Note the new account name (`data.dstuser` or the `full_log` line), the group and the agent.
2. Is there an onboarding or change ticket for this account? Service accounts are normally created by automation, not by hand.
3. Names that imitate system accounts (`svc-backup`, `sysadmin`, `ubuntu2`) are a common persistence trick.

## 2. Scope
1. Who created it? Find the sudo event right before it (`rule.groups:sudo`, same agent, same minute).
2. Was the account given a password, an SSH key (rule 100132) or sudo rights (100121, 100131)?
3. Did it log in afterwards (`rule.id:5715 and data.dstuser:<user>`)?

## 3. Contain
- Not authorized: lock it (`usermod -L <user>`, `chage -E 0 <user>`), remove it from privileged groups, keep it for forensics before deleting.
- Treat whoever created it as compromised until explained (see the sudo playbook).

## 4. Document
Account name, creator, groups, keys, logins, decision and actions.

**Lab:** `docker compose exec wazuh.agent lab-simulate user`.
