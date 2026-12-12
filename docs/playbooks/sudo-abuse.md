# Playbook: sudo abuse (rules 100110–100113)

**Severity:** 100110 level 6, 100111 level 10, 100112 level 12, 100113 level 10.
**MITRE:** T1548.003 Sudo and Sudo Caching, T1059.004 Unix Shell, T1003.008 /etc/passwd and /etc/shadow, T1110.001 Password Guessing (wrong sudo passwords).

## 1. Validate
1. Note `data.srcuser` (who ran sudo), `data.command`, `data.tty` and the time.
2. Is this user an admin who is expected to use sudo? Is there a change ticket?
3. Root shell (`sudo -i`, `sudo su`, `sudo bash`) or reading `/etc/shadow` is rarely needed in normal work: assume suspicious until explained.

## 2. Scope
1. Filter `rule.groups:sudo and data.srcuser:<user>` for the last 24 h: what else ran as root?
2. Did the session start with an SSH login? Check rule 5715 / 100101 for the same user and look at the source IP.
3. Did anything change after the root shell? Look for 100120/100121 (users) and 100130–100132 (FIM).

## 3. Contain
- Not explained by the user or their manager: lock the account (`usermod -L <user>`), end its sessions, rotate the passwords that could be in `/etc/shadow`.
- 100113 alone (wrong passwords) on a known admin is usually a typo; repeated hits are password guessing from an already compromised account.

## 4. Document
User, commands, whether it was authorized, follow-up alerts, actions taken.

**Lab:** `docker compose exec wazuh.agent lab-simulate sudo`.
