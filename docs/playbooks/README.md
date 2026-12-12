# SOC triage playbooks

One short playbook per alert family raised by `rules/soc_lab_rules.xml`.
Each follows the same flow an L1 SOC analyst uses: **validate → scope → contain → document**.

| Rule IDs | Alert | MITRE ATT&CK | Playbook |
|---|---|---|---|
| 100100, 100101 | SSH brute force / success after brute force | T1110.001, T1078 | [ssh-bruteforce.md](ssh-bruteforce.md) |
| 100110–100113 | sudo to root, root shell, `/etc/shadow` read, wrong sudo passwords | T1548.003, T1059.004, T1003.008, T1110.001 | [sudo-abuse.md](sudo-abuse.md) |
| 100120, 100121 | New local user / user added to a privileged group | T1136.001, T1098 | [user-creation.md](user-creation.md) |
| 100130–100132 | Account database, sudoers or SSH key/config file changed (FIM) | T1136.001, T1098, T1548.003, T1098.004 | [fim-sensitive-files.md](fim-sensitive-files.md) |

In the lab every alert comes from `lab-simulate`, so the expected verdict is
**true positive, authorized test**. The steps below are what you would do on a real endpoint.

Useful Dashboard filter (Threat Hunting → Events): `rule.groups:soc_lab`.
