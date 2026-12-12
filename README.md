# Wazuh SOC Lab

A home SOC lab that runs on one PC with Docker: the official **Wazuh 4.14** SIEM
(manager, indexer, dashboard) plus an **Ubuntu endpoint** with the Wazuh agent already
connected. A harmless simulator produces real attacker-like activity on the endpoint
(SSH brute force, sudo abuse, a rogue user, tampering with sensitive files), and custom
detection rules mapped to **MITRE ATT&CK** turn it into alerts you triage in the Dashboard.

Cost: $0. Everything stays on your computer.

![Threat Hunting: SOC lab alerts](docs/screenshots/01-threat-hunting-events.png)

## What is inside

| Part | What it does |
|---|---|
| `docker-compose.yml` | Wazuh manager, indexer, dashboard, a one-shot TLS certificate job and the Ubuntu endpoint |
| `agent/` | Ubuntu 22.04 image with sshd, sudo, rsyslog and the Wazuh agent (auto-enrolls on start) |
| `agent/ossec.conf` | Agent config: reads `/var/log/auth.log`, real-time File Integrity Monitoring (FIM) on account, sudoers and SSH files |
| `rules/soc_lab_rules.xml` | 11 custom detection rules (IDs 100100–100132) with MITRE ATT&CK techniques |
| `agent/lab-simulate.sh` | The attack simulator (`lab-simulate`), runs only inside the endpoint container |
| `docs/playbooks/` | One SOC triage playbook per alert family |
| `tests/` | Sample logs replayed through `wazuh-logtest`, and an end-to-end check |
| `.github/workflows/ci.yml` | CI: lint, rule tests and the full lab with the simulator on every push |

## Detections

| Rule | Level | Alert | MITRE ATT&CK |
|---|---|---|---|
| 100100 | 10 | 5+ failed SSH logins from one IP in 2 minutes | T1110.001 Password Guessing |
| 100101 | 13 | Successful SSH login right after a brute force | T1110.001, T1078 Valid Accounts |
| 100110 | 6 | Command run as root with sudo | T1548.003 Sudo and Sudo Caching |
| 100111 | 10 | Root shell opened with sudo | T1548.003, T1059.004 Unix Shell |
| 100112 | 12 | `/etc/shadow` read with sudo | T1548.003, T1003.008 /etc/passwd and /etc/shadow |
| 100113 | 10 | Three wrong sudo passwords | T1548.003, T1110.001 |
| 100120 | 10 | New local user created | T1136.001 Create Local Account |
| 100121 | 12 | User added to a privileged group | T1098 Account Manipulation, T1078.003 Local Accounts |
| 100130 | 10 | FIM: `/etc/passwd`, `shadow`, `group` or `gshadow` changed | T1136.001, T1098 |
| 100131 | 12 | FIM: sudoers changed | T1548.003 |
| 100132 | 12 | FIM: SSH `authorized_keys` or `sshd_config` changed | T1098.004 SSH Authorized Keys |

How to triage each one: [docs/playbooks](docs/playbooks/README.md).

## Requirements

- Docker Desktop (Windows/macOS) or Docker Engine with the Compose plugin (Linux).
- About **4–6 GB of free RAM** and 10 GB of disk. The indexer uses a 1 GB Java heap and
  vulnerability detection is turned off to keep memory low.
- Port 443 free on your computer (or pick another one, see step 3).

## Run it

1. Install Docker and start it. On Windows, use Docker Desktop with the WSL 2 backend and give it at least 6 GB of memory (Settings → Resources).
2. Linux and WSL 2 only, needed by the indexer (OpenSearch):
   ```bash
   sudo sysctl -w vm.max_map_count=262144
   ```
   On Windows run it inside WSL: `wsl -d docker-desktop sysctl -w vm.max_map_count=262144`.
3. Download the lab and start it:
   ```bash
   git clone https://github.com/g0xlden/wazuh-soc-lab.git
   cd wazuh-soc-lab
   docker compose up -d
   ```
   The first run downloads about 3 GB of images and builds the endpoint, so it takes a few minutes.
   If port 443 is taken, use `DASHBOARD_PORT=8443 docker compose up -d` and open `https://localhost:8443`.
4. Wait until everything is up (2–3 minutes after the download):
   ```bash
   docker compose ps
   ```
   `wazuh.manager`, `wazuh.indexer` and `wazuh.agent` should say `healthy`; `wazuh.certs` exits after creating the TLS certificates, which is expected.
5. Open **https://localhost** in your browser. The certificate is self-signed, so accept the browser warning. Log in with `admin` / `SecretPassword`.
6. Check the endpoint: **Endpoints** should list `lab-ubuntu-01` as **active**.

![Endpoint connected](docs/screenshots/04-agents.png)

## Simulate an attack

7. Run every scenario on the endpoint:
   ```bash
   docker compose exec wazuh.agent lab-simulate all
   ```
   Or one at a time: `lab-simulate ssh-bruteforce`, `sudo`, `user`, `fim`.
8. In the Dashboard go to **Threat Hunting → Events**, set the time range to the last hour and search `rule.groups:soc_lab`. Alerts appear within a minute.
9. Open **MITRE ATT&CK** to see the same alerts by tactic and technique.

![Threat Hunting dashboard](docs/screenshots/02-threat-hunting-dashboard.png)
![MITRE ATT&CK view](docs/screenshots/03-mitre-attack.png)

10. Click an alert to see every field the analyst works with (source IP, user, raw log, rule, MITRE technique), then triage it with the matching [playbook](docs/playbooks/README.md).

![Alert details: successful login after brute force](docs/screenshots/05-alert-detail.png)
11. Reset the endpoint so you can run the scenarios again (this also raises FIM alerts, because files change back):
    ```bash
    docker compose exec wazuh.agent lab-simulate cleanup
    ```

Everything the simulator does stays inside the endpoint container: SSH logins go to
`127.0.0.1`, and the user, sudoers file and SSH key it creates are disposable lab
artifacts.

## Stop or remove

- Stop and keep the data: `docker compose stop` (start again with `docker compose start`).
- Remove everything, including alerts and certificates: `docker compose down -v`.

## Change a rule

1. Edit `rules/soc_lab_rules.xml`.
2. Apply it: `docker compose up -d --force-recreate wazuh.manager`.
3. Test it against the sample logs without waiting for real events: `tests/logtest.sh`.

## Tests

- `tests/logtest.sh` replays `tests/logtest/*.log` through `wazuh-logtest` on the running manager and checks that each expected rule fires.
- `tests/e2e.sh` runs the simulator against the running lab and waits until all 11 rules are stored as alerts in the indexer.
- CI runs both, plus `docker compose config`, XML validation and ShellCheck.

## Security notes

- The Dashboard listens on `127.0.0.1` only. The other services are not published to your network.
- The passwords (`admin` / `SecretPassword`, Wazuh API, the endpoint's `analyst` user) are the public demo
  values from the official Wazuh Docker deployment and this repo. This is a disposable lab:
  do not expose it to the internet or reuse those passwords anywhere.

## Out of scope (v1)

Cloud deployment and Windows / Active Directory endpoints.

## Credits

The Wazuh services and configuration files are adapted from the official
[wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) single-node deployment (GPLv2).
