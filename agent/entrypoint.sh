#!/bin/bash
# Starts the services the lab monitors, then the Wazuh agent, and keeps the
# container in the foreground by following the agent log.
set -euo pipefail

WAZUH_MANAGER="${WAZUH_MANAGER:-wazuh.manager}"
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-$(hostname)}"
OSSEC_CONF=/var/ossec/etc/ossec.conf

sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER}</address>|" "$OSSEC_CONF"
sed -i "s|<agent_name>.*</agent_name>|<agent_name>${WAZUH_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"

touch /var/log/auth.log /var/log/syslog
chown syslog:adm /var/log/auth.log /var/log/syslog
rm -f /run/rsyslogd.pid
rsyslogd

ssh-keygen -A >/dev/null
/usr/sbin/sshd

/var/ossec/bin/wazuh-control start

shutdown() {
    /var/ossec/bin/wazuh-control stop || true
    exit 0
}
trap shutdown SIGTERM SIGINT

tail -F /var/ossec/logs/ossec.log &
wait $!
