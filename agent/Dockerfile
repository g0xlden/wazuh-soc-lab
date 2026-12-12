# Ubuntu 22.04 endpoint with sshd, sudo, rsyslog and the Wazuh agent.
FROM ubuntu:22.04

ARG WAZUH_VERSION=4.14.11
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg lsb-release procps \
        openssh-server openssh-client sshpass sudo rsyslog \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-1" \
    && apt-mark hold wazuh-agent \
    && rm -rf /var/lib/apt/lists/*

# rsyslog cannot read the kernel log inside a container.
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
    && mkdir -p /run/sshd

# Lab user that the simulator logs in as and uses sudo with.
# The password is intentionally weak: this container is never exposed outside Docker.
RUN useradd -m -s /bin/bash analyst \
    && echo 'analyst:Lab-Passw0rd!' | chpasswd \
    && usermod -aG sudo analyst \
    && install -d -m 0700 /root/.ssh \
    && install -d -m 0700 -o analyst -g analyst /home/analyst/.ssh

COPY ossec.conf /var/ossec/etc/ossec.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY lab-simulate.sh /usr/local/bin/lab-simulate
RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/lab-simulate \
    && chown root:wazuh /var/ossec/etc/ossec.conf \
    && chmod 0660 /var/ossec/etc/ossec.conf

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=20 \
    CMD grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
