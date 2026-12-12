#!/bin/bash
# Harmless attack simulator for the SOC lab. Everything runs inside this
# container against itself (127.0.0.1); nothing leaves the Docker network.
#
# Usage (from the repository folder on your computer):
#   docker compose exec wazuh.agent lab-simulate all
#   docker compose exec wazuh.agent lab-simulate ssh-bruteforce|sudo|user|fim|cleanup
set -uo pipefail

LAB_USER=analyst
LAB_PASSWORD='Lab-Passw0rd!'
ROGUE_USER=svc-backup
SUDOERS_DROPIN=/etc/sudoers.d/99-lab-persistence
AUTHORIZED_KEYS=/home/${LAB_USER}/.ssh/authorized_keys

log() { printf '\n[lab-simulate] %s\n' "$*"; }

ssh_try() {
    local user=$1 password=$2
    sshpass -p "$password" ssh -q \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 \
        "${user}@127.0.0.1" true 2>/dev/null
}

as_lab_user() {
    runuser -u "$LAB_USER" -- "$@"
}

ssh_bruteforce() {
    log "SSH brute force: 8 wrong passwords, then a successful login (expect rules 100100, 100101)"
    local i
    for i in 1 2 3 4 5 6; do
        ssh_try "$LAB_USER" "wrong-password-$i"
    done
    ssh_try admin "admin123"
    ssh_try oracle "oracle"
    sleep 2
    if ssh_try "$LAB_USER" "$LAB_PASSWORD"; then
        echo "Login as ${LAB_USER} succeeded after the failed attempts."
    else
        echo "Warning: the final successful login did not work." >&2
    fi
}

sudo_abuse() {
    log "sudo abuse: 3 wrong sudo passwords, a root command, a root shell, read /etc/shadow (expect 100113, 100110, 100111, 100112)"
    printf 'bad1\nbad2\nbad3\n' | as_lab_user sudo -S -k true 2>/dev/null
    sleep 1
    printf '%s\n' "$LAB_PASSWORD" | as_lab_user sudo -S -k id >/dev/null 2>&1
    sleep 1
    printf '%s\n' "$LAB_PASSWORD" | as_lab_user sudo -S -k /bin/bash -c 'id' >/dev/null 2>&1
    sleep 1
    printf '%s\n' "$LAB_PASSWORD" | as_lab_user sudo -S -k cat /etc/shadow >/dev/null 2>&1
    echo "sudo commands executed as ${LAB_USER}."
}

user_persistence() {
    log "Account persistence: create ${ROGUE_USER} and add it to sudo (expect 100120, 100121, 100130)"
    if id "$ROGUE_USER" >/dev/null 2>&1; then
        echo "${ROGUE_USER} already exists; run 'lab-simulate cleanup' first to see the creation alert again."
    else
        useradd -m -s /bin/bash -c "Backup service" "$ROGUE_USER"
    fi
    usermod -aG sudo "$ROGUE_USER"
    echo "User ${ROGUE_USER} created and added to the sudo group."
}

fim_tampering() {
    log "File tampering: sudoers drop-in and SSH authorized_keys (expect 100131, 100132)"
    local tmp
    tmp=$(mktemp)
    echo "${ROGUE_USER} ALL=(ALL) NOPASSWD:ALL" > "$tmp"
    if visudo -cqf "$tmp"; then
        install -m 0440 "$tmp" "$SUDOERS_DROPIN"
    fi
    rm -f "$tmp"

    rm -f /tmp/lab_key /tmp/lab_key.pub
    ssh-keygen -q -t ed25519 -N '' -C 'attacker@lab' -f /tmp/lab_key
    install -m 0600 -o "$LAB_USER" -g "$LAB_USER" /dev/null "${AUTHORIZED_KEYS}.tmp"
    { [ -f "$AUTHORIZED_KEYS" ] && cat "$AUTHORIZED_KEYS"; cat /tmp/lab_key.pub; } > "${AUTHORIZED_KEYS}.tmp"
    mv "${AUTHORIZED_KEYS}.tmp" "$AUTHORIZED_KEYS"
    rm -f /tmp/lab_key /tmp/lab_key.pub
    echo "Wrote ${SUDOERS_DROPIN} and added a key to ${AUTHORIZED_KEYS}."
}

cleanup() {
    log "Cleanup: undo the changes made by the simulator (these also show up as FIM events)"
    rm -f "$SUDOERS_DROPIN"
    if [ -f "$AUTHORIZED_KEYS" ]; then
        sed -i '/ attacker@lab$/d' "$AUTHORIZED_KEYS"
    fi
    if id "$ROGUE_USER" >/dev/null 2>&1; then
        userdel -r "$ROGUE_USER" 2>/dev/null
    fi
    echo "Lab endpoint restored."
}

usage() {
    sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-}" in
    ssh-bruteforce) ssh_bruteforce ;;
    sudo) sudo_abuse ;;
    user) user_persistence ;;
    fim) fim_tampering ;;
    cleanup) cleanup ;;
    all)
        ssh_bruteforce
        sudo_abuse
        user_persistence
        fim_tampering
        log "Done. Open the Wazuh Dashboard > Threat Hunting and filter by rule.groups: soc_lab (alerts appear within ~1 minute)."
        ;;
    *) usage; exit 1 ;;
esac
