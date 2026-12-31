#!/usr/bin/env bash
# One-time setup of a fresh Oracle Cloud Ubuntu 24.04 (aarch64) VM, run as the default user:
#   sudo bash deploy/vm-setup.sh
# Installs Docker, hardens SSH, turns on fail2ban and automatic security updates, and opens
# 80/443 in the host firewall (Oracle's images reject them even when the security list allows).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
USER_NAME=${SUDO_USER:-ubuntu}

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get upgrade -yq
# Docker from Ubuntu's own signed archive: no third-party repository or install script.
apt-get install -yq docker.io docker-compose-v2 fail2ban unattended-upgrades python3 iptables-persistent
usermod -aG docker "$USER_NAME"
systemctl enable --now docker fail2ban
dpkg-reconfigure -f noninteractive unattended-upgrades

# SSH: keys only, no root login. Refuse to apply if this user has no key (would lock you out).
if [ -s "/home/$USER_NAME/.ssh/authorized_keys" ]; then
  cat > /etc/ssh/sshd_config.d/90-hardening.conf <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
CONF
  sshd -t && systemctl reload ssh
  echo "SSH hardened (keys only, no root)."
else
  echo "WARNING: no SSH key for $USER_NAME; SSH hardening skipped." >&2
fi

# Host firewall: allow 80 and 443 before Oracle's final REJECT rule, and keep it after reboot.
for port in 80 443; do
  if ! iptables -C INPUT -p tcp --dport "$port" -m state --state NEW -j ACCEPT 2>/dev/null; then
    reject=$(iptables -L INPUT --line-numbers -n | awk '/REJECT/ {print $1; exit}')
    iptables -I INPUT "${reject:-1}" -p tcp --dport "$port" -m state --state NEW -j ACCEPT
  fi
done
netfilter-persistent save
echo "Done. Log out and back in (docker group), then follow docs/HOSTING.md."
