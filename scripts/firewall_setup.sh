#!/usr/bin/env bash
# ==============================================================================
# Honeypot Isolation Firewall Script
# Purpose:
#   1. Allow inbound SSH (port 22) and forward it to Cowrie honeypot (port 2222)
#   2. Move management SSH to non-standard port (e.g., 2200) with restricted IP
#   3. DROP ALL outbound connections initiated by attackers from the honeypot
#      to prevent the honeypot from participating in DDoS or scanning others.
#   4. Permit only whitelisted outbound connections (e.g., centralized log shipper)
# ==============================================================================

set -euo pipefail

# Configuration variables
HONEYPOT_PORT=2222
HONEYPOT_PUBLIC_PORT=22
MGMT_SSH_PORT=2200
LOG_SHIPPER_IP="${1:-10.0.0.100}" # Pass target IP as first argument or edit here
LOG_SHIPPER_PORT=514             # E.g. Syslog or Wazuh agent port 1514

echo "[*] Setting up Honeypot Firewall Lockdown Rules..."

# 1. Flush existing rules
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X

# 2. Set default policies: DROP incoming, DROP forward, DROP outbound
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP

# 3. Allow loopback traffic
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# 4. Allow established and related connections (so honeypot can reply to attacker)
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 5. Allow Admin Management SSH (Port 2200)
# (Optional: specify -s <admin_trusted_ip> for maximum security)
iptables -A INPUT -p tcp --dport ${MGMT_SSH_PORT} -m conntrack --ctstate NEW -j ACCEPT
echo "[+] Allowed management SSH on port ${MGMT_SSH_PORT}"

# 6. Port forward public port 22 -> local honeypot port 2222
iptables -t nat -A PREROUTING -p tcp --dport ${HONEYPOT_PUBLIC_PORT} -j REDIRECT --to-port ${HONEYPOT_PORT}
iptables -A INPUT -p tcp --dport ${HONEYPOT_PORT} -m conntrack --ctstate NEW -j ACCEPT
echo "[+] Forwarded public port ${HONEYPOT_PUBLIC_PORT} to Cowrie port ${HONEYPOT_PORT}"

# 7. Strictly control OUTBOUND traffic:
# Allow only logging / alert shipping to internal SIEM / Wazuh server
if [ -n "${LOG_SHIPPER_IP}" ]; then
    iptables -A OUTPUT -p tcp -d "${LOG_SHIPPER_IP}" --dport "${LOG_SHIPPER_PORT}" -m conntrack --ctstate NEW -j ACCEPT
    iptables -A OUTPUT -p udp -d "${LOG_SHIPPER_IP}" --dport "${LOG_SHIPPER_PORT}" -m conntrack --ctstate NEW -j ACCEPT
    # Wazuh Manager communication (TCP 1514/1515)
    iptables -A OUTPUT -p tcp -d "${LOG_SHIPPER_IP}" --dport 1514 -m conntrack --ctstate NEW -j ACCEPT
    iptables -A OUTPUT -p tcp -d "${LOG_SHIPPER_IP}" --dport 1515 -m conntrack --ctstate NEW -j ACCEPT
    echo "[+] Allowed outbound log shipping to ${LOG_SHIPPER_IP}"
fi

# 8. Log and Drop any outbound attempt by attacker
iptables -A OUTPUT -m limit --limit 5/min -j LOG --log-prefix "HONEYPOT_BLOCKED_OUTBOUND: " --log-level 4
iptables -A OUTPUT -j DROP

echo "[✓] Firewall configuration complete. Honeypot is completely isolated from internet outbound abuse."
echo "[!] Test management SSH on port ${MGMT_SSH_PORT} in another terminal before closing this session!"
