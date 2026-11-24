#!/usr/bin/env bash
# Reach the demo (portal 18089, dashboard 8091) from one PC over WireGuard, without publishing either service.
#
#   sudo bash setup-wireguard.sh <the PC's WireGuard public key>
#
# - wg0 is 10.66.66.1; the PC is 10.66.66.2 and is the only peer. Nothing is routed: the PC reaches this instance only.
# - Two relays listen on 10.66.66.1 only (never on the public address) and forward to the loopback-bound services,
#   which keep binding to 127.0.0.1. A packet that is not from the PC's key gets no answer from WireGuard.
# Safe to run again (for example with a new PC key). Undo: sudo bash setup-wireguard.sh --remove
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run with sudo." >&2; exit 1; }
server_ip=10.66.66.1 pc_ip=10.66.66.2 port=51820
units=(scopegate-relay-18089 scopegate-relay-8091)

if [[ "${1:-}" == --remove ]]; then
  for u in "${units[@]}"; do systemctl disable --now "$u" 2>/dev/null || true; rm -f "/etc/systemd/system/$u.service"; done
  systemctl disable --now wg-quick@wg0 2>/dev/null || true
  rm -f /etc/wireguard/wg0.conf
  systemctl daemon-reload
  echo "Removed. Also delete the UDP $port rule from the security group."
  exit 0
fi
pc_key=${1:-}
[[ "$pc_key" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$ ]] || { echo "Usage: sudo bash $0 <PC public key (44 characters)>" >&2; exit 2; }

command -v wg >/dev/null && command -v socat >/dev/null || { apt-get update -qq && apt-get install -y -qq wireguard socat >/dev/null; }
umask 077
install -d -m 0700 /etc/wireguard
[[ -s /etc/wireguard/server.key ]] || wg genkey >/etc/wireguard/server.key
server_pub=$(wg pubkey </etc/wireguard/server.key)
cat >/etc/wireguard/wg0.conf <<EOF
[Interface]
Address = $server_ip/24
ListenPort = $port
PrivateKey = $(cat /etc/wireguard/server.key)

[Peer]
PublicKey = $pc_key
AllowedIPs = $pc_ip/32
EOF
systemctl enable -q wg-quick@wg0
systemctl restart wg-quick@wg0

for p in 18089 8091; do
  cat >"/etc/systemd/system/scopegate-relay-$p.service" <<EOF
[Unit]
Description=ScopeGate demo relay $server_ip:$p -> 127.0.0.1:$p (WireGuard peer only)
After=wg-quick@wg0.service
Requires=wg-quick@wg0.service

[Service]
ExecStart=/usr/bin/socat TCP4-LISTEN:$p,bind=$server_ip,reuseaddr,fork,range=$pc_ip/32 TCP4:127.0.0.1:$p
Restart=always
RestartSec=2
DynamicUser=yes

[Install]
WantedBy=multi-user.target
EOF
done
systemctl daemon-reload
for u in "${units[@]}"; do systemctl enable -q "$u"; systemctl restart "$u"; done

token=$(curl -fsS -m 3 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' || true)
public=$(curl -fsS -m 3 -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/public-ipv4 || echo '<public IP>')
cat <<EOF

WireGuard is up on UDP $port; relays on $server_ip:18089 and $server_ip:8091.
Paste this below the [Interface] lines of the tunnel in the WireGuard app on the PC
(keep the PrivateKey line the app generated):

Address = $pc_ip/32

[Peer]
PublicKey = $server_pub
Endpoint = $public:$port
AllowedIPs = $server_ip/32
PersistentKeepalive = 25

Then: portal http://$server_ip:18089   dashboard http://$server_ip:8091
EOF
