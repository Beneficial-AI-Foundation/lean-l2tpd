#!/bin/bash
# Container entrypoint: write configs, set up the firewall, start strongSwan,
# then run lean-l2tpd in the foreground.
set -euo pipefail
D=/opt/lean-l2tpd/deploy
VPN_SUBNET="10.20.0.0/24"
rnd() { head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c "$1"; }
PSK="${VPN_PSK:-$(rnd 24)}"
VPN_USER="${VPN_USER:-vpnuser}"
VPN_PASS="${VPN_PASS:-$(rnd 16)}"

sed "s/^user alice change-me-please$/user $VPN_USER $VPN_PASS/" "$D/lean-l2tpd.conf.example" > /etc/lean-l2tpd.conf
chmod 600 /etc/lean-l2tpd.conf
mkdir -p /etc/swanctl/conf.d
sed "s/__PSK__/$PSK/" "$D/l2tp-ipsec.conf" > /etc/swanctl/conf.d/l2tp-ipsec.conf
chmod 600 /etc/swanctl/conf.d/l2tp-ipsec.conf
sed "s#__SUBNET__#$VPN_SUBNET#" "$D/firewall.sh" | sh

cat > /etc/strongswan.d/zz-docker.conf <<'CONF'
charon {
  filelog {
    stderr { default = 1  ike = 2  time_format = %b %e %T }
  }
  plugins {
    stroke { load = no }
  }
}
CONF

echo "==> Starting strongSwan"
/usr/lib/ipsec/charon &
for _ in $(seq 1 50); do [ -S /var/run/charon.vici ] && break; sleep 0.2; done
swanctl --load-all

cat <<MSG

==================================================================
 L2TP/IPsec VPN is running in Docker.
   Server address : ${VPN_HOST:-<LAN IP of the Docker host>}
   Pre-shared key : $PSK
   Username       : $VPN_USER
   Password       : $VPN_PASS
==================================================================

MSG
exec /usr/local/bin/lean-l2tpd /etc/lean-l2tpd.conf
