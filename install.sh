#!/bin/bash
# lean-l2tpd installer for Debian / Ubuntu (x86_64).
# Sets up strongSwan (IPsec) + lean-l2tpd (L2TP/PPP) as an L2TP/IPsec VPN server
# for the built-in VPN clients of Windows, macOS and iOS.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Please run as root: sudo ./install.sh"; exit 1; }
command -v apt-get >/dev/null || { echo "This installer supports Debian/Ubuntu only."; exit 1; }
SRC=src; [ -d src ] || SRC=.
# A release tarball ships bin/lean-l2tpd built for the architecture named in bin/ARCH.
if [ ! -x bin/lean-l2tpd ] || [ "$(cat bin/ARCH 2>/dev/null || echo x86_64)" != "$(uname -m)" ]; then BUILD_FROM_SOURCE=1; fi

VPN_SUBNET="10.20.0.0/24"
rnd() { head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c "$1"; }
PSK="${VPN_PSK:-$(rnd 24)}"
VPN_USER="${VPN_USER:-vpnuser}"
VPN_PASS="${VPN_PASS:-$(rnd 16)}"

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q strongswan-swanctl charon-systemd iptables iproute2 curl

if [ -n "${BUILD_FROM_SOURCE:-}" ]; then
  echo "==> Building from source (installs the Lean toolchain via elan)"
  apt-get install -y -q gcc git
  [ -x "$HOME/.elan/bin/lake" ] || curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
  (cd "$SRC" && "$HOME/.elan/bin/lake" build)
  install -m 755 "$SRC"/.lake/build/bin/lean-l2tpd /usr/local/bin/lean-l2tpd
else
  install -m 755 bin/lean-l2tpd /usr/local/bin/lean-l2tpd
fi

echo "==> Writing configuration"
if [ ! -f /etc/lean-l2tpd.conf ]; then
  sed "s/^user alice change-me-please$/user $VPN_USER $VPN_PASS/" deploy/lean-l2tpd.conf.example > /etc/lean-l2tpd.conf
  chmod 600 /etc/lean-l2tpd.conf
else
  echo "    /etc/lean-l2tpd.conf exists, keeping it"; VPN_PASS="(unchanged, see /etc/lean-l2tpd.conf)"
fi
if [ ! -f /etc/swanctl/conf.d/l2tp-ipsec.conf ]; then
  sed "s/__PSK__/$PSK/" deploy/l2tp-ipsec.conf > /etc/swanctl/conf.d/l2tp-ipsec.conf
  chmod 600 /etc/swanctl/conf.d/l2tp-ipsec.conf
else
  PSK="$(sed -n 's/.*secret = "\(.*\)".*/\1/p' /etc/swanctl/conf.d/l2tp-ipsec.conf)"
fi
sed "s#__SUBNET__#$VPN_SUBNET#" deploy/firewall.sh > /usr/local/sbin/lean-l2tpd-firewall
chmod 755 /usr/local/sbin/lean-l2tpd-firewall
install -m 755 deploy/adduser.sh /usr/local/sbin/lean-l2tpd-adduser
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-lean-l2tpd.conf
sysctl -q --system

echo "==> Starting services"
install -m 644 deploy/lean-l2tpd.service /etc/systemd/system/lean-l2tpd.service
systemctl daemon-reload
systemctl enable --now strongswan >/dev/null 2>&1 || systemctl enable --now strongswan-swanctl
sleep 1
swanctl --load-all >/dev/null
systemctl enable --now lean-l2tpd
systemctl restart lean-l2tpd

PUBIP="$(curl -4 -s --max-time 5 https://ifconfig.me || echo '<your server IP>')"
cat <<MSG

==================================================================
 L2TP/IPsec VPN is running.

   Server address : $PUBIP
   Pre-shared key : $PSK
   Username       : $VPN_USER
   Password       : $VPN_PASS

 Add more users : sudo lean-l2tpd-adduser <name>
 Logs           : journalctl -u lean-l2tpd -f
 Cloud firewall : allow inbound UDP 500 and UDP 4500.
==================================================================
MSG
