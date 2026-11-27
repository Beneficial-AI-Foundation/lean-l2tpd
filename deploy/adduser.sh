#!/bin/sh
# Usage: lean-l2tpd-adduser <name> [password]   (random password if omitted)
set -e
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -n "$1" ] || { echo "usage: $0 <name> [password]"; exit 1; }
PW="${2:-$(head -c 12 /dev/urandom | base64 | tr -d '/+=' | head -c 16)}"
if grep -q "^user $1 " /etc/lean-l2tpd.conf; then echo "user $1 already exists"; exit 1; fi
echo "user $1 $PW" >> /etc/lean-l2tpd.conf
systemctl restart lean-l2tpd
echo "Added user: $1   password: $PW"
