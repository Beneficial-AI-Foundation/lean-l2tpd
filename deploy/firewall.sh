#!/bin/sh
# Idempotent firewall rules for lean-l2tpd. Re-run safely at every start.
set -e
SUBNET="__SUBNET__"
WAN="$(ip -4 route show default | awk '{print $5; exit}')"
ins() { t="$1"; shift; iptables -t "$t" -C "$@" 2>/dev/null || iptables -t "$t" -I "$@"; }
app() { t="$1"; shift; iptables -t "$t" -C "$@" 2>/dev/null || iptables -t "$t" -A "$@"; }

sysctl -q -w net.ipv4.ip_forward=1

# L2TP has no encryption of its own: accept UDP 1701 ONLY when it arrived inside IPsec.
ins filter INPUT -p udp --dport 1701 -j DROP
ins filter INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT
# IKE and NAT-traversal.
ins filter INPUT -p udp --dport 500 -j ACCEPT
ins filter INPUT -p udp --dport 4500 -j ACCEPT
# Let VPN clients reach the internet through this server.
ins filter FORWARD -i l2tp0 -j ACCEPT
ins filter FORWARD -o l2tp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
app nat POSTROUTING -s "$SUBNET" -o "$WAN" -j MASQUERADE
app mangle FORWARD -o l2tp0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
app mangle FORWARD -i l2tp0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
