#!/bin/bash
# Restrict the dedicated honeypot lab interface to the decoy port and replies.
set -euo pipefail
iface=$(ip -o link | awk '/52:54:00:73:64:22/ {gsub(":", "", $2); print $2}')
test -n "$iface"
sysctl -qw "net.ipv6.conf.$iface.disable_ipv6=1"
for chain in HP_LAB_INPUT HP_LAB_FORWARD HP_LAB_OUTPUT; do
    iptables -w -N "$chain" 2>/dev/null || true
    iptables -w -F "$chain"
    iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
done
iptables -w -A HP_LAB_INPUT -s 10.88.0.3 -d 10.88.0.2 -p tcp --dport 8080 -j RETURN
iptables -w -A HP_LAB_INPUT -j REJECT
iptables -w -A HP_LAB_FORWARD -s 10.88.0.3 -p tcp --dport 8080 -m conntrack --ctorigdst 10.88.0.2 --ctorigdstport 8080 -j RETURN
iptables -w -A HP_LAB_FORWARD -j REJECT
iptables -w -A HP_LAB_OUTPUT -j REJECT
iptables -w -C INPUT -i "$iface" -j HP_LAB_INPUT 2>/dev/null || iptables -w -I INPUT 1 -i "$iface" -j HP_LAB_INPUT
iptables -w -C DOCKER-USER -i "$iface" -j HP_LAB_FORWARD 2>/dev/null || iptables -w -I DOCKER-USER 1 -i "$iface" -j HP_LAB_FORWARD
iptables -w -C OUTPUT -o "$iface" -j HP_LAB_OUTPUT 2>/dev/null || iptables -w -I OUTPUT 1 -o "$iface" -j HP_LAB_OUTPUT
iptables -w -C DOCKER-USER -o "$iface" -j HP_LAB_OUTPUT 2>/dev/null || iptables -w -I DOCKER-USER 1 -o "$iface" -j HP_LAB_OUTPUT
