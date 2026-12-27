#!/bin/bash
# Apply only this guest's external-interface egress policy; preserve existing chains.
set -euo pipefail
iface=${1:-ens2}
chain=DECOYLOOM_EGRESS
iptables -w -N "$chain" 2>/dev/null || true
iptables -w -F "$chain"
iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -w -A "$chain" -p udp --dport 67 -j RETURN
iptables -w -A "$chain" -d 10.77.0.53 -p udp --dport 53 -j RETURN
iptables -w -A "$chain" -d 10.77.0.53 -p tcp --dport 53 -j RETURN
for prefix in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
    iptables -w -A "$chain" -d "$prefix" -j REJECT
done
# Public HTTPS/HTTP for TypeSafe and OS maintenance; public NTP for the guest clock.
iptables -w -A "$chain" -p tcp -m multiport --dports 80,443 -j RETURN
iptables -w -A "$chain" -p udp --dport 123 -j RETURN
iptables -w -A "$chain" -j REJECT
iptables -w -C OUTPUT -o "$iface" -j "$chain" 2>/dev/null || iptables -w -I OUTPUT 1 -o "$iface" -j "$chain"
iptables -w -C DOCKER-USER -o "$iface" -j "$chain" 2>/dev/null || iptables -w -I DOCKER-USER 1 -o "$iface" -j "$chain"
