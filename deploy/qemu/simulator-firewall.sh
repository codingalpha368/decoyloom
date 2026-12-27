#!/bin/bash
# Restrict simulator traffic to the decoy link and public service egress.
set -euo pipefail
chain=AI_SIM_EGRESS
iptables -w -N "$chain" 2>/dev/null || true
iptables -w -F "$chain"
iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -w -A "$chain" -o lo -j RETURN
iptables -w -A "$chain" -o lab -d 10.88.0.2 -p tcp --dport 8080 -j RETURN
iptables -w -A "$chain" -o lab -j REJECT
iptables -w -A "$chain" -o management -p udp --dport 67 -j RETURN
iptables -w -A "$chain" -o management -d 10.78.0.53 -p udp --dport 53 -j RETURN
iptables -w -A "$chain" -o management -d 10.78.0.53 -p tcp --dport 53 -j RETURN
for prefix in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
    iptables -w -A "$chain" -d "$prefix" -j REJECT
done
iptables -w -A "$chain" -o management -p tcp -m multiport --dports 80,443 -j RETURN
iptables -w -A "$chain" -o management -p udp --dport 123 -j RETURN
iptables -w -A "$chain" -j REJECT
iptables -w -C OUTPUT -j "$chain" 2>/dev/null || iptables -w -I OUTPUT 1 -j "$chain"
sysctl -qw net.ipv4.ip_forward=0
sysctl -qw net.ipv6.conf.all.disable_ipv6=1
sysctl -qw net.ipv6.conf.default.disable_ipv6=1
