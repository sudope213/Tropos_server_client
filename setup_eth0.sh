#!/bin/bash
# configure_eth0.sh
# Flush IPs, set new IP, bring interface up, then show config.
IFACE="eth0"
IPADDR="10.0.0.8/24"
# Must be run as root
if [ "$EUID" -ne 0 ]; then
 echo "Please run as root, e.g.: sudo $0"
 exit 1
fi
ip addr flush dev "$IFACE"
ip addr add "$IPADDR" dev "$IFACE"
ip link set "$IFACE" up
# Show result
ifconfig "$IFACE"
