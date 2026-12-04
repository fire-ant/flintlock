#!/bin/sh
# Configures the top-of-rack switch: an EVPN route reflector for the hosts
# of the rack. It forwards no VXLAN itself: the hosts send it to each other.
set -eu

sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
printf 'service integrated-vtysh-config\n' >/etc/frr/vtysh.conf
cat >/etc/frr/frr.conf <<'EOF'
frr defaults datacenter
hostname tor
!
router bgp 65000
 bgp router-id 172.31.0.2
 no bgp default ipv4-unicast
 neighbor hosts peer-group
 neighbor hosts remote-as 65000
 neighbor 172.31.0.11 peer-group hosts
 neighbor 172.31.0.12 peer-group hosts
 address-family l2vpn evpn
  neighbor hosts activate
  neighbor hosts route-reflector-client
 exit-address-family
exit
EOF

nohup /usr/lib/frr/docker-start >/var/log/frr.log 2>&1 &
