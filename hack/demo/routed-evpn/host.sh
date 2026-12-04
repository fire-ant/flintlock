#!/bin/sh
# Sets up host $1 with the underlay address $2: the VRF of the segment
# infra, an EVPN bridge with a VXLAN interface for its VNI, and FRR, which
# peers with the route reflector of the rack and announces the routes of
# the microVMs in the VRF as EVPN routes. Runs in a host container.
set -eu

host=$1
underlay=$2

# The VRF of the segment, which flintlock does not create.
ip link add infra type vrf table 100
ip link set infra up

# The L3 VNI of the VRF: a bridge in the VRF, with the VXLAN interface of
# VNI 100 in it. FRR takes the MAC of the bridge as the router MAC.
ip link add br100 type bridge
ip link set br100 addrgenmode none
ip link set br100 master infra
ip link add vxlan100 type vxlan id 100 local "$underlay" dstport 4789 nolearning
ip link set vxlan100 master br100 addrgenmode none
ip link set vxlan100 up
ip link set br100 up

sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
printf 'service integrated-vtysh-config\n' >/etc/frr/vtysh.conf
cat >/etc/frr/frr.conf <<EOF
frr defaults datacenter
hostname host$host
!
vrf infra
 vni 100
exit-vrf
!
router bgp 65000
 bgp router-id $underlay
 no bgp default ipv4-unicast
 neighbor 172.31.0.2 remote-as 65000
 address-family l2vpn evpn
  neighbor 172.31.0.2 activate
  advertise-all-vni
 exit-address-family
exit
!
! The routes that flintlock adds for its microVMs are kernel routes of the
! VRF; FRR announces them as EVPN routes of the L3 VNI.
router bgp 65000 vrf infra
 bgp router-id $underlay
 address-family ipv4 unicast
  redistribute kernel
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
EOF

nohup /usr/lib/frr/docker-start >/var/log/frr.log 2>&1 &
