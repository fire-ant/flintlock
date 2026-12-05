package chaindrive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// dhcpOptionsLen is DHCP_OPTIONS_LEN of the programs: the options of a reply, padded.
const dhcpOptionsLen = 64

// dhcpLease is the lease time that the adapter gives. The guest renews it by unicast to the
// gateway, which the adapter answers too.
const dhcpLease = 24 * 60 * 60

// maxNameservers is the number of DNS servers that fit in the options of a reply.
const maxNameservers = 3

// DHCP options (RFC 2132).
const (
	dhcpOptSubnetMask  = 1
	dhcpOptRouter      = 3
	dhcpOptDNS         = 6
	dhcpOptMTU         = 26
	dhcpOptLeaseTime   = 51
	dhcpOptMessageType = 53
	dhcpOptServerID    = 54
	dhcpOptEnd         = 255
)

var errDHCP = errors.New("chaindrive: invalid DHCP configuration")

// dhcpOptions builds the options of the replies of the adapter: the message type first, at
// index 2, which the program sets for each reply, then the server, the lease, the mask and
// router of the on-link prefix, the DNS servers and the MTU of the guest.
func dhcpOptions(gateway netip.Prefix, mtu int, nameservers []netip.Addr) ([dhcpOptionsLen]uint8, error) {
	var options [dhcpOptionsLen]uint8

	if !gateway.Addr().Is4() || gateway.Bits() < 1 || gateway.Bits() > 30 {
		return options, fmt.Errorf("%w: gateway %s must be IPv4 in a prefix of 1 to 30 bits", errDHCP, gateway)
	}

	if len(nameservers) > maxNameservers {
		return options, fmt.Errorf("%w: %d DNS servers, at most %d", errDHCP, len(nameservers), maxNameservers)
	}

	if mtu != 0 && (mtu < 68 || mtu > 65535) {
		return options, fmt.Errorf("%w: MTU %d out of range", errDHCP, mtu)
	}

	gw := gateway.Addr().As4()
	mask := netipMask(gateway.Bits())

	opts := []byte{dhcpOptMessageType, 1, 0}
	opts = append(opts, dhcpOptServerID, 4)
	opts = append(opts, gw[:]...)
	opts = append(opts, dhcpOptLeaseTime, 4)
	opts = binary.BigEndian.AppendUint32(opts, dhcpLease)
	opts = append(opts, dhcpOptSubnetMask, 4)
	opts = append(opts, mask[:]...)
	opts = append(opts, dhcpOptRouter, 4)
	opts = append(opts, gw[:]...)

	if len(nameservers) > 0 {
		opts = append(opts, dhcpOptDNS, byte(4*len(nameservers)))

		for _, ns := range nameservers {
			if !ns.Is4() {
				return options, fmt.Errorf("%w: DNS server %s is not IPv4", errDHCP, ns)
			}

			addr := ns.As4()
			opts = append(opts, addr[:]...)
		}
	}

	if mtu != 0 {
		opts = append(opts, dhcpOptMTU, 2)
		opts = binary.BigEndian.AppendUint16(opts, uint16(mtu))
	}

	opts = append(opts, dhcpOptEnd)
	copy(options[:], opts)

	return options, nil
}

func netipMask(bits int) [4]byte {
	var mask [4]byte

	binary.BigEndian.PutUint32(mask[:], ^uint32(0)<<(32-bits))

	return mask
}
