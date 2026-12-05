package chaindrive

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
)

// Default names of the devices in the network namespace of the microVM.
const (
	DefaultPeerName = "nk0"
	DefaultTapName  = "tap0"
)

const maxInterfaceName = 15

var (
	errInvalidSpec   = errors.New("chaindrive: invalid link specification")
	errInvalidLimits = errors.New("chaindrive: invalid limits")
	errNoSource      = errors.New("chaindrive: the guest has no address or routed prefix")
	errDuplicate     = errors.New("chaindrive: an address or prefix is given twice")
)

// Spec describes the link of one microVM in a routed segment (ADR 1437).
type Spec struct {
	// HostName is the name of the netkit primary on the host.
	HostName string
	// Namespace is the path of the network namespace of the microVM, such
	// as /run/netns/<id>. It must exist.
	Namespace string
	// PeerName and TapName are the names of the netkit peer and of the tap
	// in the namespace of the microVM. Empty means DefaultPeerName and
	// DefaultTapName.
	PeerName string
	TapName  string
	// VRF is the VRF device of a routed segment on the host, or Bridge the bridge of a
	// bridged one: exactly one of them, which must exist. The primary of a routed link is
	// in the VRF, which routes the addresses of the guest to it. The primary of a bridged
	// link is a port of the bridge, and the guest has the neighbours of the segment: it
	// answers ARP and neighbour discovery itself, the link checks that it claims only its
	// own MAC and addresses, and the segment has its routers and DHCP servers, so a bridged
	// link has no Gateway, DHCP or Masquerade.
	VRF    string
	Bridge string
	// LearnPrefixes are the prefixes of a bridged link that the guest may learn addresses of,
	// for a segment of one tenant (ADR 1438): an address of them that the guest claims, in
	// ARP, neighbour discovery or its traffic, is reported to ReadClaims, and becomes a
	// source only when Bind binds it. A guest with them needs no address of its own.
	LearnPrefixes []netip.Prefix
	// GuestMAC is the MAC address of the virtio-net interface of the guest.
	GuestMAC net.HardwareAddr
	// Addresses are the static addresses of the guest. The link routes each
	// of them to the guest, and the guest can send from them.
	Addresses []netip.Addr
	// Shared are virtual IPs that the guest can send from. Routes for them
	// belong to whoever moves them, for example a routing agent that learns
	// them from the guest over BGP. The link does not check them against
	// the addresses of other links: the caller gives a shared address only
	// to the microVMs of the group that holds it.
	Shared []netip.Addr
	// Routed are prefixes that the guest routes, such as a pod network. The
	// link routes them to the guest, and the guest can send from them.
	Routed []netip.Prefix
	// Mark is the tenant mark set on every packet the guest sends.
	Mark Mark
	// Egress is the egress policy. Nil allows every destination except the
	// metadata services of cloud providers.
	Egress *EgressPolicy
	// Gateway is the IPv4 gateway of the guest, in the prefix of the link, such
	// as 10.100.1.1/24. The adapter answers ARP for every address of the
	// prefix but the sources of the guest, so a guest configured with an
	// ordinary address, prefix and default route, as every distribution can
	// be, sends all its traffic to the host. The IPv4 addresses of the guest
	// must be in the prefix. Zero means the link-local gateway GatewayIPv4,
	// which the guest reaches with an on-link route.
	Gateway netip.Prefix
	// DHCP makes the adapter answer DHCP of the guest with its IPv4 address,
	// the prefix and gateway of Gateway, Nameservers and MTU. It needs a
	// Gateway and one IPv4 address.
	DHCP bool
	// MTU is the MTU that DHCP gives the guest; 0 gives none.
	MTU int
	// Nameservers are the IPv4 DNS servers that DHCP gives the guest.
	Nameservers []netip.Addr
	// Masquerade is the masquerade of the network of the link: what the guest
	// sends beyond the prefix of Gateway, out of the uplink of the masquerade,
	// leaves with the address of the masquerade. Nil means none. The link
	// shares the state of the masquerade with the other links of its network.
	Masquerade *Masquerade
	// Limits are the limits of the bandwidth, packets and new connections of the guest. Nil
	// is none. UpdateLimits changes them while the guest runs.
	Limits *Limits
	// IngressRepliesOnly lets the guest get only replies to the connections that it opened,
	// and the ICMP errors about them: nobody can open a connection to it.
	IngressRepliesOnly bool
	// PinDir is a directory in a bpffs that the link pins its programs and
	// maps in, one for each microVM, so that they stay attached and keep
	// their state when the process exits, and Adopt can take them over
	// (ADR 1439). Empty means the link is not pinned: its programs are
	// detached when the process exits.
	PinDir string
}

func (s *Spec) setDefaults() {
	if s.PeerName == "" {
		s.PeerName = DefaultPeerName
	}

	if s.TapName == "" {
		s.TapName = DefaultTapName
	}
}

// validate checks a spec with its defaults set.
func (s *Spec) validate() error {
	if err := s.Limits.validate(); err != nil {
		return err
	}

	segment := struct{ field, value string }{"VRF", s.VRF}
	if s.Bridge != "" {
		segment = struct{ field, value string }{"Bridge", s.Bridge}

		if err := s.validateBridged(); err != nil {
			return err
		}
	}

	for _, name := range []struct{ field, value string }{
		{"HostName", s.HostName}, {"PeerName", s.PeerName}, {"TapName", s.TapName}, segment,
	} {
		if err := validateInterfaceName(name.value); err != nil {
			return fmt.Errorf("%w: %s: %w", errInvalidSpec, name.field, err)
		}
	}

	if s.PeerName == s.TapName {
		return fmt.Errorf("%w: PeerName and TapName are both %q", errInvalidSpec, s.PeerName)
	}

	if s.Namespace == "" {
		return fmt.Errorf("%w: Namespace is required", errInvalidSpec)
	}

	if s.PinDir != "" && !filepath.IsAbs(s.PinDir) {
		return fmt.Errorf("%w: PinDir %q is not an absolute path", errInvalidSpec, s.PinDir)
	}

	if len(s.GuestMAC) != 6 || s.GuestMAC[0]&1 != 0 || slices.Equal(s.GuestMAC, make(net.HardwareAddr, 6)) ||
		slices.Equal(s.GuestMAC, GatewayMAC) {
		return fmt.Errorf("%w: GuestMAC %q must be a unicast MAC other than the gateway's", errInvalidSpec, s.GuestMAC)
	}

	if len(s.Addresses) == 0 && len(s.Routed) == 0 && len(s.LearnPrefixes) == 0 {
		return errNoSource
	}

	if err := s.validateLearnPrefixes(); err != nil {
		return err
	}

	if err := s.validateSources(); err != nil {
		return err
	}

	if err := s.validateGateway(); err != nil {
		return err
	}

	if err := s.Mark.validate(); err != nil {
		return err
	}

	_, err := compileEgress(s.Egress)

	return err
}

// programsOfKind puts the policy programs of the kind of the link in the places of guest_out
// and guest_in, and closes the others, so that the rest of the package needs not know the
// kind.
func (s *Spec) programsOfKind(progs linkbpfPrograms) linkbpfPrograms {
	if s.bridged() {
		_ = progs.GuestOut.Close()
		_ = progs.GuestIn.Close()
		progs.GuestOut, progs.GuestIn = progs.GuestOutL2, progs.GuestInL2
	} else {
		_ = progs.GuestOutL2.Close()
		_ = progs.GuestInL2.Close()
	}

	progs.GuestOutL2, progs.GuestInL2 = nil, nil

	return progs
}

// outName and inName are the names of the policy programs of the kind of the link.
func (s *Spec) outName() string {
	if s.bridged() {
		return "guest_out_l2"
	}

	return "guest_out"
}

func (s *Spec) inName() string {
	if s.bridged() {
		return "guest_in_l2"
	}

	return "guest_in"
}

func (s *Spec) validateLearnPrefixes() error {
	if len(s.LearnPrefixes) == 0 {
		return nil
	}

	if !s.bridged() {
		return fmt.Errorf("%w: only a bridged link learns addresses", errInvalidSpec)
	}

	if len(s.LearnPrefixes) > MaxLearnPrefixes {
		return fmt.Errorf("%w: %d prefixes to learn, at most %d", errInvalidSpec, len(s.LearnPrefixes), MaxLearnPrefixes)
	}

	for _, prefix := range s.LearnPrefixes {
		if err := validatePrefix(prefix); err != nil {
			return err
		}
	}

	return nil
}

// learns reports whether addr is in a prefix that the guest may learn addresses of.
func (s *Spec) learns(addr netip.Addr) bool {
	for _, prefix := range s.LearnPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

// bridged reports whether the link is a port of a bridge.
func (s *Spec) bridged() bool {
	return s.Bridge != ""
}

func (s *Spec) validateBridged() error {
	switch {
	case s.VRF != "":
		return fmt.Errorf("%w: a bridged link has a Bridge, not a VRF", errInvalidSpec)
	case s.Gateway.IsValid(), s.DHCP:
		return fmt.Errorf("%w: a bridged link has no Gateway or DHCP: the segment has its own", errInvalidSpec)
	case s.Masquerade != nil:
		return fmt.Errorf("%w: a bridged link has no Masquerade", errInvalidSpec)
	}

	return nil
}

// guestIPv4 returns the IPv4 address of the guest that DHCP gives it.
func (s *Spec) guestIPv4() (netip.Addr, bool) {
	for _, addr := range s.Addresses {
		if addr.Is4() {
			return addr, true
		}
	}

	return netip.Addr{}, false
}

func (s *Spec) validateGateway() error {
	if !s.Gateway.IsValid() {
		if s.DHCP {
			return fmt.Errorf("%w: DHCP needs a Gateway", errInvalidSpec)
		}

		return nil
	}

	gateway := s.Gateway.Addr()
	if !gateway.Is4() || s.Gateway.Bits() < 1 || s.Gateway.Bits() > 30 || gateway == s.Gateway.Masked().Addr() {
		return fmt.Errorf("%w: Gateway %s must be an IPv4 host address in a prefix of 1 to 30 bits",
			errInvalidSpec, s.Gateway)
	}

	ipv4 := 0

	for _, addr := range s.Addresses {
		if !addr.Is4() {
			continue
		}

		ipv4++

		if !s.Gateway.Contains(addr) || addr == gateway {
			return fmt.Errorf("%w: address %s must be in %s and not its gateway", errInvalidSpec, addr, s.Gateway.Masked())
		}
	}

	if s.DHCP && ipv4 != 1 {
		return fmt.Errorf("%w: DHCP needs one IPv4 address, not %d", errInvalidSpec, ipv4)
	}

	if s.DHCP {
		if _, err := dhcpOptions(s.Gateway, s.MTU, s.Nameservers); err != nil {
			return err
		}
	}

	return nil
}

func (s *Spec) validateSources() error {
	seen := map[netip.Prefix]bool{}

	add := func(prefix netip.Prefix) error {
		if seen[prefix] {
			return fmt.Errorf("%w: %s", errDuplicate, prefix)
		}

		seen[prefix] = true

		return nil
	}

	for _, addr := range slices.Concat(s.Addresses, s.Shared) {
		if err := validateAddress(addr); err != nil {
			return err
		}

		if err := add(hostPrefix(addr)); err != nil {
			return err
		}
	}

	for _, prefix := range s.Routed {
		if err := validatePrefix(prefix); err != nil {
			return err
		}

		if err := add(prefix); err != nil {
			return err
		}
	}

	return nil
}

// The values of the sources map: what the guest owns, and the shared addresses of its group,
// which another guest may hold.
const (
	sourceOwn    uint8 = 1
	sourceShared uint8 = 2
	// sourceLearned is an address that the guest learned and Bind bound (ADR 1438).
	sourceLearned uint8 = 3
)

// sources returns the prefixes the guest can send from, with their values in the sources map.
func (s *Spec) sources() map[netip.Prefix]uint8 {
	sources := make(map[netip.Prefix]uint8, len(s.Addresses)+len(s.Shared)+len(s.Routed))

	for _, addr := range s.Addresses {
		sources[hostPrefix(addr)] = sourceOwn
	}

	for _, addr := range s.Shared {
		sources[hostPrefix(addr)] = sourceShared
	}

	for _, prefix := range s.Routed {
		sources[prefix] = sourceOwn
	}

	return sources
}

// routes returns the prefixes the link routes to the guest. Shared addresses
// are routed by whoever moves them.
func (s *Spec) routes() []netip.Prefix {
	if s.bridged() {
		return nil
	}

	routes := make([]netip.Prefix, 0, len(s.Addresses)+len(s.Routed))

	for _, addr := range s.Addresses {
		routes = append(routes, hostPrefix(addr))
	}

	return append(routes, s.Routed...)
}

func validateInterfaceName(name string) error {
	switch {
	case name == "", len(name) > maxInterfaceName:
		return fmt.Errorf("%q must have 1 to %d bytes", name, maxInterfaceName)
	case name == "." || name == "..":
		return fmt.Errorf("%q is not a valid name", name)
	case strings.ContainsAny(name, "/: \t\n"):
		return fmt.Errorf("%q contains a character that is not allowed", name)
	}

	return nil
}

// Limits are the limits of the traffic of a guest; zero is no limit. The bandwidth is paced:
// a packet leaves at the earliest time that the bandwidth allows, and one that would leave
// more than two seconds ahead is dropped. Packets and new connections a second are token
// buckets that hold a second of tokens, and drop what finds none.
type Limits struct {
	// OutBitsPerSecond is the bandwidth that the guest sends at.
	OutBitsPerSecond uint64
	// InBitsPerSecond is the bandwidth that the guest gets at.
	InBitsPerSecond uint64
	// PacketsPerSecond is the packets that the guest sends a second.
	PacketsPerSecond uint32
	// ConnectionsPerSecond is the connections that the guest opens a second: TCP SYNs, and
	// UDP and ICMP echo to a destination that it has not sent to lately.
	ConnectionsPerSecond uint32
}

// minBitsPerSecond is the least bandwidth a limit can have: a packet of 64 KiB then leaves
// within the two seconds of the horizon.
const minBitsPerSecond = 64 << 10 * 8 / 2

func (l *Limits) validate() error {
	if l == nil {
		return nil
	}

	for _, bits := range []uint64{l.OutBitsPerSecond, l.InBitsPerSecond} {
		if bits != 0 && bits < minBitsPerSecond {
			return fmt.Errorf("%w: a bandwidth of %d bits a second is less than %d", errInvalidLimits, bits, minBitsPerSecond)
		}
	}

	return nil
}
