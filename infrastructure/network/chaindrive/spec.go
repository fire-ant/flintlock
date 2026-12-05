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
	errInvalidSpec = errors.New("chaindrive: invalid link specification")
	errNoSource    = errors.New("chaindrive: the guest has no address or routed prefix")
	errDuplicate   = errors.New("chaindrive: an address or prefix is given twice")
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
	// VRF is the VRF device of the segment on the host. It must exist.
	VRF string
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
	for _, name := range []struct{ field, value string }{
		{"HostName", s.HostName}, {"PeerName", s.PeerName}, {"TapName", s.TapName}, {"VRF", s.VRF},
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

	if len(s.Addresses) == 0 && len(s.Routed) == 0 {
		return errNoSource
	}

	if err := s.validateSources(); err != nil {
		return err
	}

	if err := s.Mark.validate(); err != nil {
		return err
	}

	_, err := compileEgress(s.Egress)

	return err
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

// sources returns the prefixes the guest can send from.
func (s *Spec) sources() []netip.Prefix {
	sources := make([]netip.Prefix, 0, len(s.Addresses)+len(s.Shared)+len(s.Routed))

	for _, addr := range slices.Concat(s.Addresses, s.Shared) {
		sources = append(sources, hostPrefix(addr))
	}

	return append(sources, s.Routed...)
}

// routes returns the prefixes the link routes to the guest. Shared addresses
// are routed by whoever moves them.
func (s *Spec) routes() []netip.Prefix {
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
