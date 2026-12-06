package links

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
)

const (
	// hostPrefix starts the names of the netkit primaries of flintlock on the host.
	hostPrefix       = "flnk"
	maxInterfaceName = 15
	// maxNameservers is the number of DNS servers that DHCP gives the guest.
	maxNameservers = 3
	// MasqueradePinPrefix starts the names of the pin directories of masquerades, which no
	// UID starts with.
	MasqueradePinPrefix = "_masquerade-"
)

var (
	errUnknownNetwork  = errors.New("unknown network")
	errNoAddress       = errors.New("an interface on a network needs a static address")
	errNotOurs         = errors.New("not a netkit primary of flintlock")
	errNeedsDHCP       = errors.New("a guest that flintlockd does not configure needs DHCP")
	errNeedsGateway    = errors.New("an IPv4 guest of a routed network needs the gateway of its network")
	errNotTheNetwork   = errors.New("the interface does not match its network")
	errNoFreeAddress   = errors.New("no free address in the prefix of the network")
	errNoMasquerade    = errors.New("the network has no masquerade")
	errInvalidSource   = errors.New("invalid source of the guest")
	errNotHeld         = errors.New("the service does not hold the link")
	errAllocatedPrefix = errors.New("the network allocates the addresses of this prefix")
)

// New returns the service of the networks in cfg.
func New(cfg *Config) ports.LinkService {
	s := &service{
		networks:     map[string]Network{},
		namespaceDir: cfg.NamespaceDir,
		pinRoot:      cfg.PinRoot,
		links:        map[string]*chaindrive.Link{},
		masquerades:  map[string]*chaindrive.Masquerade{},
		proxies:      map[string]*dnsProxy{},
		eventsState:  eventsState{hubs: map[string]*eventHub{}},
		learning:     learning{learners: map[string]*learner{}},
	}

	if s.namespaceDir == "" {
		s.namespaceDir = DefaultNamespaceDir
	}

	if s.pinRoot == "" {
		s.pinRoot = DefaultPinRoot
	}

	for _, network := range cfg.Networks {
		s.networks[network.Name] = network
	}

	return s
}

type service struct {
	networks     map[string]Network
	namespaceDir string
	pinRoot      string

	// allocMu serialises the allocations of addresses with the routes of their links.
	allocMu sync.Mutex

	masqMu      sync.Mutex
	masquerades map[string]*chaindrive.Masquerade

	proxiesMu sync.Mutex
	proxies   map[string]*dnsProxy

	eventsState

	learning

	mu sync.Mutex
	// links are the links this process built, by the name of their primary. Their programs
	// stay attached while the service holds them.
	links map[string]*chaindrive.Link
}

// Attach builds the link of an interface, in a new network namespace of its microVM.
// What an earlier attach of the microVM left behind, such as one that flintlockd did not
// record before it stopped, is removed first: the primary, which has the name of the
// microVM, with its route, and the namespace.
func (s *service) Attach(ctx context.Context, input ports.LinkAttachInput) (*ports.LinkAttachment, error) {
	logger := attachLogger(ctx, input)

	network, ok := s.networks[input.Network]
	if !ok {
		return nil, fmt.Errorf("%w %q", errUnknownNetwork, input.Network)
	}

	allocated, unlock, err := s.allocateFor(network, &input)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// A guest of a bridged network that learns its addresses needs none of its own.
	addr, err := guestAddress(input)
	if err != nil && (!errors.Is(err, errNoAddress) || !network.bridged() || len(input.LearnPrefixes) == 0) {
		return nil, err
	}

	mac, err := guestMAC(input.MAC, input.VMID.UID())
	if err != nil {
		return nil, err
	}

	provider := providerOf(network)

	guest, err := provider.guest(network, input, addr)
	if err != nil {
		return nil, err
	}

	if err := needsProxy(network, guest.egress); err != nil {
		return nil, err
	}

	if network.bridged() {
		if err := s.checkBridgedAddresses(network, hostNameFor(input.VMID.UID()), guest.addresses(addr), guest); err != nil {
			return nil, err
		}
	}

	egress, masquerade, err := s.outside(network, guest)
	if err != nil {
		return nil, err
	}

	// A guest without an IPv4 address has no masquerade.
	if len(input.PortForwards) > 0 && !guest.masquerade {
		return nil, fmt.Errorf("%w: port forwards need the masquerade of network %s and an IPv4 address",
			errNoMasquerade, network.Name)
	}

	uid := input.VMID.UID()
	hostName := hostNameFor(uid)
	namespace := s.namespacePath(uid)
	spec := chaindrive.Spec{
		HostName:   hostName,
		Namespace:  namespace,
		GuestMAC:   mac,
		Addresses:  guest.addresses(addr),
		Shared:     guest.shared,
		Routed:     guest.routed,
		Mark:       network.Mark,
		PinDir:     s.pinDir(uid),
		Egress:     egress,
		Masquerade: masquerade,

		IngressRepliesOnly: guest.repliesOnly,
		Limits:             limitsOf(input.RateLimit),
	}
	provider.segment(&spec, network, guest)

	attachment := guest.attachment(hostName, namespace, mac, allocated)
	attachment.Bridged = network.bridged()

	adopted, err := s.adopt(spec)
	if err != nil {
		return nil, err
	}

	if adopted {
		logger.Infof("adopted the pinned %s link %s", kindName(network), hostName)

		if err := s.setIndex(attachment); err != nil {
			return nil, err
		}

		return attachment, s.connect(network, uid, addr, attachment.Index, guest, input.PortForwards)
	}

	if err := s.build(spec, uid, attachment); err != nil {
		return nil, err
	}

	return attachment, s.connect(network, uid, addr, attachment.Index, guest, input.PortForwards)
}

// connect gives an attached guest what its network serves it apart from its link: the DNS
// proxy, and the port forwards of the masquerade.
func (s *service) connect(
	network Network, uid string, addr netip.Addr, index int, guest guest, forwards []models.PortForward,
) error {
	if err := s.useProxy(network, uid, guest.addresses(addr), guest.egress); err != nil {
		return err
	}

	if err := s.startLearning(network, uid, guest.addresses(addr), guest); err != nil {
		return err
	}

	if len(forwards) == 0 {
		return nil
	}

	masquerade, err := s.masqueradeOf(network)
	if err != nil {
		return err
	}

	for _, forward := range forwards {
		protocol := chaindrive.ProtocolTCP
		if forward.Protocol == models.ProtocolUDP {
			protocol = chaindrive.ProtocolUDP
		}

		err := masquerade.Forward(chaindrive.PortForward{
			Protocol: protocol, Port: forward.Port, Guest: addr, GuestPort: forward.GuestPort, PrimaryIndex: index,
		})
		if err != nil {
			return fmt.Errorf("forwarding port %s/%d: %w", forward.Protocol, forward.Port, err)
		}
	}

	return nil
}

// build builds the link of spec in a new namespace, for a microVM whose link was not pinned.
func (s *service) build(spec chaindrive.Spec, uid string, attachment *ports.LinkAttachment) error {
	hostName, namespace := spec.HostName, spec.Namespace

	if err := s.removeLink(uid, hostName); err != nil {
		return err
	}

	if err := removeNamespace(namespace); err != nil {
		return err
	}

	if err := createNamespace(namespace); err != nil {
		return err
	}

	link, err := chaindrive.Create(spec)
	if err != nil {
		return errors.Join(fmt.Errorf("building the link: %w", err), removeNamespace(namespace))
	}

	s.hold(hostName, link)

	if err := s.setIndex(attachment); err != nil {
		return errors.Join(err, s.removeLink(uid, hostName), removeNamespace(namespace))
	}

	return nil
}

// useProxy lets the guest of a microVM use the DNS proxy of its network, with the rules by
// name of its policy.
func (s *service) useProxy(network Network, uid string, addrs []netip.Addr, egress egressPolicy) error {
	if !network.DNSProxy.IsValid() {
		return nil
	}

	rules, err := egress.names()
	if err != nil {
		return err
	}

	proxy, err := s.proxyOf(network)
	if err != nil {
		return err
	}

	s.mu.Lock()
	link := s.links[hostNameFor(uid)]
	s.mu.Unlock()

	proxy.register(uid, addrs, link, rules)

	return nil
}

// outside returns how the guest reaches the outside: its egress policy, and the masquerade
// of the network when the guest has it.
func (s *service) outside(network Network, guest guest) (*chaindrive.EgressPolicy, *chaindrive.Masquerade, error) {
	egress, err := guest.egress.policy()
	if err != nil || !guest.masquerade {
		return egress, nil, err
	}

	masquerade, err := s.masqueradeOf(network)

	return egress, masquerade, err
}

// adopt takes over the link that an earlier flintlockd pinned for spec, and reports whether
// there was one. A pinned link that does not match spec is left as it is while its primary
// is there, since a running microVM may use it: the error names what does not match. Pins
// whose primary is gone, such as after the host lost its devices, are removed.
func (s *service) adopt(spec chaindrive.Spec) (bool, error) {
	entries, err := os.ReadDir(spec.PinDir)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(entries) == 0) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("reading pin directory %s: %w", spec.PinDir, err)
	}

	link, adoptErr := chaindrive.Adopt(spec)
	if adoptErr == nil {
		s.hold(spec.HostName, link)

		return true, nil
	}

	if _, err := netlink.LinkByName(spec.HostName); err == nil {
		return false, fmt.Errorf("adopting the pinned link %s: %w", spec.HostName, adoptErr)
	}

	if err := os.RemoveAll(spec.PinDir); err != nil {
		return false, fmt.Errorf("removing the pins of a link that is gone, %s: %w", spec.PinDir, err)
	}

	return false, nil
}

func (s *service) hold(hostName string, link *chaindrive.Link) {
	s.mu.Lock()
	s.links[hostName] = link
	s.mu.Unlock()
}

// Holds reports whether the service holds the link with the primary hostName.
func (s *service) Holds(_ context.Context, hostName string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, held := s.links[hostName]

	return held
}

func (s *service) setIndex(attachment *ports.LinkAttachment) error {
	primary, err := netlink.LinkByName(attachment.HostDeviceName)
	if err != nil {
		return fmt.Errorf("finding the netkit primary %s: %w", attachment.HostDeviceName, err)
	}

	attachment.Index = primary.Attrs().Index

	return nil
}

// Detach removes the link of an interface and the network namespace of its microVM.
// A link that the service does not hold, such as one from before a restart, is removed by
// the name of its primary: its routes go with it, and its peer and tap with the namespace.
func (s *service) Detach(_ context.Context, input ports.LinkDetachInput) error {
	var errs []error

	if input.HostDeviceName != "" {
		errs = append(errs, s.removeLink(input.VMID.UID(), input.HostDeviceName))
	}

	if input.Namespace != "" {
		errs = append(errs, removeNamespace(input.Namespace))
	}

	return errors.Join(errs...)
}

// Exists reports whether the primary of the link named in input, the pins of the link of its
// microVM, or the network namespace named in input, is on the host. Empty fields are not
// checked.
func (s *service) Exists(_ context.Context, input ports.LinkDetachInput) (bool, error) {
	if input.HostDeviceName != "" {
		_, err := netlink.LinkByName(input.HostDeviceName)
		if err == nil {
			return true, nil
		}

		if !errors.As(err, &netlink.LinkNotFoundError{}) {
			return false, fmt.Errorf("finding the netkit primary %s: %w", input.HostDeviceName, err)
		}
	}

	if dir := s.pinDir(input.VMID.UID()); dir != "" {
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) > 0 {
			return true, nil
		}
	}

	if input.Namespace != "" {
		_, err := os.Lstat(input.Namespace)
		if err == nil {
			return true, nil
		}

		if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("finding network namespace %s: %w", input.Namespace, err)
		}
	}

	return false, nil
}

// Sweep removes the links of microVMs that no longer exist: for each pin directory of a
// microVM whose UID is not in live, the link, its pins and the namespace of the microVM.
// The caller lists live from the repository of the microVMs, with those marked deleted, before
// any microVM can be created, and does not sweep if the list fails.
func (s *service) Sweep(ctx context.Context, live []string) error {
	logger := log.GetLogger(ctx).WithField("service", "network_link")

	pinned, err := chaindrive.ListPinned(s.pinRoot)
	if err != nil {
		return err
	}

	errs := make([]error, 0, len(pinned))

	for _, uid := range pinned {
		// The filters of the uplinks are pinned beside the links too, and ReconcileFilters
		// owns them.
		if strings.HasPrefix(uid, FilterPinPrefix) {
			continue
		}

		// The masquerades of networks are pinned beside the links, under names that no UID
		// has. Those of networks that no longer have one go.
		if network, ok := strings.CutPrefix(uid, MasqueradePinPrefix); ok {
			if configured, ok := s.networks[network]; !ok || configured.Masquerade == nil {
				logger.Infof("removing the masquerade of network %s, which no longer has one", network)
				errs = append(errs, chaindrive.DeletePinnedMasquerade(filepath.Join(s.pinRoot, uid)))
			}

			continue
		}

		if slices.Contains(live, uid) {
			continue
		}

		logger.Infof("removing the link of microvm %s, which no longer exists", uid)

		errs = append(errs, s.removeLink(uid, hostNameFor(uid)), removeNamespace(s.namespacePath(uid)))
	}

	return errors.Join(errs...)
}

// removeLink removes the link of a microVM whose primary has name: the link that the
// service holds, the pins of one that it does not hold, and a primary of flintlock by that
// name. The pins go first, so the pair drops the traffic of the microVM until it is gone.
func (s *service) removeLink(uid, name string) error {
	s.proxiesMu.Lock()
	for _, proxy := range s.proxies {
		proxy.unregister(uid)
	}
	s.proxiesMu.Unlock()

	s.stopLearning(name)

	// The masquerades forget the connections of the link first, so that a late reply cannot
	// reach a guest that gets its address later.
	if primary, err := netlink.LinkByName(name); err == nil {
		if err := s.forget(primary.Attrs().Index); err != nil {
			return err
		}
	}

	s.mu.Lock()
	link, held := s.links[name]
	delete(s.links, name)
	s.mu.Unlock()

	var errs []error
	if held {
		errs = append(errs, link.Delete())
	}

	if dir := s.pinDir(uid); dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("removing pin directory %s: %w", dir, err))
		}
	}

	return errors.Join(append(errs, deleteLinkByName(name))...)
}

func (s *service) namespacePath(uid string) string {
	return filepath.Join(s.namespaceDir, "flintlock-"+uid)
}

// pinDir is the directory of the pins of the link of a microVM, or "" without a UID, so that
// no caller can take the pin root for the directory of one microVM.
func (s *service) pinDir(uid string) string {
	if uid == "" {
		return ""
	}

	return filepath.Join(s.pinRoot, uid)
}

// deleteLinkByName deletes the netkit primary of flintlock with name, if there is one. It
// refuses a device of another kind or name.
func deleteLinkByName(name string) error {
	link, err := netlink.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("finding the netkit primary %s: %w", name, err)
	}

	if _, netkit := link.(*netlink.Netkit); !netkit || !strings.HasPrefix(name, hostPrefix) {
		return fmt.Errorf("%w: %s is a %s device", errNotOurs, name, link.Type())
	}

	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("deleting the netkit primary %s: %w", name, err)
	}

	return nil
}

// guestAddress returns the address of the guest. The prefix length of the API does not
// apply: the link routes the single address.
// UpdateEgress puts the policy of the spec of an interface in place on its link, or the
// policy of its network for none, and returns it as the status records it.
func (s *service) UpdateEgress(_ context.Context, input ports.LinkPolicyInput) (string, error) {
	network, ok := s.networks[input.Network]
	if !ok {
		return "", fmt.Errorf("%w %q", errUnknownNetwork, input.Network)
	}

	egress := network.Egress
	if input.Policy != nil {
		egress = egressFromModel(input.Policy).withDNS(network.resolvers()).withOwnPrefixes(network)
	}

	if err := needsProxy(network, egress); err != nil {
		return "", err
	}

	policy, err := egress.policy()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	link, held := s.links[input.HostDeviceName]
	s.mu.Unlock()

	if !held {
		return "", fmt.Errorf("%w: %s", errNotHeld, input.HostDeviceName)
	}

	if err := link.UpdateEgress(policy); err != nil {
		return "", fmt.Errorf("updating the egress policy of %s: %w", input.HostDeviceName, err)
	}

	if network.DNSProxy.IsValid() {
		rules, err := egress.names()
		if err != nil {
			return "", err
		}

		proxy, err := s.proxyOf(network)
		if err != nil {
			return "", err
		}

		proxy.setRules(input.VMID.UID(), rules)
	}

	return egress.String(), nil
}

// UpdateLimits puts the rate limit of the spec of an interface in place on its link.
func (s *service) UpdateLimits(_ context.Context, input ports.LinkLimitsInput) error {
	s.mu.Lock()
	link, held := s.links[input.HostDeviceName]
	s.mu.Unlock()

	if !held {
		return fmt.Errorf("%w: %s", errNotHeld, input.HostDeviceName)
	}

	if err := link.UpdateLimits(limitsOf(input.RateLimit)); err != nil {
		return fmt.Errorf("updating the rate limit of %s: %w", input.HostDeviceName, err)
	}

	return nil
}

// limitsOf returns the limits of a link for the rate limit of an interface.
func limitsOf(limit *models.RateLimit) *chaindrive.Limits {
	if limit.IsZero() {
		return nil
	}

	return &chaindrive.Limits{
		OutBitsPerSecond: limit.EgressBitsPerSecond, InBitsPerSecond: limit.IngressBitsPerSecond,
		PacketsPerSecond: limit.EgressPacketsPerSecond, ConnectionsPerSecond: limit.NewConnectionsPerSecond,
	}
}

// masqueradeOf returns the masquerade of a network, which it builds, or takes over from an
// earlier flintlockd, the first time.
func (s *service) masqueradeOf(network Network) (*chaindrive.Masquerade, error) {
	// The masquerade is frozen in the link of a guest that has it, so the guest cannot be
	// adopted without it.
	if network.Masquerade == nil {
		return nil, fmt.Errorf("%w: a guest of network %s was attached with its masquerade; "+
			"give the network masquerade= again, or create the microVM again", errNoMasquerade, network.Name)
	}

	s.masqMu.Lock()
	defer s.masqMu.Unlock()

	if m, ok := s.masquerades[network.Name]; ok {
		return m, nil
	}

	address := network.Masquerade.Address
	if !address.IsValid() {
		var err error
		if address, err = firstIPv4(network.Masquerade.Uplink); err != nil {
			return nil, err
		}
	}

	m, err := chaindrive.NewMasquerade(chaindrive.MasqueradeSpec{
		Uplink: network.Masquerade.Uplink, Address: address, VRF: network.VRF, Prefix6: network.Prefix6,
		PinDir: s.masqueradePinDir(network),
	})
	if err != nil {
		return nil, fmt.Errorf("the masquerade of network %s: %w", network.Name, err)
	}

	s.masquerades[network.Name] = m

	return m, nil
}

func (s *service) masqueradePinDir(network Network) string {
	return filepath.Join(s.pinRoot, MasqueradePinPrefix+network.Name)
}

// forget makes every pinned masquerade forget the connections of the link with the primary
// index. A masquerade that the service does not hold is reached through its pins, so a detach
// needs neither its uplink nor the network that it was built for.
func (s *service) forget(index int) error {
	pinned, err := chaindrive.ListPinned(s.pinRoot)
	if err != nil {
		return err
	}

	errs := make([]error, 0, len(pinned))

	for _, name := range pinned {
		network, ok := strings.CutPrefix(name, MasqueradePinPrefix)
		if !ok {
			continue
		}

		s.masqMu.Lock()
		m, held := s.masquerades[network]
		s.masqMu.Unlock()

		if held {
			errs = append(errs, m.Forget(index))
		} else {
			errs = append(errs, chaindrive.ForgetPinned(filepath.Join(s.pinRoot, name), index))
		}
	}

	return errors.Join(errs...)
}

func firstIPv4(device string) (netip.Addr, error) {
	uplink, err := netlink.LinkByName(device)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("finding uplink %s: %w", device, err)
	}

	addrs, err := netlink.AddrList(uplink, netlink.FAMILY_V4)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: uplink %s has no IPv4 address", errNoMasquerade, device)
	}

	addr, _ := netip.AddrFromSlice(addrs[0].IP)

	return addr.Unmap(), nil
}

// allocateFor allocates an address for an interface without one, on a network that
// allocates, and returns it, or "" for an interface with an address. The address is free
// until the link routes it, so allocations wait for each other: the caller calls unlock once
// it has built the link.
func (s *service) allocateFor(network Network, input *ports.LinkAttachInput) (string, func(), error) {
	needs4 := input.Address == "" && network.Allocate
	// A guest gets an IPv6 address when it is new: one attached before the network had a
	// prefix keeps what it got.
	needs6 := input.Address6 == "" && !input.Recorded && network.Prefix6.IsValid() &&
		!strings.Contains(string(input.Address), ":")

	if !needs4 && !needs6 {
		return "", func() {}, nil
	}

	s.allocMu.Lock()

	var allocated string

	if needs4 {
		prefix, err := s.allocate(network, input.VMID.UID())
		if err != nil {
			s.allocMu.Unlock()

			return "", nil, err
		}

		input.Address = models.IPAddressCIDR(prefix.String())
		allocated = prefix.String()
	}

	if needs6 {
		addr, err := s.allocate6(network, input.VMID.UID())
		if err != nil {
			s.allocMu.Unlock()

			return "", nil, err
		}

		input.Address6 = addr.String()
	}

	return allocated, s.allocMu.Unlock, nil
}

// allocate returns an address of the prefix of the gateway of a network for the microVM with
// uid: the address of its link, if an earlier attach built one, or the first address that no
// route of the VRF of the network has, but the gateway and the first and last addresses.
// allocate6 allocates an IPv6 address of the prefix of a network that no route of its VRF
// has, or the address of the link of the microVM that has one.
func (s *service) allocate6(network Network, uid string) (netip.Addr, error) {
	table, err := vrfTable(network.VRF)
	if err != nil {
		return netip.Addr{}, err
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: int(table)},
		netlink.RT_FILTER_TABLE)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("listing the routes of VRF %s: %w", network.VRF, err)
	}

	ownIndex := 0
	if primary, err := netlink.LinkByName(hostNameFor(uid)); err == nil {
		ownIndex = primary.Attrs().Index
	}

	used := map[netip.Addr]bool{}

	for _, route := range routes {
		dst, ok := netipPrefix(route.Dst)
		if !ok || dst.Bits() != 128 || !network.Prefix6.Contains(dst.Addr()) {
			continue
		}

		if ownIndex != 0 && route.LinkIndex == ownIndex {
			return dst.Addr(), nil
		}

		used[dst.Addr()] = true
	}

	// The first address of the prefix is the anycast address of its routers.
	for addr := network.Prefix6.Addr().Next(); network.Prefix6.Contains(addr); addr = addr.Next() {
		if !used[addr] {
			return addr, nil
		}
	}

	return netip.Addr{}, fmt.Errorf("%w: %s", errNoFreeAddress, network.Prefix6)
}

func vrfTable(name string) (uint32, error) {
	vrf, err := netlink.LinkByName(name)
	if err != nil {
		return 0, fmt.Errorf("finding VRF %s: %w", name, err)
	}

	table, ok := vrf.(*netlink.Vrf)
	if !ok {
		return 0, fmt.Errorf("%s is a %s, not a VRF", name, vrf.Type())
	}

	return table.Table, nil
}

func (s *service) allocate(network Network, uid string) (netip.Prefix, error) {
	vrf, err := netlink.LinkByName(network.VRF)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("finding VRF %s: %w", network.VRF, err)
	}

	table, ok := vrf.(*netlink.Vrf)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%s is a %s, not a VRF", network.VRF, vrf.Type())
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: int(table.Table)},
		netlink.RT_FILTER_TABLE)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("listing the routes of VRF %s: %w", network.VRF, err)
	}

	ownIndex := 0
	if primary, err := netlink.LinkByName(hostNameFor(uid)); err == nil {
		ownIndex = primary.Attrs().Index
	}

	used := map[netip.Addr]bool{}

	for _, route := range routes {
		dst, ok := netipPrefix(route.Dst)
		if !ok || dst.Bits() != 32 {
			continue
		}

		if ownIndex != 0 && route.LinkIndex == ownIndex && network.Gateway.Contains(dst.Addr()) {
			return netip.PrefixFrom(dst.Addr(), network.Gateway.Bits()), nil
		}

		used[dst.Addr()] = true
	}

	prefix := network.Gateway.Masked()
	for addr := prefix.Addr().Next(); prefix.Contains(addr.Next()); addr = addr.Next() {
		if addr != network.Gateway.Addr() && !used[addr] {
			return netip.PrefixFrom(addr, prefix.Bits()), nil
		}
	}

	return netip.Prefix{}, fmt.Errorf("%w: %s", errNoFreeAddress, prefix)
}

func netipPrefix(ipnet *net.IPNet) (netip.Prefix, bool) {
	if ipnet == nil {
		return netip.Prefix{}, false
	}

	addr, ok := netip.AddrFromSlice(ipnet.IP)
	if !ok {
		return netip.Prefix{}, false
	}

	ones, _ := ipnet.Mask.Size()

	return netip.PrefixFrom(addr.Unmap(), ones), true
}

// guest is what the guest of an interface sees of its link.
type guest struct {
	// learn are the prefixes that the guest of a bridged network learns addresses of.
	learn       []netip.Prefix
	gateway     netip.Prefix
	mtu         int
	egress      egressPolicy
	nameservers []string
	masquerade  bool
	shared      []netip.Addr
	routed      []netip.Prefix
	address6    netip.Addr
	repliesOnly bool
}

// attachment is what the attach step records of the guest.
func (g guest) attachment(hostName, namespace string, mac net.HardwareAddr, allocated string) *ports.LinkAttachment {
	attachment := &ports.LinkAttachment{
		HostDeviceName: hostName,
		Namespace:      namespace,
		TapName:        chaindrive.DefaultTapName,
		MAC:            mac.String(),
		RouteMTU:       g.mtu,
		Egress:         g.egress.String(),
		Nameservers:    g.nameservers,
		Address:        allocated,
		Masquerade:     g.masquerade,
		RepliesOnly:    g.repliesOnly,
	}

	if g.gateway.IsValid() {
		attachment.Gateway = g.gateway.String()
	}

	if g.address6.IsValid() {
		attachment.Address6 = g.address6.String()
	}

	return attachment
}

// addresses are the addresses of the guest: its own, and the IPv6 address that the network
// allocated it.
func (g guest) addresses(addr netip.Addr) []netip.Addr {
	if !addr.IsValid() {
		return nil
	}

	if g.address6.IsValid() && g.address6 != addr {
		return []netip.Addr{addr, g.address6}
	}

	return []netip.Addr{addr}
}

// dhcpNameservers are the IPv4 DNS servers that DHCP gives the guest.
func (g guest) dhcpNameservers() []netip.Addr {
	servers := []netip.Addr{}

	for _, value := range g.nameservers {
		ns, err := netip.ParseAddr(value)
		if err == nil && ns.Is4() && len(servers) < maxNameservers {
			servers = append(servers, ns)
		}
	}

	return servers
}

// guestNetwork returns the gateway, MTU, egress policy and DNS servers of the guest: those it
// got when the interface was attached first, or those of the network and its address. An
// address or gateway of the API that disagrees with the gateway is an error, as is a guest
// that must use DHCP on a network without a gateway.
func guestNetwork(network Network, input ports.LinkAttachInput, addr netip.Addr) (guest, error) {
	result := guest{
		gateway: network.Gateway, mtu: network.RouteMTU, egress: network.Egress, nameservers: input.Nameservers,
		masquerade: network.Masquerade != nil, repliesOnly: network.IngressRepliesOnly,
	}

	if input.Address6 != "" {
		address6, err := netip.ParseAddr(input.Address6)
		if err != nil || !address6.Is6() {
			return guest{}, fmt.Errorf("%w: IPv6 address %q", errInvalidSource, input.Address6)
		}

		result.address6 = address6
	}

	var err error
	if result.shared, result.routed, err = guestSources(network, input); err != nil {
		return guest{}, err
	}

	if len(result.nameservers) == 0 && !input.Recorded {
		for _, server := range network.resolvers() {
			result.nameservers = append(result.nameservers, server.String())
		}
	}

	if input.Recorded {
		result.gateway, result.mtu, result.masquerade = netip.Prefix{}, input.MTU, input.Masquerade
		result.repliesOnly = input.RepliesOnly

		if input.Gateway != "" {
			gateway, err := netip.ParsePrefix(input.Gateway)
			if err != nil {
				return result, fmt.Errorf("parsing the gateway %s of the interface: %w", input.Gateway, err)
			}

			result.gateway = gateway
		}

		egress, err := parseEgressText(input.Egress)
		if err != nil {
			return result, err
		}

		result.egress = egress
	}

	// The policy of the spec of the interface is the one in place, whatever the link had.
	if input.Policy != nil {
		result.egress = egressFromModel(input.Policy).withDNS(network.resolvers()).withOwnPrefixes(network)
	}

	// The gateway and the masquerade are IPv4: an IPv6 guest keeps the link-local gateway
	// fe80::1, and reaches the outside without the masquerade.
	if !addr.Is4() {
		result.gateway, result.masquerade = netip.Prefix{}, false
	}

	if !result.gateway.IsValid() {
		if input.CallerNetworkConfig {
			return result, fmt.Errorf("%w: network %s has no gateway", errNeedsDHCP, network.Name)
		}

		return result, nil
	}

	if _, prefix, err := net.ParseCIDR(string(input.Address)); err == nil {
		if ones, _ := prefix.Mask.Size(); ones != result.gateway.Bits() {
			return result, fmt.Errorf("%w: address %s, the prefix of the network is /%d",
				errNotTheNetwork, input.Address, result.gateway.Bits())
		}
	}

	if input.AddressGateway != "" {
		ip, _, err := net.ParseCIDR(input.AddressGateway)
		if err != nil {
			ip = net.ParseIP(input.AddressGateway)
		}

		gateway, _ := netip.AddrFromSlice(ip)
		if gateway.Unmap() != result.gateway.Addr() {
			return result, fmt.Errorf("%w: gateway %s, the gateway of the network is %s",
				errNotTheNetwork, input.AddressGateway, result.gateway.Addr())
		}
	}

	return result, nil
}

func attachLogger(ctx context.Context, input ports.LinkAttachInput) *logrus.Entry {
	return log.GetLogger(ctx).WithFields(logrus.Fields{
		"service": "network_link",
		"network": input.Network,
		"vmid":    input.VMID.String(),
	})
}

// guestSources parses the shared addresses and routed prefixes of the guest. A network that
// allocates refuses those in the prefix of its gateway, which it could give to another guest.
func guestSources(network Network, input ports.LinkAttachInput) ([]netip.Addr, []netip.Prefix, error) {
	// Nil, not empty, without any: the guest of most links has none.
	var ( //nolint:prealloc // nil when the input has none
		shared []netip.Addr
		routed []netip.Prefix
	)

	for _, value := range input.Shared {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: shared address %q", errInvalidSource, value)
		}

		if network.Allocate && network.Gateway.Contains(addr) {
			return nil, nil, fmt.Errorf("%w: shared address %s is in %s", errAllocatedPrefix, addr, network.Gateway.Masked())
		}

		shared = append(shared, addr)
	}

	for _, value := range input.Routed {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() {
			return nil, nil, fmt.Errorf("%w: routed prefix %q", errInvalidSource, value)
		}

		if network.Allocate && network.Gateway.Masked().Overlaps(prefix) {
			return nil, nil, fmt.Errorf("%w: routed prefix %s overlaps %s", errAllocatedPrefix, prefix, network.Gateway.Masked())
		}

		routed = append(routed, prefix)
	}

	return shared, routed, nil
}

func guestAddress(input ports.LinkAttachInput) (netip.Addr, error) {
	if input.Address == "" {
		return netip.Addr{}, errNoAddress
	}

	ip, _, err := net.ParseCIDR(string(input.Address))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parsing address %s: %w", input.Address, err)
	}

	addr, _ := netip.AddrFromSlice(ip)

	return addr.Unmap(), nil
}

// guestMAC parses the MAC of the guest, or derives a locally administered one from the UID
// of the microVM, so that an attach after a crash that lost the status gets the MAC that the
// pinned link of the microVM was built for.
func guestMAC(value, uid string) (net.HardwareAddr, error) {
	if value != "" {
		mac, err := net.ParseMAC(value)
		if err != nil {
			return nil, fmt.Errorf("parsing MAC address %s: %w", value, err)
		}

		return mac, nil
	}

	sum := sha256.Sum256([]byte("mac:" + uid))
	mac := net.HardwareAddr(sum[:6])
	mac[0] = mac[0]&^1 | 2

	if bytes.Equal(mac, chaindrive.GatewayMAC) {
		mac[5] ^= 0xff
	}

	return mac, nil
}

// hostNameFor returns the name of the netkit primary of a microVM, from a hash of its UID,
// so that an attach finds the primary of an earlier one. The 44 bits of the hash make a
// collision of two microVMs of a host unlikely.
func hostNameFor(uid string) string {
	sum := sha256.Sum256([]byte(uid))

	return hostPrefix + hex.EncodeToString(sum[:])[:maxInterfaceName-len(hostPrefix)]
}
