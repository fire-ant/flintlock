package chaindrive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// keyFixedBits is KEY_FIXED_BITS of the program: the family in front of the
// address in an LPM key.
const keyFixedBits = 32

// Address families in the keys of the program.
const (
	familyIPv4 = 4
	familyIPv6 = 6
)

var (
	errNotVRF       = errors.New("chaindrive: the segment device is not a VRF")
	errNotBridge    = errors.New("chaindrive: the segment device is not a bridge")
	errClosed       = errors.New("chaindrive: the link is closed")
	errCheck        = errors.New("chaindrive: the link is not as built")
	errAddressInUse = errors.New("chaindrive: an address or prefix is already routed in the segment")
)

// Counters are the packet counters of a link, summed over all CPUs.
type Counters struct {
	// The adapter on the tap.
	TapForward  uint64
	ARPReply    uint64
	NDReply     uint64
	TapDropMAC  uint64
	TapDropVLAN uint64
	TapDropL2   uint64
	DHCPReply   uint64
	DHCPDrop    uint64
	// What the guest sends.
	OutPass          uint64
	OutPassReply     uint64
	OutDropSource    uint64
	OutDropDenied    uint64
	OutDropBlocked   uint64
	OutDropPort      uint64
	OutDropFragment  uint64
	OutDropProtocol  uint64
	OutDropMalformed uint64
	// What the host sends to the guest.
	InForward       uint64
	InFlow          uint64
	InDropProtocol  uint64
	InDropMalformed uint64
	// The masquerade: what the guest sent through it, and dropped because it
	// cannot be mapped back; and on the uplink, replies sent back to a guest,
	// and packets for the address that no mapping matched.
	NATOut    uint64
	NATDrop   uint64
	NATIn     uint64
	NATInMiss uint64
	// Traffic: the bytes that the guest sent and got, and the drop events that the budget
	// of a second left out or a full ring buffer lost.
	OutBytes     uint64
	InBytes      uint64
	EventSkipped uint64
	EventLost    uint64
	// What a guest that gets replies only got and did not ask for.
	InDropUnsolicited uint64
	// IPv6 of the guests forwarded out of the uplink and back in, and the neighbour
	// solicitations of the uplink answered for them.
	Fwd6Out  uint64
	Fwd6In   uint64
	NDPProxy uint64
	// What the limits of the guest dropped: bandwidth further ahead than the horizon either
	// way, packets a second, and new connections a second.
	RateDropOutBandwidth uint64
	RateDropInBandwidth  uint64
	RateDropPackets      uint64
	RateDropConnections  uint64
	// What the guest sent to an address that a rule by name let it learn.
	OutPassLearned uint64
	// Connections to a port forward of the masquerade sent on to the guest.
	ForwardIn uint64
	// A bridged link: frames of the guest with a VLAN tag or another type than ARP, IPv4 or
	// IPv6; ARP and neighbour discovery that claim an address or a MAC that is not the
	// guest's; what only the routers and servers of the segment send, such as router
	// advertisements, redirects, MLD queries and DHCP answers; the ARP, neighbour discovery
	// and MLD that passed; and frames for another MAC, which the bridge floods.
	OutDropL2        uint64
	OutDropNeighbour uint64
	OutDropRouter    uint64
	OutPassNeighbour uint64
	InDropL2         uint64
}

// Link is the link of one microVM, with its programs attached.
type Link struct {
	mu sync.Mutex

	spec  Spec
	table uint32
	// masterIndex is the index of the VRF or the bridge of the segment, and mtu the MTU of
	// the bridge, which the devices of a bridged link take.
	masterIndex  int
	mtu          int
	primaryIndex int
	peerIndex    int
	tapIndex     int
	netnsCookie  uint64
	objs         linkbpfObjects
	links        []link.Link
	rules        []compiledRule
	rulesWriter  ruleWriter
	// dirty is set when a failed update could not be rolled back, so the
	// rule map holds neither policy until an update succeeds.
	dirty  bool
	closed bool
}

// namespaceCookie returns the cookie of a network namespace, so that a path
// that names another namespace by now is not taken for the namespace of the
// link. The kernel never reuses a cookie; it reuses the inode of a namespace
// as soon as the namespace is gone.
func namespaceCookie(netns *os.File) (uint64, error) {
	var cookie uint64

	err := inNetns(netns, func() error {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)

		cookie, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)

		return err
	})
	if err != nil {
		return 0, fmt.Errorf("reading the cookie of network namespace %s: %w", netns.Name(), err)
	}

	return cookie, nil
}

// ruleWriter writes the rule map. It is the map, except in tests that make
// writes fail.
type ruleWriter interface {
	Update(key, value any, flags ebpf.MapUpdateFlags) error
	Delete(key any) error
}

// Create builds the link of a microVM and attaches its programs. If a step
// fails, the steps before it are undone.
func Create(spec Spec) (*Link, error) {
	spec.setDefaults()
	if err := spec.validate(); err != nil {
		return nil, err
	}

	rules, err := compileEgress(spec.Egress)
	if err != nil {
		return nil, err
	}

	l := &Link{spec: spec, rules: rules}

	if spec.PinDir != "" {
		if err := checkPinDir(spec.PinDir); err != nil {
			return nil, err
		}
	}

	var undo []func() error

	ok := false
	defer func() {
		if ok {
			return
		}

		for i := len(undo) - 1; i >= 0; i-- {
			_ = undo[i]()
		}
	}()

	if err := l.resolveSegment(); err != nil {
		return nil, err
	}

	netns, err := os.Open(spec.Namespace)
	if err != nil {
		return nil, fmt.Errorf("opening network namespace %s: %w", spec.Namespace, err)
	}
	defer netns.Close()

	if l.netnsCookie, err = namespaceCookie(netns); err != nil {
		return nil, err
	}

	if err := l.createPair(netns); err != nil {
		return nil, err
	}

	undo = append(undo, l.deletePair)

	if err := l.createTap(netns); err != nil {
		return nil, err
	}

	undo = append(undo, func() error { return l.deleteTap() })

	if err := l.load(nil); err != nil {
		return nil, err
	}

	undo = append(undo, l.objs.Close)

	if err := l.attach(netns, nil); err != nil {
		return nil, err
	}

	undo = append(undo, l.detach)

	if err := l.join(); err != nil {
		return nil, err
	}

	if err := l.addRoutes(); err != nil {
		return nil, err
	}

	if spec.PinDir != "" {
		if err := l.pin(); err != nil {
			return nil, err
		}
	}

	ok = true

	return l, nil
}

// resolveSegment finds the VRF or the bridge of the segment of the link.
func (l *Link) resolveSegment() error {
	if !l.spec.bridged() {
		return l.resolveVRF()
	}

	bridge, err := netlink.LinkByName(l.spec.Bridge)
	if err != nil {
		return fmt.Errorf("finding bridge %s: %w", l.spec.Bridge, err)
	}

	if _, ok := bridge.(*netlink.Bridge); !ok {
		return fmt.Errorf("%w: %s is a %s", errNotBridge, l.spec.Bridge, bridge.Type())
	}

	l.masterIndex = bridge.Attrs().Index
	l.mtu = bridge.Attrs().MTU

	return nil
}

func (l *Link) resolveVRF() error {
	vrf, err := netlink.LinkByName(l.spec.VRF)
	if err != nil {
		return fmt.Errorf("finding VRF %s: %w", l.spec.VRF, err)
	}

	table, ok := vrf.(*netlink.Vrf)
	if !ok {
		return fmt.Errorf("%w: %s is a %s", errNotVRF, l.spec.VRF, vrf.Type())
	}

	l.table = table.Table
	l.masterIndex = vrf.Attrs().Index

	return nil
}

// createPair creates the netkit pair with its peer in the namespace of the
// microVM. Both ends drop traffic while no program is attached.
func (l *Link) createPair(netns *os.File) error {
	// A bridged link carries the Ethernet of the segment, at the MTU of the bridge, which
	// would otherwise take the smaller MTU of a new port.
	mode := netlink.NETKIT_MODE_L3
	if l.spec.bridged() {
		mode = netlink.NETKIT_MODE_L2
	}

	pair := &netlink.Netkit{
		LinkAttrs:  netlink.LinkAttrs{Name: l.spec.HostName, MTU: l.mtu},
		Mode:       mode,
		Policy:     netlink.NETKIT_POLICY_BLACKHOLE,
		PeerPolicy: netlink.NETKIT_POLICY_BLACKHOLE,
		// Clear the mark and other metadata of packets that cross between
		// the namespaces, so the guest side cannot forge the tenant mark.
		// The netlink package always sends the attributes, and their zero
		// value turns scrubbing off on Linux 6.13 and later. Earlier
		// kernels ignore them and always scrub.
		Scrub:     netlink.NETKIT_SCRUB_DEFAULT,
		PeerScrub: netlink.NETKIT_SCRUB_DEFAULT,
	}
	pair.SetPeerAttrs(&netlink.LinkAttrs{Name: l.spec.PeerName, MTU: l.mtu, Namespace: netlink.NsFd(netns.Fd())})

	if err := netlink.LinkAdd(pair); err != nil {
		return fmt.Errorf("creating netkit pair %s: %w", l.spec.HostName, err)
	}

	primary, err := netlink.LinkByName(l.spec.HostName)
	if err != nil {
		return errors.Join(fmt.Errorf("finding %s: %w", l.spec.HostName, err), l.deletePair())
	}

	l.primaryIndex = primary.Attrs().Index

	return nil
}

// deletePair deletes the pair by its index, so that a retried delete cannot
// remove a device of another microVM that reuses the name.
func (l *Link) deletePair() error {
	primary, err := findDevice(l.primaryIndex, l.spec.HostName)
	if err != nil || primary == nil {
		return err
	}

	if err := netlink.LinkDel(primary); err != nil {
		return fmt.Errorf("deleting %s: %w", l.spec.HostName, err)
	}

	return nil
}

// createTap creates the tap of the VMM in the namespace of the microVM and
// brings the tap and the peer up.
func (l *Link) createTap(netns *os.File) error {
	return inNetns(netns, func() error {
		tap := &netlink.Tuntap{
			LinkAttrs: netlink.LinkAttrs{Name: l.spec.TapName, MTU: l.mtu},
			Mode:      netlink.TUNTAP_MODE_TAP,
			// A tap of that name that exists already is an error, not a
			// tap to take over.
			Flags: netlink.TUNTAP_NO_PI | netlink.TUNTAP_TUN_EXCL,
		}
		if err := netlink.LinkAdd(tap); err != nil {
			return fmt.Errorf("creating tap %s: %w", l.spec.TapName, err)
		}

		if err := l.setUpNamespace(); err != nil {
			if tap, findErr := netlink.LinkByName(l.spec.TapName); findErr == nil {
				err = errors.Join(err, netlink.LinkDel(tap))
			}

			return err
		}

		return nil
	})
}

// setUpNamespace brings the tap and the peer up without IP configuration.
func (l *Link) setUpNamespace() error {
	for _, name := range []string{l.spec.TapName, l.spec.PeerName} {
		device, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("finding %s: %w", name, err)
		}

		// The namespace of the microVM has no IP configuration, so that
		// a compromised VMM has no network of its own. Without this,
		// the kernel gives the devices IPv6 link-local addresses and
		// sends from them when they come up.
		if err := disableIPv6(name); err != nil {
			return err
		}

		if err := netlink.LinkSetUp(device); err != nil {
			return fmt.Errorf("bringing %s up: %w", name, err)
		}

		if err := pacingQdisc(device); err != nil {
			return err
		}

		if name == l.spec.TapName {
			l.tapIndex = device.Attrs().Index
		} else {
			l.peerIndex = device.Attrs().Index
		}
	}

	return nil
}

// enableForwarding turns forwarding on, for IPv4 and IPv6, on a device of the current network
// namespace that flintlock made. A kernel without IPv6 has nothing to turn on.
func enableForwarding(name string) error {
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/forwarding", []byte("1"), 0o600); err != nil {
		return fmt.Errorf("turning IPv4 forwarding on for %s: %w", name, err)
	}

	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/forwarding", []byte("1"), 0o600)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("turning IPv6 forwarding on for %s: %w", name, err)
	}

	return nil
}

// forwarding reports whether forwarding is on for a device, for IPv4 or IPv6.
func forwarding(family, name string) bool {
	raw, err := os.ReadFile("/proc/sys/net/" + family + "/conf/" + name + "/forwarding")

	return err == nil && strings.TrimSpace(string(raw)) == "1"
}

// pacingQdiscs gives the tap and the peer of the link their fq qdiscs, in the namespace of
// the microVM.
func (l *Link) pacingQdiscs() error {
	for _, name := range []string{l.spec.TapName, l.spec.PeerName} {
		device, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("finding %s: %w", name, err)
		}

		if err := pacingQdisc(device); err != nil {
			return err
		}
	}

	return nil
}

// pacingQdisc gives a device of the namespace of the microVM an fq qdisc, which keeps to the
// earliest departure times that the programs give the packets of a guest with limits on its
// bandwidth: the peer for what the guest sends, the tap for what it gets. A packet without
// one leaves at once.
func pacingQdisc(device netlink.Link) error {
	fq := &netlink.Fq{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: device.Attrs().Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT,
		},
		Pacing:          1,
		FlowPacketLimit: 1000,
	}

	if err := netlink.QdiscReplace(fq); err != nil {
		return fmt.Errorf("giving %s an fq qdisc: %w", device.Attrs().Name, err)
	}

	return nil
}

// disableIPv6 turns IPv6 off on a device of the current network namespace.
// A kernel without IPv6 has nothing to turn off.
func disableIPv6(name string) error {
	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", []byte("1"), 0o600)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("disabling IPv6 on %s: %w", name, err)
	}

	return nil
}

func (l *Link) deleteTap() error {
	netns, err := os.Open(l.spec.Namespace)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("opening network namespace %s: %w", l.spec.Namespace, err)
	}
	defer netns.Close()

	// A namespace that is gone takes the tap with it, and the path may name
	// the namespace of another microVM by now.
	if cookie, err := namespaceCookie(netns); err != nil || cookie != l.netnsCookie {
		return err
	}

	return inNetns(netns, func() error {
		tap, err := findDevice(l.tapIndex, l.spec.TapName)
		if err != nil || tap == nil {
			return err
		}

		if err := netlink.LinkDel(tap); err != nil {
			return fmt.Errorf("deleting tap %s: %w", l.spec.TapName, err)
		}

		return nil
	})
}

// findDevice finds a device of the current network namespace by its index,
// or by its name when the index is not known. It returns nil when the
// device is gone, or when the index now belongs to a device with another
// name.
func findDevice(index int, name string) (netlink.Link, error) {
	var (
		device netlink.Link
		err    error
	)

	if index != 0 {
		device, err = netlink.LinkByIndex(index)
	} else {
		device, err = netlink.LinkByName(name)
	}

	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("finding %s: %w", name, err)
	}

	if device.Attrs().Name != name {
		return nil, nil
	}

	return device, nil
}

// load loads the programs with the configuration of the link frozen in
// their read-only data, and fills their maps.
// adjustSpec changes the programs of a link before they are loaded. It is nil but in tests,
// which make programs of another version with it.
//
//nolint:gochecknoglobals // a seam for tests
var adjustSpec func(*ebpf.CollectionSpec)

// collectionSpec returns the programs and maps of the link, with its frozen configuration.
func (l *Link) collectionSpec() (*ebpf.CollectionSpec, error) {
	spec, err := loadLinkbpf()
	if err != nil {
		return nil, fmt.Errorf("loading program spec: %w", err)
	}

	cfg := linkbpfLinkConfig{
		TapIfindex:  uint32(l.tapIndex),
		PeerIfindex: uint32(l.peerIndex),
		Mark:        l.spec.Mark.Value,
		MarkMask:    l.spec.Mark.Mask,
		GatewayIpv4: ipv4NetworkOrder(GatewayIPv4),
		GatewayIpv6: GatewayIPv6.As16(),
	}
	copy(cfg.GuestMac[:], l.spec.GuestMAC)
	copy(cfg.GatewayMac[:], GatewayMAC)

	// tap_in sends the frames of the guest of a bridged link on as they are.
	if l.spec.bridged() {
		cfg.OuterL2 = 1
	}

	if l.spec.Gateway.IsValid() {
		cfg.GatewayIpv4 = ipv4NetworkOrder(l.spec.Gateway.Addr())
		cfg.OnlinkPrefix = ipv4NetworkOrder(l.spec.Gateway.Masked().Addr())
		mask := netipMask(l.spec.Gateway.Bits())
		cfg.OnlinkMask = binary.NativeEndian.Uint32(mask[:])
	}

	cfg.PrimaryIfindex = uint32(l.primaryIndex)
	if l.spec.Masquerade != nil {
		cfg.Masquerade = 1
		cfg.VrfTable = l.table
	}

	if l.spec.IngressRepliesOnly {
		cfg.IngressReplies = 1
	}

	if l.spec.DHCP {
		options, err := dhcpOptions(l.spec.Gateway, l.spec.MTU, l.spec.Nameservers)
		if err != nil {
			return nil, err
		}

		guest, _ := l.spec.guestIPv4()
		cfg.Dhcp = 1
		cfg.GuestIpv4 = ipv4NetworkOrder(guest)
		cfg.DhcpOptions = options
	}

	if err := spec.Variables["cfg"].Set(cfg); err != nil {
		return nil, fmt.Errorf("setting the configuration: %w", err)
	}

	if adjustSpec != nil {
		adjustSpec(spec)
	}

	return spec, nil
}

// masqueradeMaps are the maps of the masquerade of the link, which it shares with the other
// links of its network, or none: a link without a masquerade gets maps of its own.
func (l *Link) masqueradeMaps() map[string]*ebpf.Map {
	if l.spec.Masquerade == nil {
		return nil
	}

	return l.spec.Masquerade.sharedMaps()
}

// load loads the programs and maps of the link. The programs use the maps of shared, by
// their names in the programs, in place of new ones, as they use those of the masquerade.
func (l *Link) load(shared map[string]*ebpf.Map) error {
	spec, err := l.collectionSpec()
	if err != nil {
		return err
	}

	replacements := l.masqueradeMaps()
	if len(shared) > 0 {
		replacements = maps.Clone(replacements)
		if replacements == nil {
			replacements = map[string]*ebpf.Map{}
		}

		maps.Copy(replacements, shared)
	}

	if err := spec.LoadAndAssign(&l.objs, &ebpf.CollectionOptions{MapReplacements: replacements}); err != nil {
		return fmt.Errorf("loading programs: %w", err)
	}

	l.objs.linkbpfPrograms = l.spec.programsOfKind(l.objs.linkbpfPrograms)

	l.rulesWriter = l.objs.Rules

	for source, value := range l.spec.sources() {
		if err := l.objs.Sources.Update(lpmKey(source), value, ebpf.UpdateNoExist); err != nil {
			return errors.Join(fmt.Errorf("adding source %s: %w", source, err), l.objs.Close())
		}
	}

	if _, err := applyRules(l.objs.Rules, nil, l.rules); err != nil {
		return errors.Join(err, l.objs.Close())
	}

	if err := l.objs.Limits.Put(uint32(0), l.spec.Limits.settings()); err != nil {
		return errors.Join(fmt.Errorf("writing the limits: %w", err), l.objs.Close())
	}

	for _, prefix := range l.spec.LearnPrefixes {
		if err := l.objs.Learnable.Update(lpmKey(prefix), uint8(1), ebpf.UpdateNoExist); err != nil {
			return errors.Join(fmt.Errorf("adding the prefix %s to learn: %w", prefix, err), l.objs.Close())
		}
	}

	return nil
}

// attach attaches the adapter to the tap and the policy programs to the
// netkit pair. A nil anchor makes each the only program of its hook; a
// replacement attaches at the head, in front of the programs it replaces.
func (l *Link) attach(netns *os.File, anchor link.Anchor) error {
	err := inNetns(netns, func() error {
		tap, err := link.AttachTCX(link.TCXOptions{
			Interface: l.tapIndex,
			Program:   l.objs.TapIn,
			Attach:    ebpf.AttachTCXIngress,
			Anchor:    anchor,
		})
		if err != nil {
			return fmt.Errorf("attaching the adapter to %s: %w", l.spec.TapName, err)
		}

		l.links = append(l.links, tap)

		return nil
	})
	if err != nil {
		return err
	}

	for _, program := range []struct {
		prog   *ebpf.Program
		attach ebpf.AttachType
	}{
		{l.objs.GuestOut, ebpf.AttachNetkitPeer},
		{l.objs.GuestIn, ebpf.AttachNetkitPrimary},
	} {
		attached, err := link.AttachNetkit(link.NetkitOptions{
			Interface: l.primaryIndex,
			Program:   program.prog,
			Attach:    program.attach,
			Anchor:    anchor,
		})
		if err != nil {
			return errors.Join(fmt.Errorf("attaching to %s: %w", l.spec.HostName, err), l.detach())
		}

		l.links = append(l.links, attached)
	}

	return nil
}

func (l *Link) detach() error {
	errs := make([]error, 0, len(l.links))

	for _, attached := range l.links {
		errs = append(errs, attached.Close())
	}

	l.links = nil

	return errors.Join(errs...)
}

// join puts the primary in the VRF or the bridge of the segment and brings it up. Its programs
// are attached first: the pair drops traffic until they are.
func (l *Link) join() error {
	primary, err := netlink.LinkByIndex(l.primaryIndex)
	if err != nil {
		return fmt.Errorf("finding %s: %w", l.spec.HostName, err)
	}

	// The primary of a bridged link is a port: the host has no address on it, so that it
	// sends no neighbour discovery or MLD of its own to the guest.
	if l.spec.bridged() {
		if err := disableIPv6(l.spec.HostName); err != nil {
			return err
		}
	}

	if err := netlink.LinkSetMasterByIndex(primary, l.masterIndex); err != nil {
		return fmt.Errorf("putting %s in %s: %w", l.spec.HostName, l.segmentName(), err)
	}

	if l.spec.bridged() {
		if err := netlink.LinkSetUp(primary); err != nil {
			return fmt.Errorf("bringing %s up: %w", l.spec.HostName, err)
		}

		return nil
	}

	// The primary routes the traffic of the guest, and the route lookups of the programs
	// that start from it, of the masquerade and of IPv6 to the uplink, need forwarding on.
	if err := enableForwarding(l.spec.HostName); err != nil {
		return err
	}

	if err := netlink.LinkSetUp(primary); err != nil {
		return fmt.Errorf("bringing %s up: %w", l.spec.HostName, err)
	}

	return nil
}

// segmentName names the VRF or the bridge of the segment, for errors.
func (l *Link) segmentName() string {
	if l.spec.bridged() {
		return "bridge " + l.spec.Bridge
	}

	return "VRF " + l.spec.VRF
}

// routesMu serialises the check for overlapping routes and the adding of
// routes, so that two links of one segment cannot both pass the check.
//
//nolint:gochecknoglobals // one lock for the routing tables of the host
var routesMu sync.Mutex

// addRoutes routes the addresses and routed prefixes of the guest to the
// primary. A prefix that overlaps a route of another link in the segment
// fails, so an address cannot be given to two microVMs of one segment, and
// a more specific prefix cannot take the traffic of another microVM.
func (l *Link) addRoutes() error {
	if l.spec.bridged() {
		return nil
	}

	routesMu.Lock()
	defer routesMu.Unlock()

	if err := l.checkOverlap(); err != nil {
		return err
	}

	for _, prefix := range l.spec.routes() {
		if err := netlink.RouteAdd(l.route(prefix)); err != nil {
			if errors.Is(err, unix.EEXIST) {
				return fmt.Errorf("%w: %s in table %d", errAddressInUse, prefix, l.table)
			}

			return fmt.Errorf("routing %s to %s: %w", prefix, l.spec.HostName, err)
		}
	}

	return nil
}

// checkOverlap refuses prefixes that overlap a route that this package
// installed for another link in the table of the segment.
func (l *Link) checkOverlap() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family,
			&netlink.Route{Table: int(l.table), Protocol: netlink.RouteProtocol(RouteProtocol)},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			return fmt.Errorf("listing routes of table %d: %w", l.table, err)
		}

		for _, route := range routes {
			if route.Dst == nil {
				continue
			}

			existing, ok := netipPrefix(route.Dst)
			if !ok {
				continue
			}

			for _, prefix := range l.spec.routes() {
				if existing.Overlaps(prefix) {
					return fmt.Errorf("%w: %s overlaps %s in table %d", errAddressInUse, prefix, existing, l.table)
				}
			}
		}
	}

	return nil
}

func netipPrefix(ipnet *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(ipnet.IP)
	if !ok {
		return netip.Prefix{}, false
	}

	bits, _ := ipnet.Mask.Size()

	return netip.PrefixFrom(addr.Unmap(), bits), true
}

func (l *Link) route(prefix netip.Prefix) *netlink.Route {
	return &netlink.Route{
		LinkIndex: l.primaryIndex,
		Dst:       &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())},
		Table:     int(l.table),
		Scope:     netlink.SCOPE_LINK,
		Protocol:  netlink.RouteProtocol(RouteProtocol),
	}
}

// Learn lets the guest reach an address that it resolved, for the ports of the rule that
// allowed its name, until the time to live runs out. A link learns at most 4096 addresses,
// and the oldest go first.
func (l *Link) Learn(addr netip.Addr, ports []PortRange, ttl time.Duration) error {
	if len(ports) > MaxPortRanges {
		return fmt.Errorf("%w: %d port ranges", errInvalidSpec, len(ports))
	}

	key := linkbpfLearnedKey{Family: familyIPv4}
	if addr.Is4() {
		raw := addr.As4()
		copy(key.Addr[:], raw[:])
	} else {
		key.Family, key.Addr = familyIPv6, addr.As16()
	}

	value := linkbpfLearnedValue{Expires: monotonicNow() + uint64(ttl)}
	value.Rule = ruleValue(&compiledRule{action: actionAllow, ports: ports})

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errClosed
	}

	if err := l.objs.Learned.Update(key, value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("learning %s: %w", addr, err)
	}

	return nil
}

// settings are the limits as the programs read them.
func (l *Limits) settings() linkbpfLimitSettings {
	if l == nil {
		return linkbpfLimitSettings{}
	}

	return linkbpfLimitSettings{
		OutBits: l.OutBitsPerSecond, InBits: l.InBitsPerSecond,
		Packets: l.PacketsPerSecond, Connections: l.ConnectionsPerSecond,
	}
}

// UpdateLimits puts limits in place on the link while the guest runs. Nil lifts them.
func (l *Link) UpdateLimits(limits *Limits) error {
	if err := limits.validate(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errClosed
	}

	if err := l.objs.Limits.Put(uint32(0), limits.settings()); err != nil {
		return fmt.Errorf("writing the limits: %w", err)
	}

	l.spec.Limits = limits

	return nil
}

// UpdateEgress replaces the egress policy. Every intermediate state is at
// most as permissive as the old or the new policy. If a change fails, the
// changes before it are rolled back, and the old policy stays.
func (l *Link) UpdateEgress(policy *EgressPolicy) error {
	rules, err := compileEgress(policy)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errClosed
	}

	reached, err := applyRules(l.rulesWriter, l.rules, rules)
	if err == nil {
		l.rules = rules
		l.spec.Egress = policy
		l.dirty = false

		return nil
	}

	// Each state on the way back is at most as permissive as the state
	// reached or the old policy, so the rollback opens no window either.
	reached, rollbackErr := applyRules(l.rulesWriter, reached, l.rules)
	if rollbackErr != nil {
		// The map holds neither policy. The next update starts from what
		// it holds, and Check fails until an update succeeds.
		l.rules = reached
		l.dirty = true

		return errors.Join(err, fmt.Errorf("rolling back the egress rules: %w", rollbackErr))
	}

	return err
}

// applyRules changes the rules in the map from one set to another, and
// returns the rules that the map holds when it stops.
func applyRules(rules ruleWriter, from, to []compiledRule) ([]compiledRule, error) {
	state := make(map[netip.Prefix]compiledRule, len(from))
	for _, rule := range from {
		state[rule.prefix] = rule
	}

	for _, change := range planRuleChanges(from, to) {
		if err := applyRuleChange(rules, change); err != nil {
			return slices.Collect(maps.Values(state)), err
		}

		if change.rule == nil {
			delete(state, change.prefix)
		} else {
			state[change.prefix] = *change.rule
		}
	}

	return to, nil
}

// Counters returns the packet counters of the link.
func (l *Link) Counters() (Counters, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return Counters{}, errClosed
	}

	return readCounters(l.objs.Counters)
}

func readCounters(counters *ebpf.Map) (Counters, error) {
	var perCPU []linkbpfCounterValues
	if err := counters.Lookup(uint32(0), &perCPU); err != nil {
		return Counters{}, fmt.Errorf("reading counters: %w", err)
	}

	var total [len(linkbpfCounterValues{}.Values)]uint64

	for _, cpu := range perCPU {
		for i, value := range cpu.Values {
			total[i] += value
		}
	}

	return Counters{
		TapForward: total[0], ARPReply: total[1], NDReply: total[2],
		TapDropMAC: total[3], TapDropVLAN: total[4], TapDropL2: total[5],
		DHCPReply: total[6], DHCPDrop: total[7],
		OutPass: total[8], OutPassReply: total[9], OutDropSource: total[10],
		OutDropDenied: total[11], OutDropBlocked: total[12], OutDropPort: total[13],
		OutDropFragment: total[14], OutDropProtocol: total[15], OutDropMalformed: total[16],
		InForward: total[17], InFlow: total[18], InDropProtocol: total[19], InDropMalformed: total[20],
		NATOut: total[21], NATDrop: total[22], NATIn: total[23], NATInMiss: total[24],
		OutBytes: total[25], InBytes: total[26], EventSkipped: total[27], EventLost: total[28],
		InDropUnsolicited: total[29], Fwd6Out: total[30], Fwd6In: total[31], NDPProxy: total[32],
		RateDropOutBandwidth: total[33], RateDropInBandwidth: total[34], RateDropPackets: total[35],
		RateDropConnections: total[36], OutPassLearned: total[37], ForwardIn: total[38],
		OutDropL2: total[39], OutDropNeighbour: total[40], OutDropRouter: total[41], OutPassNeighbour: total[42],
		InDropL2: total[43],
	}, nil
}

// Close releases the programs and maps of the link. The programs of a link
// that is not pinned are detached, and the netkit pair then drops all traffic
// of the microVM until the link is created again. A pinned link stays as it
// is, for Adopt.
func (l *Link) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.close()
}

func (l *Link) close() error {
	if l.closed {
		return nil
	}

	l.closed = true

	return errors.Join(l.detach(), l.objs.Close())
}

// Delete removes the pins of the link, closes it and removes its devices. Its
// routes go with the primary.
func (l *Link) Delete() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return errors.Join(l.unpin(), l.close(), l.deletePair(), l.deleteTap())
}

// Check verifies that the link is as Create built it: the devices, their
// modes and policies, the VRF, the routes, the programs, each the only one
// on its hook, and the sources and egress rules in their maps.
func (l *Link) Check() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.check()
}

func (l *Link) check() error {
	if l.closed {
		return errClosed
	}

	if err := l.checkPrimary(); err != nil {
		return err
	}

	if err := l.checkRoutes(); err != nil {
		return err
	}

	if err := l.checkPrograms(); err != nil {
		return err
	}

	if err := l.checkMaps(); err != nil {
		return err
	}

	return l.inOwnNamespace(l.checkNamespace)
}

// checkDevices checks what a replacement of the programs keeps: the pair, its routes, and
// the devices in the namespace of the microVM.
func (l *Link) checkDevices() error {
	if err := l.checkPrimary(); err != nil {
		return err
	}

	if err := l.checkRoutes(); err != nil {
		return err
	}

	return l.inOwnNamespace(l.checkNamespaceDevices)
}

// inOwnNamespace runs fn in the namespace of the microVM, if it is still the one the link
// was built in.
func (l *Link) inOwnNamespace(fn func() error) error {
	netns, err := os.Open(l.spec.Namespace)
	if err != nil {
		return fmt.Errorf("%w: opening network namespace: %w", errCheck, err)
	}
	defer netns.Close()

	if cookie, err := namespaceCookie(netns); err != nil || cookie != l.netnsCookie {
		return fmt.Errorf("%w: %s is not the namespace of the microVM any more", errCheck, l.spec.Namespace)
	}

	return inNetns(netns, fn)
}

func (l *Link) checkPrimary() error {
	primary, err := netlink.LinkByIndex(l.primaryIndex)
	if err != nil {
		return fmt.Errorf("%w: %s is missing: %w", errCheck, l.spec.HostName, err)
	}

	pair, ok := primary.(*netlink.Netkit)
	switch {
	case !ok || !pair.IsPrimary():
		return fmt.Errorf("%w: %s is not the primary of a netkit pair", errCheck, l.spec.HostName)
	case pair.Mode != netlink.NETKIT_MODE_L3 && !l.spec.bridged():
		return fmt.Errorf("%w: %s is not in L3 mode", errCheck, l.spec.HostName)
	case pair.Mode != netlink.NETKIT_MODE_L2 && l.spec.bridged():
		return fmt.Errorf("%w: %s is not in L2 mode", errCheck, l.spec.HostName)
	case pair.Policy != netlink.NETKIT_POLICY_BLACKHOLE || pair.PeerPolicy != netlink.NETKIT_POLICY_BLACKHOLE:
		return fmt.Errorf("%w: %s does not drop traffic by default", errCheck, l.spec.HostName)
	case pair.SupportsScrub() &&
		(pair.Scrub != netlink.NETKIT_SCRUB_DEFAULT || pair.PeerScrub != netlink.NETKIT_SCRUB_DEFAULT):
		return fmt.Errorf("%w: %s does not clear the mark of packets", errCheck, l.spec.HostName)
	case primary.Attrs().MasterIndex != l.masterIndex:
		return fmt.Errorf("%w: %s is not in %s", errCheck, l.spec.HostName, l.segmentName())
	case primary.Attrs().Flags&net.FlagUp == 0:
		return fmt.Errorf("%w: %s is down", errCheck, l.spec.HostName)
	}

	return nil
}

// checkRoutes verifies that each address and routed prefix of the guest has
// one route, ours, and that no other route of the table sends traffic to
// the guest: the primary passes whatever the host routes to it. Routes of
// shared addresses belong to whoever moves them, and may point at the
// guest.
func (l *Link) checkRoutes() error {
	if l.spec.bridged() {
		return nil
	}

	allowed := make(map[netip.Prefix]bool)

	for _, prefix := range l.spec.routes() {
		allowed[prefix] = true
	}

	for _, addr := range l.spec.Shared {
		allowed[hostPrefix(addr)] = true
	}

	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: int(l.table)}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return fmt.Errorf("%w: listing routes of table %d: %w", errCheck, l.table, err)
		}

		for i := range routes {
			route := &routes[i]
			if !l.routesToPrimary(route) || kernelRoute(route) {
				continue
			}

			prefix, ok := netip.Prefix{}, route.Dst != nil
			if ok {
				prefix, ok = netipPrefix(route.Dst)
			}

			if !ok || !allowed[prefix] {
				return fmt.Errorf("%w: route %s to %s is not of the guest", errCheck, route.Dst, l.spec.HostName)
			}
		}
	}

	for _, prefix := range l.spec.routes() {
		family := netlink.FAMILY_V4
		if prefix.Addr().Is6() {
			family = netlink.FAMILY_V6
		}

		want := l.route(prefix)

		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Dst: want.Dst, Table: want.Table},
			netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
		if err != nil {
			return fmt.Errorf("%w: listing routes for %s: %w", errCheck, prefix, err)
		}

		if len(routes) != 1 || routes[0].LinkIndex != l.primaryIndex ||
			routes[0].Protocol != netlink.RouteProtocol(RouteProtocol) {
			return fmt.Errorf("%w: %s is not routed only to %s", errCheck, prefix, l.spec.HostName)
		}
	}

	return nil
}

// routesToPrimary reports if a route has the primary as its device or as
// one of its next hops.
func (l *Link) routesToPrimary(route *netlink.Route) bool {
	if route.LinkIndex == l.primaryIndex {
		return true
	}

	for _, hop := range route.MultiPath {
		if hop.LinkIndex == l.primaryIndex {
			return true
		}
	}

	return false
}

// kernelRoute reports if the kernel keeps a route for the device itself:
// local, broadcast, anycast and multicast routes, and the IPv6 link-local
// prefix.
func kernelRoute(route *netlink.Route) bool {
	if route.Type != unix.RTN_UNICAST {
		return true
	}

	linkLocal := netip.MustParsePrefix("fe80::/64")
	prefix, ok := netip.Prefix{}, route.Dst != nil
	if ok {
		prefix, ok = netipPrefix(route.Dst)
	}

	return ok && route.Protocol == unix.RTPROT_KERNEL && prefix == linkLocal
}

// checkPrograms verifies that the policy programs are the only programs on
// their netkit hooks. Another program could pass traffic before ours, or
// end a chain with next.
func (l *Link) checkPrograms() error {
	for _, hook := range []struct {
		attach ebpf.AttachType
		prog   *ebpf.Program
	}{
		{ebpf.AttachNetkitPeer, l.objs.GuestOut},
		{ebpf.AttachNetkitPrimary, l.objs.GuestIn},
	} {
		if err := checkOnlyProgram(l.primaryIndex, hook.attach, hook.prog); err != nil {
			return err
		}
	}

	return nil
}

func (l *Link) checkNamespace() error {
	if err := l.checkNamespaceDevices(); err != nil {
		return err
	}

	return checkOnlyProgram(l.tapIndex, ebpf.AttachTCXIngress, l.objs.TapIn)
}

// checkNamespaceDevices checks the peer and the tap in the namespace of the microVM: up and
// without addresses.
func (l *Link) checkNamespaceDevices() error {
	for _, name := range []string{l.spec.PeerName, l.spec.TapName} {
		device, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("%w: %s is missing in the namespace of the microVM: %w", errCheck, name, err)
		}

		if device.Attrs().Flags&net.FlagUp == 0 {
			return fmt.Errorf("%w: %s is down", errCheck, name)
		}

		addrs, err := netlink.AddrList(device, netlink.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("%w: listing addresses of %s: %w", errCheck, name, err)
		}

		if len(addrs) != 0 {
			return fmt.Errorf("%w: %s has address %s in the namespace of the microVM", errCheck, name, addrs[0].IPNet)
		}
	}

	return nil
}

func checkOnlyProgram(ifindex int, attach ebpf.AttachType, prog *ebpf.Program) error {
	result, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
	if err != nil {
		return fmt.Errorf("%w: listing programs of %d: %w", errCheck, ifindex, err)
	}

	info, err := prog.Info()
	if err != nil {
		return fmt.Errorf("%w: reading program: %w", errCheck, err)
	}

	id, _ := info.ID()

	if len(result.Programs) != 1 || result.Programs[0].ID != id {
		return fmt.Errorf("%w: %d programs on hook %s of %d, want only ours", errCheck,
			len(result.Programs), attach, ifindex)
	}

	return nil
}

func applyRuleChange(rules ruleWriter, change ruleChange) error {
	key := lpmKey(change.prefix)

	if change.rule == nil {
		if err := rules.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("deleting rule %s: %w", change.prefix, err)
		}

		return nil
	}

	if err := rules.Update(key, ruleValue(change.rule), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("writing rule %s: %w", change.prefix, err)
	}

	return nil
}

func ruleValue(rule *compiledRule) linkbpfRule {
	value := linkbpfRule{Action: uint8(rule.action), Nports: uint8(len(rule.ports))}
	for i, port := range rule.ports {
		value.Ports[i].Protocol = port.Protocol
		value.Ports[i].First = port.First
		value.Ports[i].Last = port.Last
	}

	return value
}

// checkMaps verifies that the maps hold exactly the sources of the spec and
// the rules of the policy.
func (l *Link) checkMaps() error {
	if l.dirty {
		return fmt.Errorf("%w: the egress rules are between two policies after a failed update", errCheck)
	}

	sources := make(map[linkbpfLpmKey]uint8)
	for source, value := range l.spec.sources() {
		sources[lpmKey(source)] = value
	}

	// The addresses that the guest learned are sources too, in its prefixes to learn.
	learned, err := l.learnedSources()
	if err != nil {
		return fmt.Errorf("%w: %w", errCheck, err)
	}

	for _, addr := range learned {
		if !l.spec.learns(addr) {
			return fmt.Errorf("%w: learned source %s is not in a prefix to learn", errCheck, addr)
		}

		sources[lpmKey(hostPrefix(addr))] = sourceLearned
	}

	if err := checkMap(l.objs.Sources, sources); err != nil {
		return fmt.Errorf("%w: sources: %w", errCheck, err)
	}

	learnable := make(map[linkbpfLpmKey]uint8, len(l.spec.LearnPrefixes))
	for _, prefix := range l.spec.LearnPrefixes {
		learnable[lpmKey(prefix)] = 1
	}

	if err := checkMap(l.objs.Learnable, learnable); err != nil {
		return fmt.Errorf("%w: prefixes to learn: %w", errCheck, err)
	}

	rules := make(map[linkbpfLpmKey]linkbpfRule, len(l.rules))
	for i := range l.rules {
		rules[lpmKey(l.rules[i].prefix)] = ruleValue(&l.rules[i])
	}

	if err := checkMap(l.objs.Rules, rules); err != nil {
		return fmt.Errorf("%w: egress rules: %w", errCheck, err)
	}

	return nil
}

// checkMap verifies that a map holds exactly the wanted entries.
func checkMap[V comparable](m *ebpf.Map, want map[linkbpfLpmKey]V) error {
	var (
		key   linkbpfLpmKey
		value V
		count int
	)

	entries := m.Iterate()
	for entries.Next(&key, &value) {
		count++

		if wanted, ok := want[key]; !ok || wanted != value {
			return fmt.Errorf("unexpected entry for /%d of family %d", key.Prefixlen-keyFixedBits, key.Family)
		}
	}

	if err := entries.Err(); err != nil {
		return fmt.Errorf("reading the map: %w", err)
	}

	if count != len(want) {
		return fmt.Errorf("%d entries, want %d", count, len(want))
	}

	return nil
}

func lpmKey(prefix netip.Prefix) linkbpfLpmKey {
	key := linkbpfLpmKey{Prefixlen: uint32(keyFixedBits + prefix.Bits())}

	addr := prefix.Addr()
	if addr.Is4() {
		key.Family = familyIPv4
		raw := addr.As4()
		copy(key.Addr[:], raw[:])
	} else {
		key.Family = familyIPv6
		key.Addr = addr.As16()
	}

	return key
}

// ipv4NetworkOrder returns an IPv4 address as a uint32 whose bytes in memory
// are the address in network order, as the program reads a __be32.
func ipv4NetworkOrder(addr netip.Addr) uint32 {
	raw := addr.As4()

	return binary.NativeEndian.Uint32(raw[:])
}

// inNetns runs fn on a thread in a network namespace, and then returns the
// thread to its own namespace before it unlocks it.
//
// Ending the goroutine while the thread is locked is not enough: the main
// thread cannot exit, so the runtime would park it in the namespace for
// good, and the namespace would never go away. If the thread cannot return,
// it stays locked, and the runtime ends it or parks it.
func inNetns(netns *os.File, fn func() error) error {
	errs := make(chan error, 1)

	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("opening the network namespace of the thread: %w", err)

			return
		}
		defer origin.Close()

		if err := unix.Setns(int(netns.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errs <- fmt.Errorf("entering network namespace %s: %w", netns.Name(), err)

			return
		}

		err = fn()

		if restoreErr := unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET); restoreErr != nil {
			errs <- errors.Join(err, fmt.Errorf("leaving network namespace %s: %w", netns.Name(), restoreErr))

			return
		}

		runtime.UnlockOSThread()
		errs <- err
	}()

	return <-errs
}
