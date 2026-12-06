package chaindrive

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The names of the pins of a masquerade in its pin directory.
const (
	pinUplinkIn   = "link_uplink_in"
	pinMasqConfig = "map_masq_config"
	pinNatOut     = "map_nat_out"
	pinNatIn      = "map_nat_in"
	pinFwdIn      = "map_forwards_in"
	pinFwdOut     = "map_forwards_out"
)

// minNATPorts is the fewest ports that a masquerade takes outside the ephemeral ports of the
// host, when it shares the address of the host.
const minNATPorts = 1024

var errMasquerade = errors.New("chaindrive: invalid masquerade")

// MasqueradeSpec describes the masquerade of a network: what its guests send out of an
// uplink of the host leaves with one IPv4 address, and the replies go back to them.
type MasqueradeSpec struct {
	// Uplink is the device of the host that the masquerade sends out of and takes the
	// replies from. It must be named: the masquerade never picks one.
	Uplink string
	// Address is the IPv4 address that the guests send from, which the network of the
	// uplink routes to it. An address of the host shares the host's ports: the masquerade
	// then takes ports outside the ephemeral ports of the host, and leaves what it does not
	// map to the host.
	Address netip.Addr
	// PortMin and PortMax are the ports of the masquerade. Zero picks them.
	PortMin, PortMax uint16
	// Prefix6 is the IPv6 prefix of the guests, which the uplink forwards as it is, without
	// NAT: out to where the main table routes it, and back in to the guest that the VRF
	// routes it to. The uplink answers neighbour solicitations for the addresses of the
	// guests, so the prefix can be on the link of the uplink. Zero forwards no IPv6.
	Prefix6 netip.Prefix
	// VRF is the VRF of the guests. The masquerade takes what the unreachable default of
	// the VRF would drop, and nothing that the VRF routes or has as its own address, so the
	// VRF needs that default, for IPv4 and, with Prefix6, IPv6, such as
	// ip route add vrf VRF unreachable default metric 4278198272.
	VRF string
	// PinDir is a directory in a bpffs that the masquerade is pinned in, so that it keeps
	// its program on the uplink and its connections when the process exits.
	PinDir string
}

// masqueradeObjects are the program and maps of a masquerade.
type masqueradeObjects struct {
	UplinkIn    *ebpf.Program `ebpf:"uplink_in"`
	MasqConfig  *ebpf.Map     `ebpf:"masq_config"`
	NatOut      *ebpf.Map     `ebpf:"nat_out"`
	NatIn       *ebpf.Map     `ebpf:"nat_in"`
	Counters    *ebpf.Map     `ebpf:"counters"`
	ForwardsIn  *ebpf.Map     `ebpf:"forwards_in"`
	ForwardsOut *ebpf.Map     `ebpf:"forwards_out"`
}

func (o *masqueradeObjects) close() error {
	return errors.Join(o.UplinkIn.Close(), o.MasqConfig.Close(), o.NatOut.Close(), o.NatIn.Close(), o.Counters.Close(),
		o.ForwardsIn.Close(), o.ForwardsOut.Close())
}

// masqueradeLayoutVersion is the version of the layout of a pinned masquerade: its pins, its
// maps and the meaning of their values, and its configuration. It is apart from the version
// of links, so that a change of links does not build the masquerade again, which loses its
// connections. Bump it with any change of them.
//
//nolint:gochecknoglobals // a variable, as layoutVersion is, so that tests can change it
var masqueradeLayoutVersion uint64 = 6

// masqueradeState are the maps of the connections and port forwards of a masquerade, by their
// names in the programs, with their pins and the first layout whose maps have the keys,
// values and meaning that this version gives them. A masquerade built again over one pinned
// at a layout from that one to masqueradeLayoutVersion shares them, so that its connections
// and the links that translate through them live through it. Raise since with any change
// of a map.
//
//nolint:gochecknoglobals // a table of constants
var masqueradeState = map[string]struct {
	pin   string
	since uint64
}{
	"nat_out": {pinNatOut, 4}, "nat_in": {pinNatIn, 4},
	"forwards_in": {pinFwdIn, 6}, "forwards_out": {pinFwdOut, 6},
}

// Masquerade is the masquerade of a network, with its program attached to the uplink.
type Masquerade struct {
	mu     sync.Mutex
	spec   MasqueradeSpec
	config linkbpfMasqSettings
	objs   masqueradeObjects
	link   link.Link
}

// NewMasquerade builds the masquerade of spec, or takes over the one pinned in spec.PinDir:
// its connections stay, and the program of this version takes the place of the pinned one.
// A pinned masquerade of another layout is replaced, make before break: it keeps its
// connections and port forwards when this version reads their maps (masqueradeState).
func NewMasquerade(spec MasqueradeSpec) (*Masquerade, error) {
	m := &Masquerade{spec: spec}

	if err := m.configure(); err != nil {
		return nil, err
	}

	if spec.PinDir == "" || !filepath.IsAbs(spec.PinDir) {
		return nil, fmt.Errorf("%w: PinDir %q must be an absolute path", errMasquerade, spec.PinDir)
	}

	version, err := readLayoutVersion(spec.PinDir)
	if err == nil && version == masqueradeLayoutVersion {
		err = m.adopt()
		if err == nil {
			return m, nil
		}
	}

	// Nothing pinned, another layout, or a masquerade that cannot be taken over: build it
	// again, with the connections and port forwards of the pinned one where this version
	// reads its maps.
	m.release()

	shared, err := m.pinnedState()
	if err != nil {
		return nil, err
	}

	defer func() {
		for _, pinned := range shared {
			pinned.Close()
		}
	}()

	if err := m.create(shared); err != nil {
		return nil, err
	}

	return m, nil
}

// pinnedState opens the maps of masqueradeState of the pinned masquerade, for one completely
// pinned at a layout whose maps this version reads. A newer layout may have changed them.
func (m *Masquerade) pinnedState() (map[string]*ebpf.Map, error) {
	version, err := readLayoutVersion(m.spec.PinDir)
	if err != nil || version > masqueradeLayoutVersion {
		return nil, nil //nolint:nilerr // nothing pinned completely: nothing to share
	}

	shared := map[string]*ebpf.Map{}

	for name, state := range masqueradeState {
		if version < state.since {
			continue
		}

		pinned, err := ebpf.LoadPinnedMap(filepath.Join(m.spec.PinDir, state.pin), nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			for _, opened := range shared {
				opened.Close()
			}

			return nil, fmt.Errorf("loading the pinned %s: %w", state.pin, err)
		}

		shared[name] = pinned
	}

	return shared, nil
}

// configure checks the spec and works out the configuration of the programs.
func (m *Masquerade) configure() error {
	if m.spec.Uplink == "" || !m.spec.Address.Is4() {
		return fmt.Errorf("%w: it needs an uplink and an IPv4 address", errMasquerade)
	}

	uplink, err := netlink.LinkByName(m.spec.Uplink)
	if err != nil {
		return fmt.Errorf("finding uplink %s: %w", m.spec.Uplink, err)
	}

	table, err := m.vrfTable()
	if err != nil {
		return err
	}

	if err := checkUnreachableDefault(m.spec.VRF, table, netlink.FAMILY_V4); err != nil {
		return err
	}

	// The route lookups of the programs refuse a device that does not forward. The uplink
	// is the host's, so the masquerade does not turn it on.
	if !forwarding("ipv4", m.spec.Uplink) {
		return fmt.Errorf("%w: IPv4 forwarding is off on uplink %s: set net.ipv4.conf.%s.forwarding=1",
			errMasquerade, m.spec.Uplink, m.spec.Uplink)
	}

	own, err := hostHasAddress(m.spec.Address)
	if err != nil {
		return err
	}

	portMin, portMax := m.spec.PortMin, m.spec.PortMax
	if portMin == 0 || portMax == 0 {
		portMin, portMax, err = natPorts(own)
		if err != nil {
			return err
		}
	}

	if portMax < portMin || portMin == 0 {
		return fmt.Errorf("%w: ports %d to %d", errMasquerade, portMin, portMax)
	}

	m.config = linkbpfMasqSettings{
		Address:       ipv4NetworkOrder(m.spec.Address),
		UplinkIfindex: uint32(uplink.Attrs().Index),
		PortMin:       portMin,
		PortMax:       portMax,
		VrfTable:      table,
	}
	if own {
		m.config.Own = 1
	}

	return m.configure6(uplink)
}

// configure6 works out the forwarding of the IPv6 of the guests.
func (m *Masquerade) configure6(uplink netlink.Link) error {
	if !m.spec.Prefix6.IsValid() {
		return nil
	}

	prefix := m.spec.Prefix6
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
		return fmt.Errorf("%w: IPv6 forwarding needs an IPv6 prefix, not %s", errMasquerade, prefix)
	}

	if !forwarding("ipv6", m.spec.Uplink) {
		return fmt.Errorf("%w: IPv6 forwarding is off on uplink %s: set net.ipv6.conf.%s.forwarding=1, "+
			"and accept_ra=2 if the uplink takes its address from router advertisements",
			errMasquerade, m.spec.Uplink, m.spec.Uplink)
	}

	if err := checkUnreachableDefault(m.spec.VRF, m.config.VrfTable, netlink.FAMILY_V6); err != nil {
		return err
	}

	m.config.Prefix6 = prefix.Addr().As16()
	m.config.Prefix6Len = uint8(prefix.Bits())
	copy(m.config.UplinkMac[:], uplink.Attrs().HardwareAddr)

	return nil
}

// vrfTable returns the table of the VRF of the guests.
func (m *Masquerade) vrfTable() (uint32, error) {
	if m.spec.VRF == "" {
		return 0, fmt.Errorf("%w: it needs the VRF of the guests", errMasquerade)
	}

	vrf, err := netlink.LinkByName(m.spec.VRF)
	if err != nil {
		return 0, fmt.Errorf("finding VRF %s: %w", m.spec.VRF, err)
	}

	table, ok := vrf.(*netlink.Vrf)
	if !ok {
		return 0, fmt.Errorf("%w: %s is a %s, not a VRF", errMasquerade, m.spec.VRF, vrf.Type())
	}

	return table.Table, nil
}

// checkUnreachableDefault checks that the table of a VRF has an unreachable, blackhole or
// prohibit default route for a family, which the masquerade takes what it would drop from.
func checkUnreachableDefault(vrf string, table uint32, family int) error {
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: int(table)}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("listing the routes of VRF %s: %w", vrf, err)
	}

	for _, route := range routes {
		ones := 0
		if route.Dst != nil {
			ones, _ = route.Dst.Mask.Size()
		}

		if ones == 0 && (route.Type == unix.RTN_UNREACHABLE || route.Type == unix.RTN_BLACKHOLE ||
			route.Type == unix.RTN_PROHIBIT) {
			return nil
		}
	}

	name := map[int]string{netlink.FAMILY_V4: "IPv4", netlink.FAMILY_V6: "IPv6"}[family]
	flag := map[int]string{netlink.FAMILY_V4: "-4", netlink.FAMILY_V6: "-6"}[family]

	return fmt.Errorf("%w: VRF %s has no unreachable default for %s, which the masquerade takes what it "+
		"would drop from: ip %s route add vrf %s unreachable default metric 4278198272",
		errMasquerade, vrf, name, flag, vrf)
}

// hostHasAddress reports whether a device of the host has addr.
func hostHasAddress(addr netip.Addr) (bool, error) {
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return false, fmt.Errorf("listing the addresses of the host: %w", err)
	}

	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.Unmap() == addr {
			return true, nil
		}
	}

	return false, nil
}

// natPorts picks the ports of a masquerade: all but the well-known ones for an address of
// its own, and the ports above or below the ephemeral ports of the host for an address of
// the host. The ephemeral ports are read, never changed.
// localPortRange returns the ephemeral ports of the host.
func localPortRange() (uint16, uint16, error) {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, fmt.Errorf("reading the ephemeral ports of the host: %w", err)
	}

	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("%w: ip_local_port_range is %q", errMasquerade, raw)
	}

	low, err1 := strconv.ParseUint(fields[0], 10, 16)
	high, err2 := strconv.ParseUint(fields[1], 10, 16)

	if err := errors.Join(err1, err2); err != nil {
		return 0, 0, fmt.Errorf("parsing ip_local_port_range: %w", err)
	}

	return uint16(low), uint16(high), nil
}

func natPorts(own bool) (uint16, uint16, error) {
	if !own {
		return 1024, 65535, nil
	}

	low16, high16, err := localPortRange()
	if err != nil {
		return 0, 0, err
	}

	low, high := uint64(low16), uint64(high16)

	if 65535-high >= minNATPorts {
		return uint16(high + 1), 65535, nil
	}

	if low-1024 >= minNATPorts {
		return 1024, uint16(low - 1), nil
	}

	return 0, 0, fmt.Errorf("%w: the ephemeral ports %d to %d of the host leave fewer than %d ports",
		errMasquerade, low, high, minNATPorts)
}

// create builds the masquerade with the maps of shared in place of new ones, make before
// break: its program is attached in front of the pinned one, if there is one, which then
// goes with its pins. Shared maps that cilium/ebpf finds incompatible give way to new ones.
func (m *Masquerade) create(shared map[string]*ebpf.Map) error {
	spec, err := loadLinkbpf()
	if err != nil {
		return fmt.Errorf("loading program spec: %w", err)
	}

	err = spec.LoadAndAssign(&m.objs, &ebpf.CollectionOptions{MapReplacements: shared})
	if errors.Is(err, ebpf.ErrMapIncompatible) && len(shared) > 0 {
		err = spec.LoadAndAssign(&m.objs, nil)
	}

	if err != nil {
		return fmt.Errorf("loading the masquerade: %w", err)
	}

	if err := m.objs.MasqConfig.Put(uint32(0), m.config); err != nil {
		return errors.Join(fmt.Errorf("writing the masquerade configuration: %w", err), m.objs.close())
	}

	// First on the hook: the program takes only the replies of its mappings, and passes
	// everything else on.
	m.link, err = link.AttachTCX(link.TCXOptions{
		Interface: int(m.config.UplinkIfindex),
		Program:   m.objs.UplinkIn,
		Attach:    ebpf.AttachTCXIngress,
		Anchor:    link.Head(),
	})
	if err != nil {
		return errors.Join(fmt.Errorf("attaching the masquerade to %s: %w", m.spec.Uplink, err), m.objs.close())
	}

	// The pinned masquerade, behind the new one, goes now. If it cannot, it stays, and the
	// new one goes.
	if err := m.detachPinned(); err != nil {
		err = errors.Join(err, m.link.Detach())
		m.release()

		return err
	}

	if err := checkPinDir(m.spec.PinDir); err != nil {
		return errors.Join(err, m.Delete())
	}

	if err := m.pin(); err != nil {
		return errors.Join(err, m.Delete())
	}

	return nil
}

func (m *Masquerade) pins() map[string]interface{ Pin(string) error } {
	return map[string]interface{ Pin(string) error }{
		pinUplinkIn: m.link, pinMasqConfig: m.objs.MasqConfig, pinNatOut: m.objs.NatOut,
		pinNatIn: m.objs.NatIn, pinCounters: m.objs.Counters, pinFwdIn: m.objs.ForwardsIn, pinFwdOut: m.objs.ForwardsOut,
	}
}

func (m *Masquerade) pin() error {
	for name, object := range m.pins() {
		if err := object.Pin(filepath.Join(m.spec.PinDir, name)); err != nil {
			return fmt.Errorf("pinning %s in %s: %w", name, m.spec.PinDir, err)
		}
	}

	return pinLayoutVersion(m.spec.PinDir, masqueradeLayoutVersion)
}

// adopt takes over the pinned masquerade: its maps and its link on the uplink, with the
// program of this version in place, and the configuration of the spec.
func (m *Masquerade) adopt() error {
	for name, target := range map[string]**ebpf.Map{
		pinMasqConfig: &m.objs.MasqConfig, pinNatOut: &m.objs.NatOut, pinNatIn: &m.objs.NatIn, pinCounters: &m.objs.Counters,
		pinFwdIn: &m.objs.ForwardsIn, pinFwdOut: &m.objs.ForwardsOut,
	} {
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(m.spec.PinDir, name), nil)
		if err != nil {
			return fmt.Errorf("%w: loading %s: %w", errPartial, name, err)
		}

		*target = pinned
	}

	attached, err := link.LoadPinnedLink(filepath.Join(m.spec.PinDir, pinUplinkIn), nil)
	if err != nil {
		return fmt.Errorf("%w: loading %s: %w", errPartial, pinUplinkIn, err)
	}

	m.link = attached

	ifindex, attach, progID, err := linkTarget(attached)
	if err != nil || ifindex != int(m.config.UplinkIfindex) || attach != ebpf.AttachTCXIngress {
		return fmt.Errorf("%w: the masquerade is not on the tcx ingress of %s", errAdopt, m.spec.Uplink)
	}

	running, err := ebpf.NewProgramFromID(progID)
	if err != nil {
		return fmt.Errorf("loading the program of the masquerade: %w", err)
	}
	defer running.Close()

	spec, err := loadLinkbpf()
	if err != nil {
		return fmt.Errorf("loading program spec: %w", err)
	}

	var next masqueradeObjects

	err = spec.LoadAndAssign(&next, &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"masq_config": m.objs.MasqConfig, "nat_out": m.objs.NatOut, "nat_in": m.objs.NatIn, "counters": m.objs.Counters,
		"forwards_in": m.objs.ForwardsIn, "forwards_out": m.objs.ForwardsOut,
	}})
	if err != nil {
		return fmt.Errorf("%w: loading the masquerade with the pinned maps: %w", errLayout, err)
	}

	defer next.close()

	m.objs.UplinkIn = next.UplinkIn
	next.UplinkIn = nil

	if same, err := sameProgram(running, m.objs.UplinkIn); err != nil || !same {
		if err := m.link.Update(m.objs.UplinkIn); err != nil {
			return fmt.Errorf("replacing the program of the masquerade: %w", err)
		}
	}

	if err := m.objs.MasqConfig.Put(uint32(0), m.config); err != nil {
		return fmt.Errorf("writing the masquerade configuration: %w", err)
	}

	return nil
}

// release closes what the process holds of the masquerade, and leaves it in the kernel.
func (m *Masquerade) release() {
	if m.link != nil {
		_ = m.link.Close()
		m.link = nil
	}

	_ = m.objs.close()
	m.objs = masqueradeObjects{}
}

// detachPinned detaches a pinned masquerade, if there is one, and removes its pins.
func (m *Masquerade) detachPinned() error {
	if attached, err := link.LoadPinnedLink(filepath.Join(m.spec.PinDir, pinUplinkIn), nil); err == nil {
		_ = attached.Detach()
		_ = attached.Close()
	}

	if err := os.RemoveAll(m.spec.PinDir); err != nil {
		return fmt.Errorf("removing pin directory %s: %w", m.spec.PinDir, err)
	}

	return nil
}

// sharedMaps are the maps that the links of the network share with the masquerade.
func (m *Masquerade) sharedMaps() map[string]*ebpf.Map {
	m.mu.Lock()
	defer m.mu.Unlock()

	return map[string]*ebpf.Map{
		"masq_config": m.objs.MasqConfig, "nat_out": m.objs.NatOut, "nat_in": m.objs.NatIn,
		"forwards_in": m.objs.ForwardsIn, "forwards_out": m.objs.ForwardsOut,
	}
}

// Forget removes the connections of the link with the primary primaryIndex, before the link
// goes, so that a late reply cannot reach a guest that gets its address later.
func (m *Masquerade) Forget(primaryIndex int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return errors.Join(forget(m.objs.NatIn, m.objs.NatOut, primaryIndex),
		unforwardLink(m.objs.ForwardsIn, m.objs.ForwardsOut, primaryIndex))
}

// PortForward is a port of the address of the masquerade, which the connections that peers
// open to it reach a port of a guest through.
type PortForward struct {
	// Protocol is ProtocolTCP or ProtocolUDP.
	Protocol uint8
	// Port is the port of the masquerade.
	Port uint16
	// Guest and GuestPort are the address and port of the guest.
	Guest     netip.Addr
	GuestPort uint16
	// PrimaryIndex is the index of the primary of the link of the guest.
	PrimaryIndex int
}

var errForward = errors.New("chaindrive: invalid port forward")

// Forward forwards a port of the masquerade to a port of a guest. A port of the host's own
// address must be outside the local port range of the host, and no socket of the host may
// have it: the port forward takes its packets before the host. A port that another guest
// has is refused, unless the link of that guest is gone; forwarding it again to the same
// guest changes nothing.
func (m *Masquerade) Forward(forward PortForward) error {
	if forward.Protocol != ProtocolTCP && forward.Protocol != ProtocolUDP || forward.Port == 0 ||
		forward.GuestPort == 0 || !forward.Guest.Is4() {
		return fmt.Errorf("%w: %+v", errForward, forward)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	inKey := linkbpfForwardInKey{Protocol: forward.Protocol, Port: forward.Port}
	target := linkbpfForwardTarget{
		Guest: ipv4NetworkOrder(forward.Guest), GuestPort: forward.GuestPort,
		PrimaryIfindex: uint32(forward.PrimaryIndex),
	}

	var existing linkbpfForwardTarget
	if err := m.objs.ForwardsIn.Lookup(inKey, &existing); err == nil {
		if existing == target {
			return nil
		}

		if linkExists(int(existing.PrimaryIfindex)) {
			return fmt.Errorf("%w: port %d is forwarded to another guest", errForward, forward.Port)
		}

		// The link of that guest is gone without its forwards: they are stale.
		if err := unforwardLink(m.objs.ForwardsIn, m.objs.ForwardsOut, int(existing.PrimaryIfindex)); err != nil {
			return err
		}
	}

	if m.config.Own == 1 {
		if err := checkHostPort(forward); err != nil {
			return err
		}
	}

	outKey := linkbpfForwardOutKey{Protocol: forward.Protocol, GuestPort: forward.GuestPort, Guest: target.Guest}

	if err := m.objs.ForwardsOut.Update(outKey, forward.Port, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("forwarding port %d: %w", forward.Port, err)
	}

	if err := m.objs.ForwardsIn.Update(inKey, target, ebpf.UpdateNoExist); err != nil {
		return errors.Join(fmt.Errorf("forwarding port %d: %w", forward.Port, err), m.objs.ForwardsOut.Delete(outKey))
	}

	return nil
}

// checkHostPort refuses a port of the host's own address that the host may use.
func checkHostPort(forward PortForward) error {
	low, high, err := localPortRange()
	if err != nil {
		return err
	}

	if forward.Port >= low && forward.Port <= high {
		return fmt.Errorf("%w: port %d is in the local port range %d-%d of the host", errForward, forward.Port, low, high)
	}

	network := map[uint8]string{ProtocolTCP: "tcp4", ProtocolUDP: "udp4"}[forward.Protocol]
	address := fmt.Sprintf(":%d", forward.Port)

	if forward.Protocol == ProtocolTCP {
		listener, err := net.Listen(network, address)
		if err != nil {
			return fmt.Errorf("%w: port %d is in use on the host: %w", errForward, forward.Port, err)
		}

		return listener.Close()
	}

	conn, err := net.ListenPacket(network, address)
	if err != nil {
		return fmt.Errorf("%w: port %d is in use on the host: %w", errForward, forward.Port, err)
	}

	return conn.Close()
}

// Unforward removes the port forward of a port of the masquerade.
func (m *Masquerade) Unforward(protocol uint8, port uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	inKey := linkbpfForwardInKey{Protocol: protocol, Port: port}

	var target linkbpfForwardTarget

	err := m.objs.ForwardsIn.Lookup(inKey, &target)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("finding the forward of port %d: %w", port, err)
	}

	outKey := linkbpfForwardOutKey{Protocol: protocol, GuestPort: target.GuestPort, Guest: target.Guest}

	return errors.Join(ignoreMissing(m.objs.ForwardsIn.Delete(inKey)), ignoreMissing(m.objs.ForwardsOut.Delete(outKey)))
}

// linkExists reports whether the host has a link with index, or may have it.
func linkExists(index int) bool {
	_, err := netlink.LinkByIndex(index)

	var notFound netlink.LinkNotFoundError

	return !errors.As(err, &notFound)
}

// unforwardLink removes the port forwards to the link with the primary primaryIndex.
func unforwardLink(in, out *ebpf.Map, primaryIndex int) error {
	var (
		key    linkbpfForwardInKey
		target linkbpfForwardTarget
		stale  []linkbpfForwardInKey
		outs   []linkbpfForwardOutKey
	)

	entries := in.Iterate()
	for entries.Next(&key, &target) {
		if int(target.PrimaryIfindex) == primaryIndex {
			stale = append(stale, key)
			outs = append(outs, linkbpfForwardOutKey{Protocol: key.Protocol, GuestPort: target.GuestPort, Guest: target.Guest})
		}
	}

	if err := entries.Err(); err != nil {
		return fmt.Errorf("listing the port forwards: %w", err)
	}

	errs := make([]error, 0, 2*len(stale))
	for i := range stale {
		errs = append(errs, ignoreMissing(in.Delete(&stale[i])), ignoreMissing(out.Delete(&outs[i])))
	}

	return errors.Join(errs...)
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}

	return err
}

// ForgetPinned is Forget for the masquerade pinned in pinDir, which needs neither its spec
// nor its uplink. Without a masquerade in pinDir, there is nothing to forget.
func ForgetPinned(pinDir string, primaryIndex int) error {
	natIn, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinNatIn), nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("loading %s: %w", pinNatIn, err)
	}
	defer natIn.Close()

	natOut, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinNatOut), nil)
	if err != nil {
		return fmt.Errorf("loading %s: %w", pinNatOut, err)
	}
	defer natOut.Close()

	fwdIn, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinFwdIn), nil)
	if err != nil {
		return fmt.Errorf("loading %s: %w", pinFwdIn, err)
	}
	defer fwdIn.Close()

	fwdOut, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinFwdOut), nil)
	if err != nil {
		return fmt.Errorf("loading %s: %w", pinFwdOut, err)
	}
	defer fwdOut.Close()

	return errors.Join(forget(natIn, natOut, primaryIndex), unforwardLink(fwdIn, fwdOut, primaryIndex))
}

// DeletePinnedMasquerade detaches the masquerade pinned in pinDir, if there is one, and removes its
// pins, without its spec.
func DeletePinnedMasquerade(pinDir string) error {
	return (&Masquerade{spec: MasqueradeSpec{PinDir: pinDir}}).detachPinned()
}

func forget(natIn, natOut *ebpf.Map, primaryIndex int) error {
	var (
		key    linkbpfNatInKey
		target linkbpfNatTarget
		stale  []linkbpfNatInKey
		outs   []linkbpfNatOutKey
	)

	entries := natIn.Iterate()
	for entries.Next(&key, &target) {
		if int(target.PrimaryIfindex) != primaryIndex {
			continue
		}

		stale = append(stale, key)
		outs = append(outs, linkbpfNatOutKey{
			Protocol: key.Protocol, Guest: target.Guest, Remote: key.Remote,
			GuestPort: target.GuestPort, RemotePort: key.RemotePort,
		})
	}

	if err := entries.Err(); err != nil {
		return fmt.Errorf("listing the connections of the masquerade: %w", err)
	}

	var errs []error

	for i := range stale {
		if err := natIn.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}

		if err := natOut.Delete(&outs[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Counters returns the counters of the program on the uplink.
func (m *Masquerade) Counters() (Counters, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return readCounters(m.objs.Counters)
}

// Close releases the masquerade and leaves it pinned and attached.
func (m *Masquerade) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.release()

	return nil
}

// Delete removes the pins of the masquerade and detaches its program.
func (m *Masquerade) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	err := os.RemoveAll(m.spec.PinDir)

	if m.link != nil {
		err = errors.Join(err, m.link.Detach())
	}

	m.release()

	return err
}
