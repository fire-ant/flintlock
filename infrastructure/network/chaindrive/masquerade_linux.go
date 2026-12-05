package chaindrive

import (
	"errors"
	"fmt"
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
	UplinkIn   *ebpf.Program `ebpf:"uplink_in"`
	MasqConfig *ebpf.Map     `ebpf:"masq_config"`
	NatOut     *ebpf.Map     `ebpf:"nat_out"`
	NatIn      *ebpf.Map     `ebpf:"nat_in"`
	Counters   *ebpf.Map     `ebpf:"counters"`
}

func (o *masqueradeObjects) close() error {
	return errors.Join(o.UplinkIn.Close(), o.MasqConfig.Close(), o.NatOut.Close(), o.NatIn.Close(), o.Counters.Close())
}

// masqueradeLayoutVersion is the version of the layout of a pinned masquerade: its pins, its
// maps and the meaning of their values, and its configuration. It is apart from the version
// of links, so that a change of links does not build the masquerade again, which loses its
// connections. Bump it with any change of them.
//
//nolint:gochecknoglobals // a variable, as layoutVersion is, so that tests can change it
var masqueradeLayoutVersion uint64 = 5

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
// A pinned masquerade of another layout is replaced, which drops its connections.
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
	// again. Its connections are lost.
	m.release()

	if err := m.detachPinned(); err != nil {
		return nil, err
	}

	if err := m.create(); err != nil {
		return nil, err
	}

	return m, nil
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
func natPorts(own bool) (uint16, uint16, error) {
	if !own {
		return 1024, 65535, nil
	}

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

	if 65535-high >= minNATPorts {
		return uint16(high + 1), 65535, nil
	}

	if low-1024 >= minNATPorts {
		return 1024, uint16(low - 1), nil
	}

	return 0, 0, fmt.Errorf("%w: the ephemeral ports %d to %d of the host leave fewer than %d ports",
		errMasquerade, low, high, minNATPorts)
}

func (m *Masquerade) create() error {
	if err := checkPinDir(m.spec.PinDir); err != nil {
		return err
	}

	spec, err := loadLinkbpf()
	if err != nil {
		return fmt.Errorf("loading program spec: %w", err)
	}

	if err := spec.LoadAndAssign(&m.objs, nil); err != nil {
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

	if err := m.pin(); err != nil {
		return errors.Join(err, m.Delete())
	}

	return nil
}

func (m *Masquerade) pins() map[string]interface{ Pin(string) error } {
	return map[string]interface{ Pin(string) error }{
		pinUplinkIn: m.link, pinMasqConfig: m.objs.MasqConfig, pinNatOut: m.objs.NatOut,
		pinNatIn: m.objs.NatIn, pinCounters: m.objs.Counters,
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

	return map[string]*ebpf.Map{"masq_config": m.objs.MasqConfig, "nat_out": m.objs.NatOut, "nat_in": m.objs.NatIn}
}

// Forget removes the connections of the link with the primary primaryIndex, before the link
// goes, so that a late reply cannot reach a guest that gets its address later.
func (m *Masquerade) Forget(primaryIndex int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return forget(m.objs.NatIn, m.objs.NatOut, primaryIndex)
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

	return forget(natIn, natOut, primaryIndex)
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
