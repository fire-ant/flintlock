package microvmlink

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Adapter is a chained link: the tap of a microVM joined to the device of
// the main plugin of a CNI chain.
type Adapter struct {
	mu sync.Mutex

	spec        ChainSpec
	netnsCookie uint64
	deviceIndex int
	tapIndex    int
	outerL2     bool
	guest       GuestConfig
	objs        adapterObjects
	links       []link.Link
	// The addresses and routes that the link moved from the device to the
	// guest, which Delete gives back: routes of every table, which the
	// kernel removes with the last address of the device.
	addrs   []netlink.Addr
	routes  []netlink.Route
	closed  bool
	deleted bool
}

// adapterObjects are the programs that a chained link loads: only the
// adapter, not the policy.
type adapterObjects struct {
	TapIn    *ebpf.Program `ebpf:"tap_in"`
	DevIn    *ebpf.Program `ebpf:"dev_in"`
	Counters *ebpf.Map     `ebpf:"counters"`
}

func (o *adapterObjects) Close() error {
	var errs []error

	for _, closer := range []interface{ Close() error }{o.TapIn, o.DevIn, o.Counters} {
		if closer != nil {
			errs = append(errs, closer.Close())
		}
	}

	return errors.Join(errs...)
}

// Chain adds a chained link to the device of the main plugin. If a step
// fails, the steps before it are undone.
func Chain(spec ChainSpec) (_ *Adapter, err error) {
	spec.setDefaults()
	if err := spec.validate(); err != nil {
		return nil, err
	}

	a := &Adapter{spec: spec}

	netns, err := os.Open(spec.Namespace)
	if err != nil {
		return nil, fmt.Errorf("opening network namespace %s: %w", spec.Namespace, err)
	}
	defer netns.Close()

	if a.netnsCookie, err = namespaceCookie(netns); err != nil {
		return nil, err
	}

	var undo []func() error

	defer func() {
		if err == nil {
			return
		}

		for i := len(undo) - 1; i >= 0; i-- {
			if undoErr := undo[i](); undoErr != nil {
				err = errors.Join(err, fmt.Errorf("undoing: %w", undoErr))
			}
		}
	}()

	if err := inNetns(netns, a.inspect); err != nil {
		return nil, err
	}

	if err := inNetns(netns, a.createTap); err != nil {
		return nil, err
	}

	undo = append(undo, a.deleteTap)

	if err := a.load(); err != nil {
		return nil, err
	}

	undo = append(undo, a.objs.Close)

	if err := inNetns(netns, a.attach); err != nil {
		return nil, err
	}

	undo = append(undo, a.detach, func() error { return inNetns(netns, a.restoreAddresses) })

	if err := inNetns(netns, a.moveAddresses); err != nil {
		return nil, err
	}

	return a, nil
}

// inspect reads the device of the main plugin, and works out the
// configuration of the guest from it.
func (a *Adapter) inspect() error {
	device, err := netlink.LinkByName(a.spec.Device)
	if err != nil {
		return fmt.Errorf("finding device %s: %w", a.spec.Device, err)
	}

	switch dev := device.(type) {
	case *netlink.Veth:
		a.outerL2 = true
	case *netlink.Netkit:
		a.outerL2 = dev.Mode == netlink.NETKIT_MODE_L2
	default:
		return fmt.Errorf("%w: %s is a %s", errUnsupportedDevice, a.spec.Device, device.Type())
	}

	a.deviceIndex = device.Attrs().Index
	a.guest.MTU = device.Attrs().MTU

	if a.guest.MAC, err = a.guestMAC(device); err != nil {
		return err
	}

	addrs, err := netlink.AddrList(device, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("listing addresses of %s: %w", a.spec.Device, err)
	}

	for _, addr := range addrs {
		prefix, ok := netipPrefix(addr.IPNet)
		if !ok || isIPv6LinkLocal(prefix.Addr()) {
			continue
		}

		// Behind an L3 device the guest has no neighbours to resolve.
		if !a.outerL2 {
			prefix = netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())
		}

		a.guest.Addresses = append(a.guest.Addresses, prefix)
		a.addrs = append(a.addrs, addr)
	}

	if len(a.addrs) == 0 {
		return fmt.Errorf("%w: %s", errNoAddresses, a.spec.Device)
	}

	if a.routes, err = deviceRoutes(a.deviceIndex); err != nil {
		return fmt.Errorf("listing routes of %s: %w", a.spec.Device, err)
	}

	// On-link routes first, so that the gateways of the others are
	// reachable when the routes are added in order.
	slices.SortStableFunc(a.routes, func(x, y netlink.Route) int {
		return boolOrder(x.Gw != nil) - boolOrder(y.Gw != nil)
	})

	a.guest.Routes = a.guestRoutes()

	return nil
}

// isIPv6LinkLocal reports an address of fe80::/10, which the kernel gives a
// device and which stays with it. IPv4 link-local addresses, such as those
// some plugins give for egress, move with the others.
func isIPv6LinkLocal(addr netip.Addr) bool {
	return addr.Is6() && addr.IsLinkLocalUnicast()
}

// deviceRoutes lists the routes through a device in every table, but those
// that the kernel keeps for its addresses, sorted with on-link routes first
// so that the gateways of the others are reachable when they are added in
// order.
func deviceRoutes(index int) ([]netlink.Route, error) {
	all, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{LinkIndex: index, Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}

	routes := make([]netlink.Route, 0, len(all))

	for _, route := range all {
		if route.Protocol != unix.RTPROT_KERNEL {
			routes = append(routes, route)
		}
	}

	slices.SortStableFunc(routes, func(x, y netlink.Route) int {
		return boolOrder(x.Gw != nil) - boolOrder(y.Gw != nil)
	})

	return routes, nil
}

func (a *Adapter) guestMAC(device netlink.Link) (net.HardwareAddr, error) {
	if a.outerL2 {
		mac := device.Attrs().HardwareAddr
		if len(a.spec.GuestMAC) != 0 && !slices.Equal(a.spec.GuestMAC, mac) {
			return nil, fmt.Errorf("%w: GuestMAC %s is not the MAC %s of %s",
				errInvalidSpec, a.spec.GuestMAC, mac, a.spec.Device)
		}

		return slices.Clone(mac), nil
	}

	if len(a.spec.GuestMAC) != 0 {
		return slices.Clone(a.spec.GuestMAC), nil
	}

	mac := make(net.HardwareAddr, 6)
	if _, err := rand.Read(mac); err != nil {
		return nil, fmt.Errorf("making a guest MAC: %w", err)
	}

	mac[0] = mac[0]&^1 | 2

	return mac, nil
}

func boolOrder(b bool) int {
	if b {
		return 1
	}

	return 0
}

// guestRoutes are the routes of the main plugin behind a device that
// carries Ethernet, and routes through the link-local gateway of the
// adapter behind an L3 netkit pair.
func (a *Adapter) guestRoutes() []GuestRoute {
	routes := make([]GuestRoute, 0, max(len(a.routes), 3))

	if !a.outerL2 {
		has := func(is4 bool) bool {
			return slices.ContainsFunc(a.guest.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() == is4 })
		}

		if has(true) {
			routes = append(routes, GuestRoute{Destination: netip.PrefixFrom(GatewayIPv4, 32)}, GuestRoute{
				Destination: netip.MustParsePrefix("0.0.0.0/0"),
				Gateway:     GatewayIPv4,
				MTU:         a.defaultRouteMTU(netlink.FAMILY_V4),
			})
		}

		if has(false) {
			routes = append(routes, GuestRoute{
				Destination: netip.MustParsePrefix("::/0"),
				Gateway:     GatewayIPv6,
				MTU:         a.defaultRouteMTU(netlink.FAMILY_V6),
			})
		}

		return routes
	}

	for _, route := range a.routes {
		if route.Table != unix.RT_TABLE_MAIN {
			continue
		}

		destination := netip.MustParsePrefix("0.0.0.0/0")
		if route.Family == netlink.FAMILY_V6 {
			destination = netip.MustParsePrefix("::/0")
		}

		if route.Dst != nil {
			var ok bool
			if destination, ok = netipPrefix(route.Dst); !ok {
				continue
			}
		}

		gateway, _ := netip.AddrFromSlice(route.Gw)
		routes = append(routes, GuestRoute{Destination: destination, Gateway: gateway.Unmap(), MTU: route.MTU})
	}

	return routes
}

// defaultRouteMTU is the MTU of the default route of the main plugin for a
// family, or 0.
func (a *Adapter) defaultRouteMTU(family int) int {
	for _, route := range a.routes {
		if route.Table == unix.RT_TABLE_MAIN && route.Family == family &&
			(route.Dst == nil || route.Dst.IP.IsUnspecified()) {
			return route.MTU
		}
	}

	return 0
}

// createTap creates the tap of the VMM with the MTU of the device. A tap of
// that name that exists already, perhaps of another adapter, is an error.
func (a *Adapter) createTap() error {
	tap := &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: a.spec.TapName},
		Mode:      netlink.TUNTAP_MODE_TAP,
		Flags:     netlink.TUNTAP_NO_PI | netlink.TUNTAP_TUN_EXCL,
	}
	if err := netlink.LinkAdd(tap); err != nil {
		return fmt.Errorf("creating tap %s: %w", a.spec.TapName, err)
	}

	err := func() error {
		device, err := netlink.LinkByName(a.spec.TapName)
		if err != nil {
			return fmt.Errorf("finding %s: %w", a.spec.TapName, err)
		}

		if err := disableIPv6(a.spec.TapName); err != nil {
			return err
		}

		if err := netlink.LinkSetMTU(device, a.guest.MTU); err != nil {
			return fmt.Errorf("setting the MTU of %s: %w", a.spec.TapName, err)
		}

		if err := netlink.LinkSetUp(device); err != nil {
			return fmt.Errorf("bringing %s up: %w", a.spec.TapName, err)
		}

		a.tapIndex = device.Attrs().Index

		return nil
	}()
	if err != nil {
		if tap, findErr := netlink.LinkByName(a.spec.TapName); findErr == nil {
			err = errors.Join(err, netlink.LinkDel(tap))
		}
	}

	return err
}

func (a *Adapter) deleteTap() error {
	netns, err := os.Open(a.spec.Namespace)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("opening network namespace %s: %w", a.spec.Namespace, err)
	}
	defer netns.Close()

	if cookie, err := namespaceCookie(netns); err != nil || cookie != a.netnsCookie {
		return err
	}

	return inNetns(netns, func() error {
		tap, err := findDevice(a.tapIndex, a.spec.TapName)
		if err != nil || tap == nil {
			return err
		}

		if err := netlink.LinkDel(tap); err != nil {
			return fmt.Errorf("deleting tap %s: %w", a.spec.TapName, err)
		}

		return nil
	})
}

func (a *Adapter) load() error {
	spec, err := loadLinkbpf()
	if err != nil {
		return fmt.Errorf("loading program spec: %w", err)
	}

	cfg := linkbpfLinkConfig{
		TapIfindex:  uint32(a.tapIndex),
		PeerIfindex: uint32(a.deviceIndex),
		GatewayIpv4: ipv4NetworkOrder(GatewayIPv4),
		GatewayIpv6: GatewayIPv6.As16(),
	}
	copy(cfg.GuestMac[:], a.guest.MAC)
	copy(cfg.GatewayMac[:], GatewayMAC)

	if a.outerL2 {
		cfg.OuterL2 = 1
	}

	if err := spec.Variables["cfg"].Set(cfg); err != nil {
		return fmt.Errorf("setting the configuration: %w", err)
	}

	if err := spec.LoadAndAssign(&a.objs, nil); err != nil {
		return fmt.Errorf("loading programs: %w", err)
	}

	return nil
}

// attach puts the adapter on the ingress of the tap and of the device.
func (a *Adapter) attach() error {
	for _, hook := range []struct {
		ifindex int
		prog    *ebpf.Program
	}{
		{a.tapIndex, a.objs.TapIn},
		{a.deviceIndex, a.objs.DevIn},
	} {
		attached, err := link.AttachTCX(link.TCXOptions{
			Interface: hook.ifindex,
			Program:   hook.prog,
			Attach:    ebpf.AttachTCXIngress,
		})
		if err != nil {
			return errors.Join(fmt.Errorf("attaching the adapter to %d: %w", hook.ifindex, err), a.detach())
		}

		a.links = append(a.links, attached)
	}

	return nil
}

func (a *Adapter) detach() error {
	errs := make([]error, 0, len(a.links))

	for _, attached := range a.links {
		errs = append(errs, attached.Close())
	}

	a.links = nil

	return errors.Join(errs...)
}

// moveAddresses removes the addresses and routes of the device, which the
// guest takes over.
func (a *Adapter) moveAddresses() error {
	for i := range a.routes {
		if err := netlink.RouteDel(&a.routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("removing route %s from %s: %w", a.routes[i].Dst, a.spec.Device, err)
		}
	}

	device, err := netlink.LinkByIndex(a.deviceIndex)
	if err != nil {
		return fmt.Errorf("finding %s: %w", a.spec.Device, err)
	}

	for i := range a.addrs {
		if err := netlink.AddrDel(device, &a.addrs[i]); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("removing address %s from %s: %w", a.addrs[i].IPNet, a.spec.Device, err)
		}
	}

	return nil
}

// restoreAddresses gives the device back its addresses and routes, if it
// still exists.
func (a *Adapter) restoreAddresses() error {
	device, err := findDevice(a.deviceIndex, a.spec.Device)
	if err != nil || device == nil {
		return err
	}

	var errs []error

	for i := range a.addrs {
		if err := netlink.AddrReplace(device, &a.addrs[i]); err != nil {
			errs = append(errs, fmt.Errorf("restoring address %s: %w", a.addrs[i].IPNet, err))
		}
	}

	for i := range a.routes {
		if err := netlink.RouteReplace(&a.routes[i]); err != nil {
			errs = append(errs, fmt.Errorf("restoring route %s: %w", a.routes[i].Dst, err))
		}
	}

	return errors.Join(errs...)
}

// Guest returns the network configuration of the guest.
func (a *Adapter) Guest() GuestConfig {
	guest := a.guest
	guest.MAC = slices.Clone(guest.MAC)
	guest.Addresses = slices.Clone(guest.Addresses)
	guest.Routes = slices.Clone(guest.Routes)

	return guest
}

// Counters returns the packet counters of the adapter.
func (a *Adapter) Counters() (Counters, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return Counters{}, errClosed
	}

	return readCounters(a.objs.Counters)
}

// Close detaches the adapter and releases it. The guest is then cut off
// until the adapter is chained again.
func (a *Adapter) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.close()
}

func (a *Adapter) close() error {
	if a.closed {
		return nil
	}

	a.closed = true

	return errors.Join(a.detach(), a.objs.Close())
}

// Delete closes the adapter, removes the tap, and gives the device back its
// addresses and routes. The device belongs to the main plugin, which removes
// it in its own DEL. Only the first Delete does anything.
func (a *Adapter) Delete() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	// A second Delete would give the addresses back while a newer adapter
	// holds them.
	if a.deleted {
		return nil
	}

	a.deleted = true

	return errors.Join(a.close(), a.deleteTap(), a.inOwnNamespace(a.restoreAddresses))
}

// inOwnNamespace runs fn in the namespace of the microVM, if the path still
// names it.
func (a *Adapter) inOwnNamespace(fn func() error) error {
	netns, err := os.Open(a.spec.Namespace)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("opening network namespace %s: %w", a.spec.Namespace, err)
	}
	defer netns.Close()

	if cookie, err := namespaceCookie(netns); err != nil || cookie != a.netnsCookie {
		return err
	}

	return inNetns(netns, fn)
}

// Check verifies that the adapter is as Chain built it: the device and the
// tap, up and with the MTU of the device, the adapter alone on their
// ingress, and no address or route on the device.
func (a *Adapter) Check() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return errClosed
	}

	netns, err := os.Open(a.spec.Namespace)
	if err != nil {
		return fmt.Errorf("%w: opening network namespace: %w", errCheck, err)
	}
	defer netns.Close()

	if cookie, err := namespaceCookie(netns); err != nil || cookie != a.netnsCookie {
		return fmt.Errorf("%w: %s is not the namespace of the microVM any more", errCheck, a.spec.Namespace)
	}

	return inNetns(netns, a.checkNamespace)
}

func (a *Adapter) checkNamespace() error {
	for _, dev := range []struct {
		index int
		name  string
		prog  *ebpf.Program
	}{
		{a.tapIndex, a.spec.TapName, a.objs.TapIn},
		{a.deviceIndex, a.spec.Device, a.objs.DevIn},
	} {
		device, err := findDevice(dev.index, dev.name)
		if err != nil {
			return fmt.Errorf("%w: %w", errCheck, err)
		}

		if device == nil {
			return fmt.Errorf("%w: %s is missing in the namespace of the microVM", errCheck, dev.name)
		}

		if device.Attrs().Flags&net.FlagUp == 0 {
			return fmt.Errorf("%w: %s is down", errCheck, dev.name)
		}

		if err := checkOnlyProgram(dev.index, ebpf.AttachTCXIngress, dev.prog); err != nil {
			return err
		}

		if device.Attrs().MTU != a.guest.MTU {
			return fmt.Errorf("%w: the MTU of %s is %d, not %d", errCheck, dev.name, device.Attrs().MTU, a.guest.MTU)
		}

		if dev.name == a.spec.Device {
			if err := a.checkDeviceIsBare(device); err != nil {
				return err
			}
		}
	}

	return nil
}

// checkDeviceIsBare verifies that the device has no address or route in the
// namespace: everything that reaches it goes to the guest.
func (a *Adapter) checkDeviceIsBare(device netlink.Link) error {
	addrs, err := netlink.AddrList(device, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("%w: listing addresses of %s: %w", errCheck, a.spec.Device, err)
	}

	for _, addr := range addrs {
		if prefix, ok := netipPrefix(addr.IPNet); ok && !isIPv6LinkLocal(prefix.Addr()) {
			return fmt.Errorf("%w: %s has address %s in the namespace of the microVM", errCheck, a.spec.Device, prefix)
		}
	}

	routes, err := deviceRoutes(a.deviceIndex)
	if err != nil {
		return fmt.Errorf("%w: listing routes of %s: %w", errCheck, a.spec.Device, err)
	}

	if len(routes) != 0 {
		return fmt.Errorf("%w: %s has route %s in the namespace of the microVM", errCheck, a.spec.Device, routes[0].Dst)
	}

	return nil
}
