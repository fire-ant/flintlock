package chaindrive

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The names of the pins of a link in its pin directory (ADR 1439).
const (
	pinTapIn    = "link_tap_in"
	pinGuestOut = "link_guest_out"
	pinGuestIn  = "link_guest_in"
	pinSources  = "map_sources"
	pinRules    = "map_rules"
	pinFlows    = "map_flows"
	pinCounters = "map_counters"
)

var (
	errNotBPFFS = errors.New("chaindrive: the pin directory is not in a bpffs")
	errPinned   = errors.New("chaindrive: a link is pinned in the pin directory already")
	errNoPinDir = errors.New("chaindrive: adopting a link needs its pin directory")
	errAdopt    = errors.New("chaindrive: the pinned link does not match")
)

// pinnedMaps are the maps of a link with the names of their pins.
func (l *Link) pinnedMaps() map[string]**ebpf.Map {
	return map[string]**ebpf.Map{
		pinSources:  &l.objs.Sources,
		pinRules:    &l.objs.Rules,
		pinFlows:    &l.objs.Flows,
		pinCounters: &l.objs.Counters,
	}
}

// checkPinDir checks that a link may be pinned in dir: it is in a bpffs, and nothing is
// pinned in it.
func checkPinDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("making pin directory %s: %w", dir, err)
	}

	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return fmt.Errorf("reading the filesystem of %s: %w", dir, err)
	}

	if stat.Type != unix.BPF_FS_MAGIC {
		return fmt.Errorf("%w: %s", errNotBPFFS, dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading pin directory %s: %w", dir, err)
	}

	if len(entries) != 0 {
		return fmt.Errorf("%w: %s", errPinned, dir)
	}

	return nil
}

// pin pins the links and maps of the link in its pin directory, so that the programs stay
// attached and keep their state when the process exits. Nothing stays pinned if it fails.
func (l *Link) pin() error {
	dir := l.spec.PinDir

	pins := map[string]interface{ Pin(string) error }{}
	for i, name := range []string{pinTapIn, pinGuestOut, pinGuestIn} {
		pins[name] = l.links[i]
	}

	for name, m := range l.pinnedMaps() {
		pins[name] = *m
	}

	for name, object := range pins {
		if err := object.Pin(filepath.Join(dir, name)); err != nil {
			return errors.Join(fmt.Errorf("pinning %s in %s: %w", name, dir, err), l.unpin())
		}
	}

	return nil
}

// unpin removes the pins of the link. Its programs stay attached while the process holds
// their links.
func (l *Link) unpin() error {
	if l.spec.PinDir == "" {
		return nil
	}

	if err := os.RemoveAll(l.spec.PinDir); err != nil {
		return fmt.Errorf("removing pin directory %s: %w", l.spec.PinDir, err)
	}

	return nil
}

// Adopt takes over the link that Create built and pinned in spec.PinDir, such as one that
// an earlier process built: its devices, routes, attached programs and maps, as they are.
// It checks the link as Check does, against spec, and fails without changing anything if the
// link is not as spec describes. A link that is adopted is held as one that Create returns.
func Adopt(spec Spec) (*Link, error) {
	spec.setDefaults()
	if err := spec.validate(); err != nil {
		return nil, err
	}

	if spec.PinDir == "" {
		return nil, errNoPinDir
	}

	rules, err := compileEgress(spec.Egress)
	if err != nil {
		return nil, err
	}

	l := &Link{spec: spec, rules: rules}

	if err := l.resolveVRF(); err != nil {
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

	if err := l.findDevices(netns); err != nil {
		return nil, err
	}

	if err := l.loadPinned(); err != nil {
		return nil, errors.Join(err, l.close())
	}

	if err := l.check(); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: %w", errAdopt, err), l.close())
	}

	return l, nil
}

// findDevices finds the devices of the link by their names.
func (l *Link) findDevices(netns *os.File) error {
	primary, err := netlink.LinkByName(l.spec.HostName)
	if err != nil {
		return fmt.Errorf("%w: finding %s: %w", errAdopt, l.spec.HostName, err)
	}

	l.primaryIndex = primary.Attrs().Index

	return inNetns(netns, func() error {
		for name, index := range map[string]*int{l.spec.PeerName: &l.peerIndex, l.spec.TapName: &l.tapIndex} {
			device, err := netlink.LinkByName(name)
			if err != nil {
				return fmt.Errorf("%w: finding %s in the namespace of the microVM: %w", errAdopt, name, err)
			}

			*index = device.Attrs().Index
		}

		return nil
	})
}

// loadPinned loads the pinned maps and links, and the programs of the links. Each link must
// still be attached to its device and hook.
func (l *Link) loadPinned() error {
	for name, m := range l.pinnedMaps() {
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(l.spec.PinDir, name), nil)
		if err != nil {
			return fmt.Errorf("%w: loading %s: %w", errAdopt, name, err)
		}

		*m = pinned
	}

	l.rulesWriter = l.objs.Rules

	for _, pinned := range []struct {
		name    string
		ifindex int
		attach  ebpf.AttachType
		prog    **ebpf.Program
	}{
		{pinTapIn, l.tapIndex, ebpf.AttachTCXIngress, &l.objs.TapIn},
		// The link of a peer program names the peer, in the namespace of the microVM.
		{pinGuestOut, l.peerIndex, ebpf.AttachNetkitPeer, &l.objs.GuestOut},
		{pinGuestIn, l.primaryIndex, ebpf.AttachNetkitPrimary, &l.objs.GuestIn},
	} {
		attached, err := link.LoadPinnedLink(filepath.Join(l.spec.PinDir, pinned.name), nil)
		if err != nil {
			return fmt.Errorf("%w: loading %s: %w", errAdopt, pinned.name, err)
		}

		l.links = append(l.links, attached)

		ifindex, attach, progID, err := linkTarget(attached)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", errAdopt, pinned.name, err)
		}

		if ifindex != pinned.ifindex || attach != pinned.attach {
			return fmt.Errorf("%w: %s is on hook %s of %d, want %s of %d", errAdopt, pinned.name,
				attach, ifindex, pinned.attach, pinned.ifindex)
		}

		prog, err := ebpf.NewProgramFromID(progID)
		if err != nil {
			return fmt.Errorf("%w: loading the program of %s: %w", errAdopt, pinned.name, err)
		}

		*pinned.prog = prog
	}

	return nil
}

// linkTarget returns the device, hook and program of a tcx or netkit link. A link whose
// device is gone has no device.
func linkTarget(attached link.Link) (int, ebpf.AttachType, ebpf.ProgramID, error) {
	info, err := attached.Info()
	if err != nil {
		return 0, 0, 0, err
	}

	switch {
	case info.TCX() != nil:
		return int(info.TCX().Ifindex), ebpf.AttachType(info.TCX().AttachType), info.Program, nil
	case info.Netkit() != nil:
		return int(info.Netkit().Ifindex), ebpf.AttachType(info.Netkit().AttachType), info.Program, nil
	}

	return 0, 0, 0, fmt.Errorf("a link of type %d, not tcx or netkit", info.Type)
}
