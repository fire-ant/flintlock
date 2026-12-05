package chaindrive

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// layoutVersion is the version of the layout of a pinned link: its pins, its maps, the
// meaning of their values, and the frozen configuration of its programs. Bump it with any
// change of them, so that a link pinned by another version is not taken over as it is.
//
//nolint:gochecknoglobals // a variable so that tests can pin a link of another version
var layoutVersion uint64 = 1

// The names of the pins of a link in its pin directory (ADR 1439). bpffs refuses names
// with a dot.
const (
	// pinLayout holds the layout version. It is pinned last and read first, so it also
	// marks a link that is completely pinned.
	pinLayout   = "layout"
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
	errLayout   = errors.New("chaindrive: the pinned link has another layout")
	errPartial  = errors.New("chaindrive: the link is not completely pinned")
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

	if err := pinLayoutVersion(dir); err != nil {
		return errors.Join(err, l.unpin())
	}

	return nil
}

// pinLayoutVersion pins the layout version in dir, in a frozen array map of one entry.
func pinLayoutVersion(dir string) error {
	marker, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "cd_layout", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1,
	})
	if err != nil {
		return fmt.Errorf("making the layout map: %w", err)
	}
	defer marker.Close()

	if err := marker.Put(uint32(0), layoutVersion); err != nil {
		return fmt.Errorf("writing the layout version: %w", err)
	}

	if err := marker.Freeze(); err != nil {
		return fmt.Errorf("freezing the layout map: %w", err)
	}

	if err := marker.Pin(filepath.Join(dir, pinLayout)); err != nil {
		return fmt.Errorf("pinning the layout version in %s: %w", dir, err)
	}

	return nil
}

// readLayoutVersion reads the layout version of the link pinned in dir. A link without one
// is not completely pinned.
func readLayoutVersion(dir string) (uint64, error) {
	marker, err := ebpf.LoadPinnedMap(filepath.Join(dir, pinLayout), &ebpf.LoadPinOptions{ReadOnly: true})
	if errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("%w: no layout version in %s", errPartial, dir)
	}

	if err != nil {
		return 0, fmt.Errorf("loading the layout version in %s: %w", dir, err)
	}
	defer marker.Close()

	var version uint64
	if err := marker.Lookup(uint32(0), &version); err != nil {
		return 0, fmt.Errorf("reading the layout version in %s: %w", dir, err)
	}

	return version, nil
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

	version, err := readLayoutVersion(spec.PinDir)
	if err != nil {
		return nil, err
	}

	if version != layoutVersion {
		return nil, fmt.Errorf("%w: version %d, want %d", errLayout, version, layoutVersion)
	}

	if err := l.loadPinned(); err != nil {
		return nil, errors.Join(err, l.close())
	}

	if err := l.upgrade(); err != nil {
		return nil, errors.Join(err, l.close())
	}

	if err := l.check(); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: %w", errAdopt, err), l.close())
	}

	return l, nil
}

// upgrade loads the programs of this version for an adopted link, with its pinned maps, and
// puts each that differs from the one on its link in its place, atomically. The frozen
// configuration of the pinned programs must be the one of the spec: the guest, its tenant
// and its devices do not change while the microVM runs.
func (l *Link) upgrade() error {
	spec, err := l.collectionSpec()
	if err != nil {
		return err
	}

	cfg := spec.Variables["cfg"]

	frozen, err := frozenConfig(l.objs.GuestOut, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errAdopt, err)
	}

	if !bytes.Equal(frozen, cfg.Value) {
		return fmt.Errorf("%w: the frozen configuration of its programs is not the one of the spec", errAdopt)
	}

	var progs linkbpfPrograms

	err = spec.LoadAndAssign(&progs, &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"sources": l.objs.Sources, "rules": l.objs.Rules, "flows": l.objs.Flows, "counters": l.objs.Counters,
	}})
	if err != nil {
		return fmt.Errorf("%w: loading the programs of this version with the pinned maps: %w", errLayout, err)
	}

	_ = progs.DevIn.Close()

	for i, prog := range []struct {
		running **ebpf.Program
		next    *ebpf.Program
	}{
		{&l.objs.TapIn, progs.TapIn}, {&l.objs.GuestOut, progs.GuestOut}, {&l.objs.GuestIn, progs.GuestIn},
	} {
		same, err := sameProgram(*prog.running, prog.next)
		if err != nil || same {
			_ = prog.next.Close()

			if err != nil {
				return err
			}

			continue
		}

		if err := l.links[i].Update(prog.next); err != nil {
			_ = prog.next.Close()

			return fmt.Errorf("replacing the program of link %d: %w", i, err)
		}

		_ = (*prog.running).Close()
		*prog.running = prog.next
	}

	return nil
}

// frozenConfig reads the variable cfg from the read-only data of a loaded program.
func frozenConfig(prog *ebpf.Program, cfg *ebpf.VariableSpec) ([]byte, error) {
	info, err := prog.Info()
	if err != nil {
		return nil, fmt.Errorf("reading the program: %w", err)
	}

	ids, _ := info.MapIDs()
	for _, id := range ids {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			return nil, fmt.Errorf("opening map %d of the program: %w", id, err)
		}

		mapInfo, err := m.Info()
		if err != nil || !strings.HasSuffix(mapInfo.Name, cfg.SectionName) {
			_ = m.Close()

			continue
		}

		value := make([]byte, mapInfo.ValueSize)
		err = m.Lookup(uint32(0), &value)
		_ = m.Close()

		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", mapInfo.Name, err)
		}

		end := int(cfg.Offset) + int(cfg.Size())
		if end > len(value) {
			return nil, fmt.Errorf("%s has %d bytes, cfg ends at %d", mapInfo.Name, len(value), end)
		}

		return value[cfg.Offset:end], nil
	}

	return nil, fmt.Errorf("the program has no %s", cfg.SectionName)
}

// sameProgram reports whether two loaded programs have the same instructions. The tag of a
// program leaves out the maps it uses, so a program loaded again has the same tag.
func sameProgram(a, b *ebpf.Program) (bool, error) {
	infoA, err := a.Info()
	if err != nil {
		return false, fmt.Errorf("reading a program: %w", err)
	}

	infoB, err := b.Info()
	if err != nil {
		return false, fmt.Errorf("reading a program: %w", err)
	}

	return infoA.Tag == infoB.Tag, nil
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
