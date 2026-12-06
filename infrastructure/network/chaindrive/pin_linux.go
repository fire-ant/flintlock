package chaindrive

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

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
var layoutVersion uint64 = 11

// flowsSince is the first layout whose flow maps, flows and out_flows, have the keys, values
// and meaning that this version gives them: a flow_key, and the time that the flow was last
// seen, by bpf_ktime_get_ns. A replacement of a link pinned at a layout from flowsSince to
// layoutVersion carries its flows over, so that a guest that takes replies only keeps its
// connections. Raise it with any change of the flow maps.
//
//nolint:gochecknoglobals // a variable, as layoutVersion is, so that tests can change it
var flowsSince uint64 = 6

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
	// pinEvents is the ring buffer of the drop events of the link, which a watcher reads by
	// its pin, and pinEventBudget the budget of events of the current second.
	pinEvents      = "map_events"
	pinEventBudget = "map_event_budget"
	pinOutFlows    = "map_out_flows"
	pinLimits      = "map_limits"
	pinLimitState  = "map_limit_state"
	pinLearned     = "map_learned"
	pinLearnable   = "map_learnable"
	pinClaims      = "map_claims"
	pinClaimBudget = "map_claim_budget"
)

var (
	errNotBPFFS = errors.New("chaindrive: the pin directory is not in a bpffs")
	errPinned   = errors.New("chaindrive: a link is pinned in the pin directory already")
	errNoPinDir = errors.New("chaindrive: adopting a link needs its pin directory")
	errAdopt    = errors.New("chaindrive: the pinned link does not match")
	errLayout   = errors.New("chaindrive: the pinned link has another layout")
	errPartial  = errors.New("chaindrive: the link is not completely pinned")
)

// pinNext is the directory in the pin directory of a link that a replacement of its
// programs pins the new ones in, before they take the place of the old ones.
const pinNext = "next"

// afterStage runs in a replacement after the new programs are attached and pinned in
// pinNext, before they take the place of the old ones. It is nil but in tests, which stop a
// replacement there as a crash would.
//
//nolint:gochecknoglobals // a seam for tests
var afterStage func() error

// pinNames are the names of all the pins of a link.
func pinNames() []string {
	return []string{
		pinTapIn, pinGuestOut, pinGuestIn, pinSources, pinRules, pinFlows, pinCounters, pinEvents, pinEventBudget,
		pinOutFlows, pinLimits, pinLimitState, pinLearned, pinLearnable, pinClaims, pinClaimBudget, pinLayout,
	}
}

// ListPinned returns the names of the pin directories in root, one for each pinned link, as
// a caller of Create made them. A root that does not exist has none.
func ListPinned(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("reading pin root %s: %w", root, err)
	}

	names := []string{}

	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}

	return names, nil
}

// pinnedMaps are the maps of a link with the names of their pins.
func (l *Link) pinnedMaps() map[string]**ebpf.Map {
	return map[string]**ebpf.Map{
		pinSources:     &l.objs.Sources,
		pinRules:       &l.objs.Rules,
		pinFlows:       &l.objs.Flows,
		pinCounters:    &l.objs.Counters,
		pinEvents:      &l.objs.Events,
		pinEventBudget: &l.objs.EventBudget,
		pinOutFlows:    &l.objs.OutFlows,
		pinLimits:      &l.objs.Limits,
		pinLimitState:  &l.objs.LimitState,
		pinLearned:     &l.objs.Learned,
		pinLearnable:   &l.objs.Learnable,
		pinClaims:      &l.objs.Claims,
		pinClaimBudget: &l.objs.ClaimBudget,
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
	if err := l.pinTo(l.spec.PinDir); err != nil {
		return errors.Join(err, l.unpin())
	}

	return nil
}

// pinTo pins the links and maps of the link in dir, and the layout version last.
func (l *Link) pinTo(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("making pin directory %s: %w", dir, err)
	}

	pins := map[string]interface{ Pin(string) error }{}
	for i, name := range []string{pinTapIn, pinGuestOut, pinGuestIn} {
		pins[name] = l.links[i]
	}

	for name, m := range l.pinnedMaps() {
		pins[name] = *m
	}

	for name, object := range pins {
		if err := object.Pin(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("pinning %s in %s: %w", name, dir, err)
		}
	}

	return pinLayoutVersion(dir, layoutVersion)
}

// pinLayoutVersion pins a layout version in dir, in a frozen array map of one entry.
func pinLayoutVersion(dir string, version uint64) error {
	marker, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "cd_layout", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1,
	})
	if err != nil {
		return fmt.Errorf("making the layout map: %w", err)
	}
	defer marker.Close()

	if err := marker.Put(uint32(0), version); err != nil {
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
// an earlier process built (ADR 1439):
//
//   - A link that is completely pinned at the layout of this version is taken over as it is,
//     with the programs of this version in the place of those that differ.
//   - A link that is not completely pinned, or pinned at another layout, gets a new instance
//     of the programs and maps, make before break: the new programs are attached in front
//     of the old ones and pinned beside them, and then take the place of their pins, which
//     releases the old ones. The new instance shares the flow maps of the old one when their
//     layout has them as this version does (flowsSince): the state of the other old maps,
//     such as the limits, is lost.
//   - A link whose devices, routes, frozen configuration or maps are not what spec describes
//     is refused, and left as it is.
//
// A replacement that stopped before it ended, such as when the process crashed, is ended or
// dropped first. A link that is adopted is held as one that Create returns.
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

	if err := l.findDevices(netns); err != nil {
		return nil, err
	}

	if err := endReplacement(spec.PinDir); err != nil {
		return nil, err
	}

	err = l.takeOver()
	if errors.Is(err, errPartial) || errors.Is(err, errLayout) {
		l.release()

		err = l.replace(netns)
	}

	if err == nil {
		err = l.detachStale(netns)
	}

	// The egress policy and the limits are not the identity of the link: an adoption puts
	// those of the spec in place, as an update would, so that a crash between an update of
	// the link and the record of the new values cannot strand the link.
	if err == nil {
		err = l.reconcileRules()
	}

	if err == nil {
		err = l.objs.Limits.Put(uint32(0), l.spec.Limits.settings())
	}

	// A link built before its devices had fq qdiscs gets them, for the limits.
	if err == nil {
		err = l.inOwnNamespace(func() error { return l.pacingQdiscs() })
	}

	if err == nil {
		err = l.rejoinBridge()
	}

	if err != nil {
		return nil, errors.Join(err, l.close())
	}

	if err := l.check(); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: %w", errAdopt, err), l.close())
	}

	return l, nil
}

// rejoinBridge puts the primary of a bridged link back on its bridge, when the bridge was
// made again since, which releases its ports. The pair drops nothing it would not: its
// programs are attached.
func (l *Link) rejoinBridge() error {
	if !l.spec.bridged() {
		return nil
	}

	primary, err := netlink.LinkByIndex(l.primaryIndex)
	if err != nil {
		return fmt.Errorf("finding %s: %w", l.spec.HostName, err)
	}

	if primary.Attrs().MasterIndex == l.masterIndex {
		return nil
	}

	return l.join()
}

// reconcileRules brings the rules of the link from what its map holds to the policy of the
// spec, in the order of an update, so no state on the way is more permissive than both.
func (l *Link) reconcileRules() error {
	current, err := readRules(l.objs.Rules)
	if err != nil {
		return err
	}

	if _, err := applyRules(l.rulesWriter, current, l.rules); err != nil {
		return fmt.Errorf("putting the egress policy of the spec in place: %w", err)
	}

	return nil
}

// readRules reads the rules that a rules map holds.
func readRules(m *ebpf.Map) ([]compiledRule, error) {
	var (
		key   linkbpfLpmKey
		value linkbpfRule
		rules []compiledRule
	)

	entries := m.Iterate()
	for entries.Next(&key, &value) {
		var addr netip.Addr
		if key.Family == familyIPv4 {
			addr = netip.AddrFrom4([4]byte(key.Addr[:4]))
		} else {
			addr = netip.AddrFrom16(key.Addr)
		}

		rule := compiledRule{
			prefix: netip.PrefixFrom(addr, int(key.Prefixlen)-keyFixedBits),
			action: ruleAction(value.Action),
			all:    value.Nports == 0,
		}

		for i := range min(int(value.Nports), len(value.Ports)) {
			port := value.Ports[i]
			rule.ports = append(rule.ports, PortRange{Protocol: port.Protocol, First: port.First, Last: port.Last})
		}

		rules = append(rules, rule)
	}

	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the egress rules: %w", err)
	}

	return rules, nil
}

// takeOver loads the pinned link, if it is completely pinned at the layout of this version,
// and puts the programs of this version in place.
func (l *Link) takeOver() error {
	version, err := readLayoutVersion(l.spec.PinDir)
	if err != nil {
		return err
	}

	if version != layoutVersion {
		return fmt.Errorf("%w: version %d, want %d", errLayout, version, layoutVersion)
	}

	if err := l.loadPinned(); err != nil {
		return err
	}

	return l.upgrade()
}

// release closes what the process holds of a link that it loaded in part, and leaves the
// link in the kernel as it is.
func (l *Link) release() {
	_ = l.detach()
	_ = l.objs.Close()
	l.objs = linkbpfObjects{}
	l.rulesWriter = nil
}

// replace builds a new instance of the programs and maps for the devices of the link, make
// before break. The devices and routes must be as the spec describes: a replacement does
// not change them.
func (l *Link) replace(netns *os.File) error {
	if err := l.checkDevices(); err != nil {
		return fmt.Errorf("%w: %w", errAdopt, err)
	}

	if err := l.loadWithFlows(); err != nil {
		return err
	}

	if err := l.attach(netns, link.Head()); err != nil {
		return err
	}

	next := filepath.Join(l.spec.PinDir, pinNext)
	if err := os.RemoveAll(next); err != nil {
		return fmt.Errorf("removing %s: %w", next, err)
	}

	if err := l.pinTo(next); err != nil {
		return errors.Join(err, os.RemoveAll(next))
	}

	if afterStage != nil {
		if err := afterStage(); err != nil {
			return err
		}
	}

	return promote(l.spec.PinDir)
}

// carriesFlows reports whether a replacement carries over the flows of the instance pinned in
// the pin directory: one that is completely pinned at a layout whose flow maps this version
// reads. A newer layout may have changed them.
func (l *Link) carriesFlows() (bool, error) {
	version, err := readLayoutVersion(l.spec.PinDir)
	if errors.Is(err, errPartial) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return version >= flowsSince && version <= layoutVersion, nil
}

// loadWithFlows loads a new instance that keeps the flow maps of the pinned one, when this
// version reads them: the old and the new programs share the flows, so the connections of a
// guest that takes replies only live through the replacement. Without them, the new instance
// drops what the peer of a connection sends until the guest sends on it again, and a guest
// that waits on the peer never does. Flow maps that do not match what their layout says
// are left behind, with their flows.
func (l *Link) loadWithFlows() error {
	carry, err := l.carriesFlows()
	if err != nil {
		return err
	}

	shared := map[string]*ebpf.Map{}

	defer func() {
		for _, m := range shared {
			m.Close()
		}
	}()

	if carry {
		for pin, name := range map[string]string{pinFlows: "flows", pinOutFlows: "out_flows"} {
			m, err := ebpf.LoadPinnedMap(filepath.Join(l.spec.PinDir, pin), nil)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			if err != nil {
				return fmt.Errorf("loading the pinned %s: %w", pin, err)
			}

			shared[name] = m
		}
	}

	err = l.load(shared)
	if errors.Is(err, ebpf.ErrMapIncompatible) && len(shared) > 0 {
		err = l.load(nil)
	}

	return err
}

// staleWait is how long detachStale waits for the kernel to free released links.
const staleWait = 2 * time.Second

// detachStale detaches the links of programs of this package on the hooks of the link that
// are not the links it holds, such as those of an instance that a replacement released. A
// link that another process holds is detached. A link whose last pin is gone is freed by the
// kernel after a grace period, and its program stays attached until then, so detachStale
// waits for it. The new programs, in front, decide meanwhile. Programs of other names are
// left for Check to report.
func (l *Link) detachStale(netns *os.File) error {
	held := map[link.ID]bool{}

	for _, attached := range l.links {
		info, err := attached.Info()
		if err != nil {
			return fmt.Errorf("reading a link: %w", err)
		}

		held[info.ID] = true
	}

	// detach detaches the stale links on a hook that it can open, and reports whether one
	// is left that the kernel has yet to free.
	detach := func(ifindex int, attach ebpf.AttachType, name string) (bool, error) {
		result, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
		if err != nil {
			return false, fmt.Errorf("listing the programs on hook %s of %d: %w", attach, ifindex, err)
		}

		pending := false

		for _, attached := range result.Programs {
			id, ok := attached.LinkID()
			if !ok || held[id] || !programNamed(attached.ID, name) {
				continue
			}

			stale, err := link.NewFromID(id)
			if err != nil {
				pending = true // released, not freed yet

				continue
			}

			err = stale.Detach()
			_ = stale.Close()

			if err != nil {
				return false, fmt.Errorf("detaching the released link %d of %s: %w", id, name, err)
			}
		}

		return pending, nil
	}

	deadline := time.Now().Add(staleWait)

	for {
		var tapPending bool

		err := inNetns(netns, func() error {
			var err error
			tapPending, err = detach(l.tapIndex, ebpf.AttachTCXIngress, "tap_in")

			return err
		})
		if err != nil {
			return err
		}

		outPending, err := detach(l.primaryIndex, ebpf.AttachNetkitPeer, l.spec.outName())
		if err != nil {
			return err
		}

		inPending, err := detach(l.primaryIndex, ebpf.AttachNetkitPrimary, l.spec.inName())
		if err != nil {
			return err
		}

		if !tapPending && !outPending && !inPending {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("%w: released programs are still attached after %s", errCheck, staleWait)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// programNamed reports whether the program with id has name.
func programNamed(id ebpf.ProgramID, name string) bool {
	prog, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return false
	}
	defer prog.Close()

	info, err := prog.Info()

	return err == nil && info.Name == name
}

// endReplacement ends a replacement that stopped in dir: it promotes a new instance that is
// completely pinned in pinNext, and drops one that is not, which releases its programs.
func endReplacement(dir string) error {
	next := filepath.Join(dir, pinNext)
	if _, err := os.Stat(next); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if _, err := readLayoutVersion(next); errors.Is(err, errPartial) {
		if err := os.RemoveAll(next); err != nil {
			return fmt.Errorf("removing the incomplete replacement %s: %w", next, err)
		}

		return nil
	}

	return promote(dir)
}

// promote moves the pins of the new instance in pinNext in place of those of the old one,
// each with a rename, which releases the old object, and the layout version last. Pins of
// the old instance that the new one does not have are removed. It can run again after it
// stopped part way.
func promote(dir string) error {
	next := filepath.Join(dir, pinNext)

	for _, name := range pinNames() {
		err := os.Rename(filepath.Join(next, name), filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("moving %s in place in %s: %w", name, dir, err)
		}
	}

	if err := os.Remove(next); err != nil {
		return fmt.Errorf("removing %s: %w", next, err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading pin directory %s: %w", dir, err)
	}

	for _, entry := range entries {
		if !slices.Contains(pinNames(), entry.Name()) {
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return fmt.Errorf("removing %s from %s: %w", entry.Name(), dir, err)
			}
		}
	}

	return nil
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

	replacements := map[string]*ebpf.Map{
		"sources": l.objs.Sources, "rules": l.objs.Rules, "flows": l.objs.Flows, "counters": l.objs.Counters,
		"events": l.objs.Events, "event_budget": l.objs.EventBudget, "out_flows": l.objs.OutFlows,
		"limits": l.objs.Limits, "limit_state": l.objs.LimitState, "learned": l.objs.Learned,
		"learnable": l.objs.Learnable, "claims": l.objs.Claims, "claim_budget": l.objs.ClaimBudget,
	}
	for name, m := range l.masqueradeMaps() {
		replacements[name] = m
	}

	err = spec.LoadAndAssign(&progs, &ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		return fmt.Errorf("%w: loading the programs of this version with the pinned maps: %w", errLayout, err)
	}

	_ = progs.DevIn.Close()
	_ = progs.UplinkIn.Close()
	progs = l.spec.programsOfKind(progs)

	// The tag of a program leaves out its maps, so a guest_out of the same code that uses the
	// maps of a masquerade that was built again since is replaced too.
	current, err := l.usesMasqueradeMaps()
	if err != nil {
		_ = progs.TapIn.Close()
		_ = progs.GuestOut.Close()
		_ = progs.GuestIn.Close()

		return err
	}

	for i, prog := range []struct {
		running **ebpf.Program
		next    *ebpf.Program
	}{
		{&l.objs.TapIn, progs.TapIn}, {&l.objs.GuestOut, progs.GuestOut}, {&l.objs.GuestIn, progs.GuestIn},
	} {
		same, err := sameProgram(*prog.running, prog.next)
		same = same && (prog.running != &l.objs.GuestOut || current)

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

// usesMasqueradeMaps reports whether the running guest_out uses the NAT maps of the
// masquerade of the spec, or the link has no masquerade.
func (l *Link) usesMasqueradeMaps() (bool, error) {
	shared := l.masqueradeMaps()
	if shared == nil {
		return true, nil
	}

	info, err := l.objs.GuestOut.Info()
	if err != nil {
		return false, fmt.Errorf("reading the program: %w", err)
	}

	ids, _ := info.MapIDs()

	for _, m := range shared {
		mapInfo, err := m.Info()
		if err != nil {
			return false, fmt.Errorf("reading a map of the masquerade: %w", err)
		}

		id, _ := mapInfo.ID()
		if !slices.Contains(ids, id) {
			return false, nil
		}
	}

	return true, nil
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
			return fmt.Errorf("%w: loading %s: %w", errPartial, name, err)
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
			return fmt.Errorf("%w: loading %s: %w", errPartial, pinned.name, err)
		}

		l.links = append(l.links, attached)

		ifindex, attach, progID, err := linkTarget(attached)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", errAdopt, pinned.name, err)
		}

		if ifindex != pinned.ifindex || attach != pinned.attach {
			return fmt.Errorf("%w: %s is on hook %s of %d, want %s of %d", errPartial, pinned.name,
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
