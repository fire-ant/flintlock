package chaindrive

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The filter of an uplink is an XDP program in front of the stack and the tcx programs of the
// uplink, such as the masquerade: it drops what comes from a blocked source, and TCP SYNs over
// the rate of their source or of all the sources of a destination. It is pinned, so it keeps
// filtering while its caller is stopped, and a caller that no longer wants it deletes it.

// filterLayoutVersion is the version of the layout of a pinned filter. Bump it with any change
// of its pins or maps.
//
//nolint:gochecknoglobals // a variable so that tests can pin a filter of another version
var filterLayoutVersion uint64 = 1

const (
	pinFilterLink     = "link_uplink_filter"
	pinBlocked        = "map_blocked"
	pinFilterConfig   = "map_filter_config"
	pinSynSources     = "map_syn_sources"
	pinSynDestination = "map_syn_destinations"
	pinFilterCounters = "map_filter_counters"

	// MaxBlocked is how many prefixes a filter blocks.
	MaxBlocked = 4096
)

var (
	errFilter      = errors.New("chaindrive: invalid uplink filter")
	errForeignXDP  = errors.New("chaindrive: another XDP program is on the uplink")
	errFilterMode  = errors.New("chaindrive: the uplink does not take an XDP program in this mode")
	errNotAttached = errors.New("chaindrive: the filter is not on its uplink")
)

// FilterMode is how the XDP program of a filter is attached: in the driver of the uplink,
// which drops before the kernel allocates the packet, or generic, which any device takes, after
// it allocates it. A filter is attached in the mode that its spec gives, or not at all.
type FilterMode string

const (
	FilterNative  FilterMode = "native"
	FilterGeneric FilterMode = "generic"
)

// FilterSpec is the filter of an uplink.
type FilterSpec struct {
	// Uplink is the device of the host that the filter is on.
	Uplink string
	// Mode is how the program is attached. Empty means FilterNative.
	Mode FilterMode
	// PinDir is the directory in a bpffs that the filter is pinned in.
	PinDir string
	// Blocked are the source prefixes whose packets are dropped.
	Blocked []netip.Prefix
	// SYNPerSource is how many TCP SYNs a second a source sends, an IPv4 address or an IPv6
	// /64; SYNPerDestination how many an address and port of the host gets from all sources.
	// Zero is no limit.
	SYNPerSource, SYNPerDestination uint32
}

// FilterCounters are the counters of a filter: what it passed, what it dropped because the
// source is blocked or because of a SYN limit, and what it passed without parsing it, such as
// ARP.
type FilterCounters struct {
	Pass               uint64
	DropBlocked        uint64
	DropSYNSource      uint64
	DropSYNDestination uint64
	PassUnparsed       uint64
}

// Filter is the filter of an uplink.
type Filter struct {
	spec    FilterSpec
	ifindex int
	objs    filterbpfObjects
	link    link.Link
}

func (s *FilterSpec) validate() error {
	if s.Mode == "" {
		s.Mode = FilterNative
	}

	switch {
	case s.Uplink == "":
		return fmt.Errorf("%w: it needs an uplink", errFilter)
	case s.Mode != FilterNative && s.Mode != FilterGeneric:
		return fmt.Errorf("%w: mode %q, want native or generic", errFilter, s.Mode)
	case s.PinDir == "" || !filepath.IsAbs(s.PinDir):
		return fmt.Errorf("%w: PinDir %q must be an absolute path", errFilter, s.PinDir)
	case len(s.Blocked) > MaxBlocked:
		return fmt.Errorf("%w: %d blocked prefixes, at most %d", errFilter, len(s.Blocked), MaxBlocked)
	}

	for _, prefix := range s.Blocked {
		if err := validatePrefix(prefix); err != nil {
			return fmt.Errorf("%w: blocked %w", errFilter, err)
		}
	}

	return nil
}

func (s *FilterSpec) attachFlags() link.XDPAttachFlags {
	if s.Mode == FilterGeneric {
		return link.XDPGenericMode
	}

	return link.XDPDriverMode
}

// attachedMode is how netlink reports a program attached in the mode of the spec.
func (s *FilterSpec) attachedMode() uint32 {
	if s.Mode == FilterGeneric {
		return nl.XDP_ATTACHED_SKB
	}

	return nl.XDP_ATTACHED_DRV
}

// NewFilter puts the filter of spec on its uplink, or takes over the one pinned in spec.PinDir
// and puts the blocklist and limits of spec in place, adding before it removes, so that what
// the filter blocked stays blocked on the way. A pinned filter of another layout or mode is
// replaced. NewFilter refuses an uplink with an XDP program of another owner.
func NewFilter(spec FilterSpec) (*Filter, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}

	uplink, err := netlink.LinkByName(spec.Uplink)
	if err != nil {
		return nil, fmt.Errorf("finding uplink %s: %w", spec.Uplink, err)
	}

	f := &Filter{spec: spec, ifindex: uplink.Attrs().Index}

	version, err := readLayoutVersion(spec.PinDir)
	if err == nil && version == filterLayoutVersion {
		if err := f.adopt(uplink); err == nil {
			return f, f.configure()
		}
	}

	f.release()

	if err := DeletePinnedFilter(spec.PinDir); err != nil {
		return nil, err
	}

	if err := checkNoXDP(spec.Uplink); err != nil {
		return nil, err
	}

	if err := f.create(); err != nil {
		f.release()

		return nil, err
	}

	return f, nil
}

// checkNoXDP refuses an uplink that has an XDP program, which another owner put there.
func checkNoXDP(name string) error {
	uplink, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("finding uplink %s: %w", name, err)
	}

	if xdp := uplink.Attrs().Xdp; xdp != nil && xdp.Attached {
		return fmt.Errorf("%w: program %d on %s", errForeignXDP, xdp.ProgId, name)
	}

	return nil
}

// programSpec returns the program of the filter for the mode of the spec. The program takes
// packets in several buffers, such as jumbo frames in the driver, but a generic program that
// says so makes the tcx programs behind it, such as the masquerade, miss the packets that it
// passes (Linux 7.2), and a generic program gets every packet in one buffer anyway.
func (f *Filter) programSpec() (*ebpf.CollectionSpec, error) {
	spec, err := loadFilterbpf()
	if err != nil {
		return nil, fmt.Errorf("loading the filter program spec: %w", err)
	}

	if f.spec.Mode == FilterGeneric {
		spec.Programs["uplink_filter"].Flags &^= unix.BPF_F_XDP_HAS_FRAGS
	}

	return spec, nil
}

func (f *Filter) create() error {
	spec, err := f.programSpec()
	if err != nil {
		return err
	}

	if err := spec.LoadAndAssign(&f.objs, nil); err != nil {
		return fmt.Errorf("loading the filter: %w", err)
	}

	if err := f.configure(); err != nil {
		return err
	}

	attached, err := link.AttachXDP(link.XDPOptions{
		Program: f.objs.UplinkFilter, Interface: f.ifindex, Flags: f.spec.attachFlags(),
	})
	if err != nil {
		return fmt.Errorf("%w: attaching the filter to %s in %s mode: %w", errFilterMode, f.spec.Uplink, f.spec.Mode, err)
	}

	f.link = attached

	if err := os.MkdirAll(f.spec.PinDir, 0o700); err != nil {
		return errors.Join(fmt.Errorf("making pin directory %s: %w", f.spec.PinDir, err), f.link.Close())
	}

	for name, object := range f.pins() {
		if err := object.Pin(filepath.Join(f.spec.PinDir, name)); err != nil {
			return errors.Join(fmt.Errorf("pinning %s: %w", name, err), DeletePinnedFilter(f.spec.PinDir), f.link.Close())
		}
	}

	if err := pinLayoutVersion(f.spec.PinDir, filterLayoutVersion); err != nil {
		return errors.Join(err, DeletePinnedFilter(f.spec.PinDir), f.link.Close())
	}

	return nil
}

func (f *Filter) pins() map[string]interface{ Pin(string) error } {
	return map[string]interface{ Pin(string) error }{
		pinFilterLink: f.link, pinBlocked: f.objs.Blocked, pinFilterConfig: f.objs.FilterConfig,
		pinSynSources: f.objs.SynSources, pinSynDestination: f.objs.SynDestinations,
		pinFilterCounters: f.objs.Counters,
	}
}

func (f *Filter) pinnedMaps() map[string]**ebpf.Map {
	return map[string]**ebpf.Map{
		pinBlocked: &f.objs.Blocked, pinFilterConfig: &f.objs.FilterConfig, pinSynSources: &f.objs.SynSources,
		pinSynDestination: &f.objs.SynDestinations, pinFilterCounters: &f.objs.Counters,
	}
}

// adopt takes over the pinned filter, if it is on the uplink in the mode of the spec, and puts
// the program of this version in place if it is another.
func (f *Filter) adopt(uplink netlink.Link) error {
	xdp := uplink.Attrs().Xdp
	if xdp == nil || !xdp.Attached || xdp.AttachMode != f.spec.attachedMode() {
		return fmt.Errorf("%w: not in %s mode on %s", errNotAttached, f.spec.Mode, f.spec.Uplink)
	}

	for name, target := range f.pinnedMaps() {
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(f.spec.PinDir, name), nil)
		if err != nil {
			return fmt.Errorf("%w: loading %s: %w", errPartial, name, err)
		}

		*target = pinned
	}

	attached, err := link.LoadPinnedLink(filepath.Join(f.spec.PinDir, pinFilterLink), nil)
	if err != nil {
		return fmt.Errorf("%w: loading %s: %w", errPartial, pinFilterLink, err)
	}

	f.link = attached

	info, err := attached.Info()
	if err != nil {
		return fmt.Errorf("reading the link of the filter: %w", err)
	}

	xdpInfo := info.XDP()
	if xdpInfo == nil || int(xdpInfo.Ifindex) != f.ifindex || info.Program != ebpf.ProgramID(xdp.ProgId) {
		return fmt.Errorf("%w: the pinned link is not the program on %s", errNotAttached, f.spec.Uplink)
	}

	running, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return fmt.Errorf("loading the program of the filter: %w", err)
	}
	defer running.Close()

	spec, err := f.programSpec()
	if err != nil {
		return err
	}

	var next filterbpfObjects

	err = spec.LoadAndAssign(&next, &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"blocked": f.objs.Blocked, "filter_config": f.objs.FilterConfig, "syn_sources": f.objs.SynSources,
		"syn_destinations": f.objs.SynDestinations, "counters": f.objs.Counters,
	}})
	if err != nil {
		return fmt.Errorf("%w: loading the filter with the pinned maps: %w", errLayout, err)
	}

	// The maps of next are clones of the pinned ones.
	f.objs.UplinkFilter, next.UplinkFilter = next.UplinkFilter, nil
	_ = next.Close()

	if same, err := sameProgram(running, f.objs.UplinkFilter); err != nil || !same {
		if err := f.link.Update(f.objs.UplinkFilter); err != nil {
			return fmt.Errorf("replacing the program of the filter: %w", err)
		}
	}

	return nil
}

// configure puts the blocklist and the limits of the spec in place: the new prefixes first,
// then the limits, then it removes the prefixes that the spec no longer blocks.
func (f *Filter) configure() error {
	want := make(map[filterbpfFilterKey]bool, len(f.spec.Blocked))

	for _, prefix := range f.spec.Blocked {
		key := filterKey(prefix)
		want[key] = true

		if err := f.objs.Blocked.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
			return fmt.Errorf("blocking %s: %w", prefix, err)
		}
	}

	settings := filterbpfFilterSettings{SynPerSource: f.spec.SYNPerSource, SynPerDestination: f.spec.SYNPerDestination}
	if err := f.objs.FilterConfig.Put(uint32(0), settings); err != nil {
		return fmt.Errorf("writing the limits of the filter: %w", err)
	}

	var (
		key   filterbpfFilterKey
		value uint8
		stale []filterbpfFilterKey
	)

	entries := f.objs.Blocked.Iterate()
	for entries.Next(&key, &value) {
		if !want[key] {
			stale = append(stale, key)
		}
	}

	if err := entries.Err(); err != nil {
		return fmt.Errorf("reading the blocklist: %w", err)
	}

	for _, key := range stale {
		if err := f.objs.Blocked.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("unblocking a prefix: %w", err)
		}
	}

	return nil
}

func filterKey(prefix netip.Prefix) filterbpfFilterKey {
	key := lpmKey(prefix)

	return filterbpfFilterKey{Prefixlen: key.Prefixlen, Family: key.Family, Addr: key.Addr}
}

// Counters reads the counters of the filter.
func (f *Filter) Counters() (FilterCounters, error) {
	return readFilterCounters(f.objs.Counters)
}

func readFilterCounters(counters *ebpf.Map) (FilterCounters, error) {
	var perCPU []filterbpfFilterCounters
	if err := counters.Lookup(uint32(0), &perCPU); err != nil {
		return FilterCounters{}, fmt.Errorf("reading the counters of the filter: %w", err)
	}

	var total [len(filterbpfFilterCounters{}.Values)]uint64

	for _, cpu := range perCPU {
		for i, value := range cpu.Values {
			total[i] += value
		}
	}

	return FilterCounters{
		Pass: total[0], DropBlocked: total[1], DropSYNSource: total[2], DropSYNDestination: total[3],
		PassUnparsed: total[4],
	}, nil
}

// ReadPinnedFilter reads the counters of the filter pinned in pinDir, read-only.
func ReadPinnedFilter(pinDir string) (FilterCounters, error) {
	counters, err := loadPinnedReadOnly(pinDir, pinFilterCounters)
	if err != nil {
		return FilterCounters{}, err
	}
	defer counters.Close()

	return readFilterCounters(counters)
}

// Close releases the filter; it stays on its uplink, pinned.
func (f *Filter) Close() error {
	f.release()

	return nil
}

func (f *Filter) release() {
	if f.link != nil {
		_ = f.link.Close()
		f.link = nil
	}

	_ = f.objs.Close()
	f.objs = filterbpfObjects{}
}

// Delete takes the filter off its uplink and removes its pins.
func (f *Filter) Delete() error {
	f.release()

	return DeletePinnedFilter(f.spec.PinDir)
}

// DeletePinnedFilter takes the filter pinned in pinDir off its uplink, if there is one, and
// removes its pins.
func DeletePinnedFilter(pinDir string) error {
	if attached, err := link.LoadPinnedLink(filepath.Join(pinDir, pinFilterLink), nil); err == nil {
		_ = attached.Detach()
		_ = attached.Close()
	}

	if err := os.RemoveAll(pinDir); err != nil {
		return fmt.Errorf("removing pin directory %s: %w", pinDir, err)
	}

	return nil
}
