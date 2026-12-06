package chaindrive

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// Programs are the programs of a link, loaded but not attached, for tests
// that run single frames through them.
type Programs struct {
	link *Link
}

// LoadPrograms loads the programs for a spec, with given indexes for the
// tap and the netkit peer.
func LoadPrograms(spec Spec, tapIndex, peerIndex int) (*Programs, error) {
	spec.setDefaults()
	if err := spec.validate(); err != nil {
		return nil, err
	}

	rules, err := compileEgress(spec.Egress)
	if err != nil {
		return nil, err
	}

	l := &Link{spec: spec, rules: rules, tapIndex: tapIndex, peerIndex: peerIndex}
	if err := l.load(nil); err != nil {
		return nil, err
	}

	return &Programs{link: l}, nil
}

// Program names for Run.
const (
	TapIn    = "tap_in"
	GuestOut = "guest_out"
	GuestIn  = "guest_in"
)

// Run runs a program on a frame and returns its verdict and the frame it
// leaves.
func (p *Programs) Run(program string, frame []byte) (uint32, []byte, error) {
	var prog *ebpf.Program

	switch program {
	case TapIn:
		prog = p.link.objs.TapIn
	case GuestOut:
		prog = p.link.objs.GuestOut
	case GuestIn:
		prog = p.link.objs.GuestIn
	default:
		return 0, nil, fmt.Errorf("unknown program %q", program)
	}

	out := make([]byte, len(frame)+256)

	verdict, err := prog.Run(&ebpf.RunOptions{Data: frame, DataOut: out})
	if err != nil {
		return 0, nil, err
	}

	return verdict, out, nil
}

// TestFlow is a connection that a peer opened to the guest, as tests give it.
type TestFlow struct {
	Protocol  uint8
	Guest     netip.Addr
	GuestPort uint16
	Peer      netip.Addr
	PeerPort  uint16
}

func (f TestFlow) key() linkbpfFlowKey {
	key := linkbpfFlowKey{
		Protocol: f.Protocol, GuestPort: f.GuestPort, PeerPort: f.PeerPort,
		Guest: f.Guest.As16(), Peer: f.Peer.As16(),
	}

	key.Family = familyIPv6
	if f.Guest.Is4() {
		key.Family = familyIPv4
		key.Guest, key.Peer = [16]byte{}, [16]byte{}
		guest, peer := f.Guest.As4(), f.Peer.As4()
		copy(key.Guest[:], guest[:])
		copy(key.Peer[:], peer[:])
	}

	return key
}

// SetFlow records a flow as last seen at a monotonic time in nanoseconds.
func (p *Programs) SetFlow(flow TestFlow, seenNs uint64) error {
	return p.link.objs.Flows.Update(flow.key(), seenNs, ebpf.UpdateAny)
}

// HasFlow reports if a flow is recorded.
func (p *Programs) HasFlow(flow TestFlow) bool {
	var seen uint64

	return p.link.objs.Flows.Lookup(flow.key(), &seen) == nil
}

// UpdateEgress replaces the egress policy in the maps of the programs.
func (p *Programs) UpdateEgress(policy *EgressPolicy) error {
	return p.link.UpdateEgress(policy)
}

// CheckMaps verifies that the maps hold the sources and rules of the link.
func (p *Programs) CheckMaps() error {
	return p.link.checkMaps()
}

// LimitRules replaces the rule map with a copy that has room for only extra
// more entries, so that an update fails part of the way. The programs keep
// reading the original map.
func (p *Programs) LimitRules(extra uint32) error {
	original := p.link.objs.Rules

	info, err := original.Info()
	if err != nil {
		return err
	}

	limited, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.LPMTrie, KeySize: info.KeySize, ValueSize: info.ValueSize,
		MaxEntries: uint32(len(p.link.rules)) + extra, Flags: info.Flags,
	})
	if err != nil {
		return err
	}

	if _, err := applyRules(limited, nil, p.link.rules); err != nil {
		return errors.Join(err, limited.Close())
	}

	p.link.objs.Rules = limited
	p.link.rulesWriter = limited

	return original.Close()
}

// failingWriter passes a number of writes to the map, and fails the rest.
type failingWriter struct {
	ruleWriter
	left int
}

var errWriteFailed = errors.New("the test failed the write")

func (w *failingWriter) Update(key, value any, flags ebpf.MapUpdateFlags) error {
	if w.left == 0 {
		return errWriteFailed
	}

	w.left--

	return w.ruleWriter.Update(key, value, flags)
}

func (w *failingWriter) Delete(key any) error {
	if w.left == 0 {
		return errWriteFailed
	}

	w.left--

	return w.ruleWriter.Delete(key)
}

// FailRuleWrites makes every write to the rule map after the next n fail,
// until RestoreRuleWrites.
func (p *Programs) FailRuleWrites(n int) {
	p.link.rulesWriter = &failingWriter{ruleWriter: p.link.objs.Rules, left: n}
}

// RestoreRuleWrites undoes FailRuleWrites.
func (p *Programs) RestoreRuleWrites() {
	p.link.rulesWriter = p.link.objs.Rules
}

// Counters returns the counters of the programs.
func (p *Programs) Counters() (Counters, error) {
	return readCounters(p.link.objs.Counters)
}

// Close releases the programs.
func (p *Programs) Close() error {
	return p.link.objs.Close()
}

// DetachPolicy detaches the netkit programs of a link and leaves the
// adapter on the tap, the first program that Create attaches.
func DetachPolicy(l *Link) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	errs := make([]error, 0, len(l.links))
	for _, attached := range l.links[1:] {
		errs = append(errs, attached.Close())
	}

	l.links = l.links[:1]

	return errors.Join(errs...)
}

// DeleteRule deletes the rule of a prefix from the map of a link, behind
// its back.
func DeleteRule(l *Link, prefix netip.Prefix) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.objs.Rules.Delete(lpmKey(prefix))
}

// ErrAddressInUse and ErrCheck, for errors.Is.
var (
	ErrAddressInUse = errAddressInUse
	ErrCheck        = errCheck
	ErrClosed       = errClosed
	ErrNotVRF       = errNotVRF
)

// SetLayoutVersion sets the layout version that links are pinned with and adopted at, and
// returns a function that sets it back.
func SetLayoutVersion(version uint64) func() {
	old := layoutVersion
	layoutVersion = version

	return func() { layoutVersion = old }
}

// SetMasqueradeLayoutVersion sets the layout version that masquerades are pinned with and
// taken over at, and returns a function that sets it back.
func SetMasqueradeLayoutVersion(version uint64) func() {
	old := masqueradeLayoutVersion
	masqueradeLayoutVersion = version

	return func() { masqueradeLayoutVersion = old }
}

// MasqueradeLayoutVersion returns the layout version that masquerades are pinned with.
func MasqueradeLayoutVersion() uint64 {
	return masqueradeLayoutVersion
}

// LayoutVersion returns the layout version that links are pinned with.
func LayoutVersion() uint64 {
	return layoutVersion
}

// FlowsSince returns the first layout whose flows a replacement carries over.
func FlowsSince() uint64 {
	return flowsSince
}

// SetProgramVersion makes the programs of links that are created or adopted after it
// another version: tap_in, guest_out and guest_in start with an instruction that does
// nothing, which changes their tags. It returns a function that sets it back.
func SetProgramVersion() func() {
	adjustSpec = func(spec *ebpf.CollectionSpec) {
		for _, name := range []string{"tap_in", "guest_out", "guest_in"} {
			insns := spec.Programs[name].Instructions
			first := insns[0]
			nop := asm.Mov.Reg(asm.R1, asm.R1).WithMetadata(first.Metadata)
			first.Metadata = asm.Metadata{}
			spec.Programs[name].Instructions = append(asm.Instructions{nop, first}, insns[1:]...)
		}
	}

	return func() { adjustSpec = nil }
}

// ProgramIDs returns the IDs of the programs of a link: tap_in, guest_out and guest_in.
func (l *Link) ProgramIDs() ([]ebpf.ProgramID, error) {
	ids := []ebpf.ProgramID{}

	for _, prog := range []*ebpf.Program{l.objs.TapIn, l.objs.GuestOut, l.objs.GuestIn} {
		info, err := prog.Info()
		if err != nil {
			return nil, err
		}

		id, _ := info.ID()
		ids = append(ids, id)
	}

	return ids, nil
}

// SetAfterStage stops a replacement of the programs of a link after the new ones are
// attached and pinned beside the old ones, with err, as a crash would. It returns a function
// that sets it back.
func SetAfterStage(err error) func() {
	afterStage = func() error { return err }

	return func() { afterStage = nil }
}

// FilterProgram is the program of a filter, loaded with its maps but not attached, for tests
// that run single frames through it.
type FilterProgram struct {
	filter *Filter
}

// LoadFilterProgram loads the program of a filter with the blocklist and limits of spec.
func LoadFilterProgram(spec FilterSpec) (*FilterProgram, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}

	f := &Filter{spec: spec}

	loaded, err := loadFilterbpf()
	if err != nil {
		return nil, err
	}

	if err := loaded.LoadAndAssign(&f.objs, nil); err != nil {
		return nil, err
	}

	if err := f.configure(); err != nil {
		return nil, errors.Join(err, f.objs.Close())
	}

	return &FilterProgram{filter: f}, nil
}

// Run runs the program on a frame and returns its verdict.
func (p *FilterProgram) Run(frame []byte) (uint32, error) {
	return p.filter.objs.UplinkFilter.Run(&ebpf.RunOptions{Data: frame})
}

// Counters returns the counters of the program.
func (p *FilterProgram) Counters() (FilterCounters, error) {
	return p.filter.Counters()
}

// Close releases the program.
func (p *FilterProgram) Close() error {
	return p.filter.objs.Close()
}

// ErrForeignXDP is the error of an uplink with an XDP program of another owner.
var ErrForeignXDP = errForeignXDP
