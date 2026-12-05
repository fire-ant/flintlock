package chaindrive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// What a link and a masquerade keep that shows how their traffic goes: counters, the
// connections that they track, and drop events. Everything here reads the pins of a link or
// masquerade, read-only, so a process other than the one that holds it can watch it, and
// it keeps working while that process is stopped.

// counterNames are the names of the counters, in the order of enum counter in link.c.
//
//nolint:gochecknoglobals // a table of constants
var counterNames = [...]string{
	"tap_forward", "arp_reply", "nd_reply", "tap_drop_mac", "tap_drop_vlan", "tap_drop_l2",
	"dhcp_reply", "dhcp_drop",
	"out_pass", "out_pass_reply", "out_drop_source", "out_drop_denied", "out_drop_blocked",
	"out_drop_port", "out_drop_fragment", "out_drop_protocol", "out_drop_malformed",
	"in_forward", "in_flow", "in_drop_protocol", "in_drop_malformed",
	"nat_out", "nat_drop", "nat_in", "nat_in_miss",
	"out_bytes", "in_bytes", "event_skipped", "event_lost",
	"in_drop_unsolicited", "fwd6_out", "fwd6_in", "ndp_proxy",
	"rate_drop_out_bandwidth", "rate_drop_in_bandwidth", "rate_drop_packets", "rate_drop_connections",
	"out_pass_learned", "forward_in",
	"out_drop_l2", "out_drop_neighbour", "out_drop_router", "out_pass_neighbour", "in_drop_l2",
}

// ByName returns the counters by their names, such as out_drop_denied.
func (c Counters) ByName() map[string]uint64 {
	values := c.values()
	named := make(map[string]uint64, len(values))

	for i, value := range values {
		named[counterNames[i]] = value
	}

	return named
}

func (c Counters) values() [len(counterNames)]uint64 {
	return [...]uint64{
		c.TapForward, c.ARPReply, c.NDReply, c.TapDropMAC, c.TapDropVLAN, c.TapDropL2,
		c.DHCPReply, c.DHCPDrop,
		c.OutPass, c.OutPassReply, c.OutDropSource, c.OutDropDenied, c.OutDropBlocked,
		c.OutDropPort, c.OutDropFragment, c.OutDropProtocol, c.OutDropMalformed,
		c.InForward, c.InFlow, c.InDropProtocol, c.InDropMalformed,
		c.NATOut, c.NATDrop, c.NATIn, c.NATInMiss,
		c.OutBytes, c.InBytes, c.EventSkipped, c.EventLost,
		c.InDropUnsolicited, c.Fwd6Out, c.Fwd6In, c.NDPProxy,
		c.RateDropOutBandwidth, c.RateDropInBandwidth, c.RateDropPackets, c.RateDropConnections,
		c.OutPassLearned, c.ForwardIn,
		c.OutDropL2, c.OutDropNeighbour, c.OutDropRouter, c.OutPassNeighbour, c.InDropL2,
	}
}

// Flow is a connection that a peer opened to the guest, which the link tracks so that the
// replies of the guest pass.
type Flow struct {
	Protocol uint8
	Guest    netip.AddrPort
	Peer     netip.AddrPort
	// Idle is the time since its last packet.
	Idle time.Duration
}

// NATEntry is a connection of a guest through a masquerade.
type NATEntry struct {
	Protocol uint8
	// Guest is the address and port of the guest, or ICMP echo id.
	Guest netip.AddrPort
	// Remote is the destination outside.
	Remote netip.AddrPort
	// Port is the port of the masquerade.
	Port uint16
	// PrimaryIndex is the index of the primary of the link of the guest.
	PrimaryIndex int
	// Idle is the time since its last packet either way.
	Idle time.Duration
}

// LearnedAddress is an address that a guest learned from a resolver, for the name of a
// rule of its policy.
type LearnedAddress struct {
	Addr  netip.Addr
	Ports []PortRange
	// ExpiresIn is the time left until the time to live runs out.
	ExpiresIn time.Duration
}

// LinkState is what a link keeps of its traffic.
type LinkState struct {
	Counters Counters
	Flows    []Flow
	// Learned are the addresses that the guest learned and may still reach.
	Learned []LearnedAddress
	// LearnedSources are the addresses that the guest of a bridged link learned and may send
	// from (ADR 1438).
	LearnedSources []netip.Addr
	// FlowCapacity is how many flows the link tracks before the oldest go.
	FlowCapacity int
}

// MasqueradeState is what a masquerade keeps of its traffic.
type MasqueradeState struct {
	Counters Counters
	Entries  []NATEntry
	// Forwards are the port forwards: of the link, or all.
	Forwards []PortForward
	// Capacity is how many connections the masquerade maps before the oldest go.
	Capacity int
}

// ReadPinnedLink reads the counters and flows of the link pinned in pinDir.
func ReadPinnedLink(pinDir string) (LinkState, error) {
	var state LinkState

	counters, err := loadPinnedReadOnly(pinDir, pinCounters)
	if err != nil {
		return state, err
	}
	defer counters.Close()

	if state.Counters, err = readCounters(counters); err != nil {
		return state, err
	}

	flows, err := loadPinnedReadOnly(pinDir, pinFlows)
	if err != nil {
		return state, err
	}
	defer flows.Close()

	state.FlowCapacity = int(flows.MaxEntries())
	now := monotonicNow()

	var (
		key      linkbpfFlowKey
		lastSeen uint64
	)

	entries := flows.Iterate()
	for entries.Next(&key, &lastSeen) {
		state.Flows = append(state.Flows, Flow{
			Protocol: key.Protocol,
			Guest:    netip.AddrPortFrom(keyAddr(key.Family, key.Guest), key.GuestPort),
			Peer:     netip.AddrPortFrom(keyAddr(key.Family, key.Peer), key.PeerPort),
			Idle:     idle(now, lastSeen),
		})
	}

	if err := entries.Err(); err != nil {
		return state, fmt.Errorf("reading the flows: %w", err)
	}

	if state.Learned, err = readLearned(pinDir, now); err != nil {
		return state, err
	}

	sources, err := loadPinnedReadOnly(pinDir, pinSources)
	if err != nil {
		return state, err
	}
	defer sources.Close()

	state.LearnedSources, err = readLearnedSources(sources)

	return state, err
}

func readLearned(pinDir string, now uint64) ([]LearnedAddress, error) {
	learned, err := loadPinnedReadOnly(pinDir, pinLearned)
	if err != nil {
		return nil, err
	}
	defer learned.Close()

	var (
		key   linkbpfLearnedKey
		value linkbpfLearnedValue
		addrs []LearnedAddress
	)

	entries := learned.Iterate()
	for entries.Next(&key, &value) {
		if value.Expires <= now {
			continue
		}

		address := LearnedAddress{Addr: keyAddr(key.Family, key.Addr), ExpiresIn: time.Duration(value.Expires - now)}

		for i := range min(int(value.Rule.Nports), len(value.Rule.Ports)) {
			port := value.Rule.Ports[i]
			address.Ports = append(address.Ports, PortRange{Protocol: port.Protocol, First: port.First, Last: port.Last})
		}

		addrs = append(addrs, address)
	}

	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the learned addresses: %w", err)
	}

	return addrs, nil
}

// ReadPinnedMasquerade reads the counters and connections of the masquerade pinned in
// pinDir: those of the link with the primary primaryIndex, or all with 0.
func ReadPinnedMasquerade(pinDir string, primaryIndex int) (MasqueradeState, error) {
	var state MasqueradeState

	counters, err := loadPinnedReadOnly(pinDir, pinCounters)
	if err != nil {
		return state, err
	}
	defer counters.Close()

	if state.Counters, err = readCounters(counters); err != nil {
		return state, err
	}

	natIn, err := loadPinnedReadOnly(pinDir, pinNatIn)
	if err != nil {
		return state, err
	}
	defer natIn.Close()

	state.Capacity = int(natIn.MaxEntries())
	now := monotonicNow()

	var (
		key    linkbpfNatInKey
		target linkbpfNatTarget
	)

	entries := natIn.Iterate()
	for entries.Next(&key, &target) {
		if primaryIndex != 0 && int(target.PrimaryIfindex) != primaryIndex {
			continue
		}

		state.Entries = append(state.Entries, NATEntry{
			Protocol:     key.Protocol,
			Guest:        netip.AddrPortFrom(beAddr(target.Guest), target.GuestPort),
			Remote:       netip.AddrPortFrom(beAddr(key.Remote), key.RemotePort),
			Port:         key.NatPort,
			PrimaryIndex: int(target.PrimaryIfindex),
			Idle:         idle(now, target.LastSeen),
		})
	}

	if err := entries.Err(); err != nil {
		return state, fmt.Errorf("reading the connections of the masquerade: %w", err)
	}

	state.Forwards, err = readForwards(pinDir, primaryIndex)

	return state, err
}

func readForwards(pinDir string, primaryIndex int) ([]PortForward, error) {
	forwards, err := loadPinnedReadOnly(pinDir, pinFwdIn)
	if err != nil {
		return nil, err
	}
	defer forwards.Close()

	var (
		key    linkbpfForwardInKey
		target linkbpfForwardTarget
		list   []PortForward
	)

	entries := forwards.Iterate()
	for entries.Next(&key, &target) {
		if primaryIndex != 0 && int(target.PrimaryIfindex) != primaryIndex {
			continue
		}

		list = append(list, PortForward{
			Protocol: key.Protocol, Port: key.Port, Guest: beAddr(target.Guest), GuestPort: target.GuestPort,
			PrimaryIndex: int(target.PrimaryIfindex),
		})
	}

	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the port forwards: %w", err)
	}

	return list, nil
}

// DropEvent is a packet or frame that a link dropped.
type DropEvent struct {
	Time time.Time
	// Reason is the name of the counter of the drop, such as out_drop_denied.
	Reason string
	// Direction is out for what the guest sends, in for what the host sends to it, and tap
	// for a frame that the adapter dropped before it was IP.
	Direction string
	// Protocol, Source and Destination are those of the packet; zero for a frame that was
	// not IP.
	Protocol    uint8
	Source      netip.AddrPort
	Destination netip.AddrPort
}

// The directions of DropEvent, in the order of link.c.
//
//nolint:gochecknoglobals // a table of constants
var directionNames = [...]string{"out", "in", "tap"}

// EventReader reads the drop events of a link. A link has one ring buffer, which hands each
// event to one reader: a process that has several watchers of a link shares one reader.
type EventReader struct {
	events *ebpf.Map
	reader *ringbuf.Reader
	// offset is the wall time less the monotonic time, for the times of events.
	offset time.Duration
}

// WatchPinnedEvents opens the drop events of the link pinned in pinDir.
func WatchPinnedEvents(pinDir string) (*EventReader, error) {
	events, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, pinEvents), nil)
	if err != nil {
		return nil, fmt.Errorf("loading the events of the link in %s: %w", pinDir, err)
	}

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		_ = events.Close()

		return nil, fmt.Errorf("reading the events of the link in %s: %w", pinDir, err)
	}

	return &EventReader{
		events: events, reader: reader,
		offset: time.Duration(time.Now().UnixNano()) - time.Duration(monotonicNow()),
	}, nil
}

// ErrEventsClosed is the error of Read after Close.
var ErrEventsClosed = ringbuf.ErrClosed

// Read blocks until the next event, or until the reader is closed.
func (r *EventReader) Read() (DropEvent, error) {
	record, err := r.reader.Read()
	if err != nil {
		return DropEvent{}, fmt.Errorf("reading an event: %w", err)
	}

	var raw linkbpfDropEvent
	if _, err := binary.Decode(record.RawSample, binary.NativeEndian, &raw); err != nil {
		return DropEvent{}, fmt.Errorf("decoding an event: %w", err)
	}

	event := DropEvent{
		Time:     time.Unix(0, int64(raw.Time)+int64(r.offset)),
		Protocol: raw.Protocol,
	}

	if int(raw.Reason) < len(counterNames) {
		event.Reason = counterNames[raw.Reason]
	}

	if int(raw.Direction) < len(directionNames) {
		event.Direction = directionNames[raw.Direction]
	}

	if raw.Family != 0 {
		event.Source = netip.AddrPortFrom(keyAddr(raw.Family, raw.Saddr), raw.Sport)
		event.Destination = netip.AddrPortFrom(keyAddr(raw.Family, raw.Daddr), raw.Dport)
	}

	return event, nil
}

// Close stops the reader: a Read that blocks returns ErrEventsClosed.
func (r *EventReader) Close() error {
	return errors.Join(r.reader.Close(), r.events.Close())
}

func loadPinnedReadOnly(pinDir, name string) (*ebpf.Map, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("loading %s of %s: %w", name, pinDir, err)
	}

	return m, nil
}

// keyAddr is the address of a key or event, of family familyIPv4 or familyIPv6.
func keyAddr(family uint8, raw [16]uint8) netip.Addr {
	if family == familyIPv4 {
		return netip.AddrFrom4([4]byte(raw[:4]))
	}

	return netip.AddrFrom16(raw)
}

// beAddr is an IPv4 address that a map holds as a __be32.
func beAddr(value uint32) netip.Addr {
	var raw [4]byte

	binary.NativeEndian.PutUint32(raw[:], value)

	return netip.AddrFrom4(raw)
}

// monotonicNow is the time of bpf_ktime_get_ns.
func monotonicNow() uint64 {
	var ts unix.Timespec

	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)

	return uint64(ts.Nano())
}

func idle(now, lastSeen uint64) time.Duration {
	if lastSeen == 0 || lastSeen > now {
		return 0
	}

	return time.Duration(now - lastSeen)
}
