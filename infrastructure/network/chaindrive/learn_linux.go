package chaindrive

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// The learning of the addresses of the guest of a bridged link (ADR 1438). The programs report
// a claim of the guest to an address of its prefixes to learn that is not a source: an ARP
// request or traffic from it, or an ARP reply or neighbour advertisement for it. A claim binds
// nothing: the caller probes the guest for the address with Probe, and binds it with Bind
// when the guest answers the probe, with a claim of the kind ClaimReply.

const (
	// MaxLearnPrefixes is how many prefixes to learn a link may have.
	MaxLearnPrefixes = 16
	// MaxLearnedSources is how many addresses the guest of a link may learn.
	MaxLearnedSources = 16
)

// ProbeMAC is the MAC that the probes of Probe come from, which the guest answers to.
//
//nolint:gochecknoglobals // a constant MAC
var ProbeMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x0f, 0xfe}

var (
	errNotLearnable = errors.New("chaindrive: the address is not in a prefix to learn")
	errTooManyLearn = errors.New("chaindrive: the guest learned as many addresses as it may")
)

// ClaimKind is what made the guest claim an address.
type ClaimKind uint8

const (
	// ClaimAnnounce is an ARP request from the address, or traffic from it.
	ClaimAnnounce ClaimKind = 0
	// ClaimReply is an ARP reply or a neighbour advertisement for the address.
	ClaimReply ClaimKind = 1
)

// Claim is a claim of the guest to an address that it may learn.
type Claim struct {
	Addr netip.Addr
	Kind ClaimKind
}

// ClaimReader reads the claims of the guest of a link.
type ClaimReader struct {
	reader *ringbuf.Reader
}

// ReadClaims returns a reader of the claims of the guest of the link. Close it to stop.
func (l *Link) ReadClaims() (*ClaimReader, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil, errClosed
	}

	reader, err := ringbuf.NewReader(l.objs.Claims)
	if err != nil {
		return nil, fmt.Errorf("reading the claims of %s: %w", l.spec.HostName, err)
	}

	return &ClaimReader{reader: reader}, nil
}

// Read waits for the next claim. It fails once the reader is closed.
func (r *ClaimReader) Read() (Claim, error) {
	record, err := r.reader.Read()
	if err != nil {
		return Claim{}, fmt.Errorf("reading a claim: %w", err)
	}

	var event linkbpfClaimEvent
	if err := binary.Read(bytes.NewReader(record.RawSample), binary.NativeEndian, &event); err != nil {
		return Claim{}, fmt.Errorf("decoding a claim: %w", err)
	}

	addr := netip.AddrFrom16(event.Addr)
	if event.Family == familyIPv4 {
		addr = netip.AddrFrom4([4]byte(event.Addr[:4]))
	}

	return Claim{Addr: addr, Kind: ClaimKind(event.Kind)}, nil
}

// Close stops the reader; a Read that waits returns.
func (r *ClaimReader) Close() error {
	return r.reader.Close()
}

// Probe asks the guest of the link whether it has addr: an ARP request from no address, or a
// neighbour solicitation from a link-local address, from ProbeMAC, sent to the guest through
// the primary, so that no other host of the segment sees it. The guest answers with a claim
// of the kind ClaimReply.
func (l *Link) Probe(addr netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errClosed
	}

	if !l.spec.learns(addr) {
		return fmt.Errorf("%w: %s", errNotLearnable, addr)
	}

	var (
		frame, dst []byte
		protocol   uint16
	)

	if addr.Is4() {
		frame, dst, protocol = probeIPv4(addr)
	} else {
		frame, dst, protocol = probeIPv6(addr)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening a packet socket: %w", err)
	}
	defer unix.Close(fd)

	sockaddr := &unix.SockaddrLinklayer{Ifindex: l.primaryIndex, Protocol: htons(protocol), Halen: 6}
	copy(sockaddr.Addr[:], dst)

	if err := unix.Sendto(fd, frame, 0, sockaddr); err != nil {
		return fmt.Errorf("probing %s for %s: %w", l.spec.HostName, addr, err)
	}

	return nil
}

func htons(value uint16) uint16 {
	return value<<8 | value>>8
}

// probeIPv4 is an ARP probe for addr: a request from ProbeMAC and no address.
func probeIPv4(addr netip.Addr) ([]byte, net.HardwareAddr, uint16) {
	broadcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	frame := make([]byte, 0, 42)
	frame = append(frame, broadcast...)
	frame = append(frame, ProbeMAC...)
	frame = binary.BigEndian.AppendUint16(frame, unix.ETH_P_ARP)
	frame = append(frame, 0, 1, 0x08, 0x00, 6, 4, 0, 1) // Ethernet, IPv4, request
	frame = append(frame, ProbeMAC...)
	frame = append(frame, 0, 0, 0, 0) // no address
	frame = append(frame, make([]byte, 6)...)
	target := addr.As4()

	return append(frame, target[:]...), broadcast, unix.ETH_P_ARP
}

// probeLinkLocal is the link-local address that the IPv6 probes come from.
//
//nolint:gochecknoglobals // a constant address
var probeLinkLocal = netip.MustParseAddr("fe80::ff:fe00:ffe")

// probeIPv6 is a neighbour solicitation for addr, to its solicited-node address, from
// probeLinkLocal and ProbeMAC. It does not come from no address, so that a guest that still
// checks the address for duplicates does not take it for one.
func probeIPv6(addr netip.Addr) ([]byte, net.HardwareAddr, uint16) {
	target := addr.As16()
	solicited := [16]byte{0xff, 0x02, 10: 0, 11: 1, 12: 0xff, 13: target[13], 14: target[14], 15: target[15]}
	dst := net.HardwareAddr{0x33, 0x33, 0xff, target[13], target[14], target[15]}
	src := probeLinkLocal.As16()

	message := make([]byte, 0, 32)
	message = append(message, 135, 0, 0, 0, 0, 0, 0, 0)
	message = append(message, target[:]...)
	message = append(message, 1, 1)
	message = append(message, ProbeMAC...)
	binary.BigEndian.PutUint16(message[2:4], icmpv6Checksum(src, solicited, message))

	frame := make([]byte, 0, 14+40+len(message))
	frame = append(frame, dst...)
	frame = append(frame, ProbeMAC...)
	frame = binary.BigEndian.AppendUint16(frame, unix.ETH_P_IPV6)
	frame = append(frame, 0x60, 0, 0, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(message)))
	frame = append(frame, unix.IPPROTO_ICMPV6, 255)
	frame = append(frame, src[:]...)
	frame = append(frame, solicited[:]...)

	return append(frame, message...), dst, unix.ETH_P_IPV6
}

func icmpv6Checksum(src, dst [16]byte, message []byte) uint16 {
	var sum uint32

	add := func(data []byte) {
		for i := 0; i+1 < len(data); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
		}

		if len(data)%2 == 1 {
			sum += uint32(data[len(data)-1]) << 8
		}
	}

	add(src[:])
	add(dst[:])
	add(binary.BigEndian.AppendUint32(nil, uint32(len(message))))
	add([]byte{0, 0, 0, unix.IPPROTO_ICMPV6})
	add(message)

	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}

	return ^uint16(sum)
}

// Bind binds an address of the prefixes to learn as a source of the guest, which it claimed
// and answered a probe for, up to MaxLearnedSources of them. Binding it again changes nothing.
func (l *Link) Bind(addr netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errClosed
	}

	if !l.spec.learns(addr) {
		return fmt.Errorf("%w: %s", errNotLearnable, addr)
	}

	learned, err := l.learnedSources()
	if err != nil {
		return err
	}

	for _, bound := range learned {
		if bound == addr {
			return nil
		}
	}

	if len(learned) >= MaxLearnedSources {
		return fmt.Errorf("%w: %d", errTooManyLearn, MaxLearnedSources)
	}

	if err := l.objs.Sources.Update(lpmKey(hostPrefix(addr)), sourceLearned, ebpf.UpdateNoExist); err != nil {
		return fmt.Errorf("binding %s: %w", addr, err)
	}

	return nil
}

// LearnedSources returns the addresses that the guest learned.
func (l *Link) LearnedSources() ([]netip.Addr, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil, errClosed
	}

	return l.learnedSources()
}

func (l *Link) learnedSources() ([]netip.Addr, error) {
	return readLearnedSources(l.objs.Sources)
}

func readLearnedSources(sources *ebpf.Map) ([]netip.Addr, error) {
	var (
		key     linkbpfLpmKey
		value   uint8
		learned []netip.Addr
	)

	entries := sources.Iterate()
	for entries.Next(&key, &value) {
		if value != sourceLearned {
			continue
		}

		addr := netip.AddrFrom16(key.Addr)
		if key.Family == familyIPv4 {
			addr = netip.AddrFrom4([4]byte(key.Addr[:4]))
		}

		learned = append(learned, addr)
	}

	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading the sources: %w", err)
	}

	return learned, nil
}
