package routed

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The learning of the addresses of the guests of a bridged network (ADR 1438). The link of a
// guest with prefixes to learn reports the claims of the guest to addresses of them. The
// learner of the link refuses the addresses that are never bound and those that another link
// of the network has, probes the guest for the others, and binds an address when the guest
// answers the probe. A claim binds nothing on its own. The learner runs while flintlockd holds
// the link; what the guest learned stays in the pins of the link.

const (
	// probeWindow is how long the learner waits for the guest to answer a probe.
	probeWindow = 2 * time.Second
	// retryAfter is how long the learner leaves an address that it probed or refused, so
	// that a guest that claims it over and over does not make it probe over and over.
	retryAfter = 5 * time.Second
	// maxOutstanding is how many probes of a link wait for an answer at once.
	maxOutstanding = 4
	// maxTried is how many addresses a learner remembers trying.
	maxTried = 256
)

var (
	errNeverBound    = errors.New("the address is never the address of a guest")
	errHeldElsewhere = errors.New("another microvm of the network has the address")
)

// prober is what the learner needs of a link.
type prober interface {
	Probe(addr netip.Addr) error
	Bind(addr netip.Addr) error
}

// learner decides on the claims of the guest of one link.
type learner struct {
	network string
	uid     string
	link    prober
	// prefixes are the prefixes to learn, and infrastructure the addresses of the network
	// that the guest never gets, such as its gateway and DNS servers.
	prefixes       []netip.Prefix
	infrastructure []netip.Addr
	// held reports whether another link of the network has the address.
	held func(netip.Addr) bool
	now  func() time.Time
	log  *logrus.Entry

	outstanding map[netip.Addr]time.Time
	tried       map[netip.Addr]time.Time

	reader *chaindrive.ClaimReader
}

// handle decides on a claim: it binds an address that the guest claims in its answer to a
// probe, and probes the guest for another that it may learn.
func (l *learner) handle(claim chaindrive.Claim) {
	addr, now := claim.Addr, l.now()

	for probed, sent := range l.outstanding {
		if now.Sub(sent) > probeWindow {
			delete(l.outstanding, probed)
		}
	}

	if _, probed := l.outstanding[addr]; probed {
		if claim.Kind != chaindrive.ClaimReply {
			return
		}

		delete(l.outstanding, addr)

		if err := l.link.Bind(addr); err != nil {
			l.log.Warnf("binding the address %s that the guest learned: %s", addr, err)

			return
		}

		l.log.Infof("the guest learned the address %s", addr)

		return
	}

	if last, ok := l.tried[addr]; ok && now.Sub(last) < retryAfter {
		return
	}

	if len(l.tried) >= maxTried {
		for tried, at := range l.tried {
			if now.Sub(at) >= retryAfter {
				delete(l.tried, tried)
			}
		}
	}

	if len(l.tried) >= maxTried || len(l.outstanding) >= maxOutstanding {
		return
	}

	l.tried[addr] = now

	// A guest may claim many addresses: what it never gets is logged at debug level only.
	if reason := neverBound(addr, l.prefixes, l.infrastructure); reason != "" {
		l.log.Debugf("the guest claims %s, which it never gets: %s", addr, reason)

		return
	}

	if l.held(addr) {
		l.log.Debugf("the guest claims %s, which another microvm of network %s has", addr, l.network)

		return
	}

	if err := l.link.Probe(addr); err != nil {
		l.log.Warnf("probing the guest for %s: %s", addr, err)

		return
	}

	l.outstanding[addr] = now
}

// neverBound returns why a guest never gets an address, or "" for one that it may learn
// (ADR 1438): one outside its prefixes to learn, the unspecified, loopback, multicast,
// broadcast and link-local addresses, IPv4-mapped IPv6 addresses, the network address of a
// prefix and the broadcast address of an IPv4 one, and the addresses of the infrastructure of
// the network, such as its gateway and DNS servers.
func neverBound(addr netip.Addr, prefixes []netip.Prefix, infrastructure []netip.Addr) string {
	if reason := specialAddress(addr, prefixes, infrastructure); reason != "" {
		return reason
	}

	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return ""
		}
	}

	return "outside the prefixes to learn"
}

// specialAddress returns why an address is never the address of a guest, static or learned
// (ADR 1438), or "": the unspecified, loopback, multicast, broadcast and link-local addresses,
// IPv4-mapped IPv6 addresses, the network address of a prefix of prefixes that holds it and
// the broadcast address of an IPv4 one, and the addresses of the infrastructure of the
// network.
func specialAddress(addr netip.Addr, prefixes []netip.Prefix, infrastructure []netip.Addr) string {
	switch {
	case !addr.IsValid(), addr.IsUnspecified():
		return "the unspecified address"
	case addr.IsLoopback():
		return "a loopback address"
	case addr.IsMulticast():
		return "a multicast address"
	case addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "the broadcast address"
	case addr.Is4In6():
		return "an IPv4-mapped IPv6 address"
	case addr.IsLinkLocalUnicast():
		return "a link-local address"
	case slices.Contains(infrastructure, addr):
		return "an address of the infrastructure of the network"
	}

	for _, prefix := range prefixes {
		if !prefix.Contains(addr) {
			continue
		}

		if addr == prefix.Masked().Addr() {
			return "the network address of " + prefix.String()
		}

		if addr.Is4() && prefix.Bits() < 31 && addr == lastAddress(prefix) {
			return "the broadcast address of " + prefix.String()
		}
	}

	return ""
}

// infrastructureOf is the addresses of the infrastructure of a network and an interface that
// no guest of it has: the gateway and the DNS servers of the network, and the DNS servers of
// the interface.
func infrastructureOf(network Network, nameservers []string) []netip.Addr {
	infrastructure := slices.Clone(network.DNS)
	if network.Gateway.IsValid() {
		infrastructure = append(infrastructure, network.Gateway.Addr())
	}

	for _, value := range nameservers {
		if server, err := netip.ParseAddr(value); err == nil {
			infrastructure = append(infrastructure, server)
		}
	}

	return infrastructure
}

// checkBridgedAddresses refuses the addresses of a guest of a bridged network that are never
// the address of a guest, static or learned (ADR 1438), and those that another guest of the
// network has, as its own or learned.
func (s *service) checkBridgedAddresses(network Network, hostName string, addrs []netip.Addr, guest guest) error {
	var prefixes []netip.Prefix
	if network.Gateway.IsValid() {
		prefixes = append(prefixes, network.Gateway.Masked())
	}

	infrastructure := infrastructureOf(network, guest.nameservers)

	for _, addr := range slices.Concat(addrs, guest.shared) {
		if reason := specialAddress(addr, prefixes, infrastructure); reason != "" {
			return fmt.Errorf("%w: %s is %s", errNeverBound, addr, reason)
		}

		if s.heldElsewhere(network.Name, hostName, addr) {
			return fmt.Errorf("%w: %s on network %s", errHeldElsewhere, addr, network.Name)
		}
	}

	return nil
}

// lastAddress is the last address of an IPv4 prefix.
func lastAddress(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr().As4()
	host := uint32(1)<<(32-prefix.Bits()) - 1

	value := uint32(addr[0])<<24 | uint32(addr[1])<<16 | uint32(addr[2])<<8 | uint32(addr[3])
	value |= host

	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

// learning is the learners of the links that the service holds, and the addresses of the
// links of each network, which no other guest of the network learns.
type learning struct {
	learnMu  sync.Mutex
	learners map[string]*learner // by the name of the primary
	statics  map[string]linkAddresses
}

// linkAddresses are the network and the addresses of the guest of a link of the service.
type linkAddresses struct {
	network   string
	addresses []netip.Addr
}

// startLearning records the addresses of the guest of a link, and starts the learner of a
// guest with prefixes to learn, once for each link that the service holds.
func (s *service) startLearning(network Network, uid string, addrs []netip.Addr, guest guest) error {
	hostName := hostNameFor(uid)

	s.learnMu.Lock()
	defer s.learnMu.Unlock()

	if s.statics == nil {
		s.statics = map[string]linkAddresses{}
	}

	s.statics[hostName] = linkAddresses{network: network.Name, addresses: slices.Concat(addrs, guest.shared)}

	if len(guest.learn) == 0 || s.learners[hostName] != nil {
		return nil
	}

	s.mu.Lock()
	link := s.links[hostName]
	s.mu.Unlock()

	if link == nil {
		return nil
	}

	reader, err := link.ReadClaims()
	if err != nil {
		return err
	}

	infrastructure := infrastructureOf(network, guest.nameservers)

	l := &learner{
		network: network.Name, uid: uid, link: link, prefixes: guest.learn, infrastructure: infrastructure,
		held: func(addr netip.Addr) bool { return s.heldElsewhere(network.Name, hostName, addr) },
		now:  time.Now,
		log: logrus.WithFields(logrus.Fields{
			"service": "routed_network", "network": network.Name, "link": hostName,
		}),
		outstanding: map[netip.Addr]time.Time{}, tried: map[netip.Addr]time.Time{}, reader: reader,
	}
	s.learners[hostName] = l

	go func() {
		for {
			claim, err := reader.Read()
			if err != nil {
				return
			}

			l.handle(claim)
		}
	}()

	return nil
}

// stopLearning stops the learner of a link, and forgets the addresses of its guest.
func (s *service) stopLearning(hostName string) {
	s.learnMu.Lock()
	defer s.learnMu.Unlock()

	if l := s.learners[hostName]; l != nil {
		_ = l.reader.Close()
	}

	delete(s.learners, hostName)
	delete(s.statics, hostName)
}

// heldElsewhere reports whether a link of the network other than hostName has addr: as an
// address of its guest, or one that its guest learned.
func (s *service) heldElsewhere(network, hostName string, addr netip.Addr) bool {
	s.learnMu.Lock()
	others := make([]string, 0, len(s.statics))

	for other, held := range s.statics {
		if other == hostName || held.network != network {
			continue
		}

		if slices.Contains(held.addresses, addr) {
			s.learnMu.Unlock()

			return true
		}

		others = append(others, other)
	}
	s.learnMu.Unlock()

	for _, other := range others {
		s.mu.Lock()
		link := s.links[other]
		s.mu.Unlock()

		if link == nil {
			continue
		}

		if learned, err := link.LearnedSources(); err == nil && slices.Contains(learned, addr) {
			return true
		}
	}

	return false
}
