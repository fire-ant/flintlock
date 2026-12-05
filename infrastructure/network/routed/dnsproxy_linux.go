package routed

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The DNS proxy of a routed network serves the guests at an address of the VRF, forwards
// their queries to the upstream resolvers, and lets each guest reach the addresses of the
// names that the rules of its policy allow, before it answers: the link of the guest learns
// them, with the ports of the rules, until their time to live runs out. The links keep what
// they learned while flintlockd is stopped; new lookups then get no answer.

const (
	// upstreamTimeout is how long the proxy waits for an upstream resolver.
	upstreamTimeout = 2 * time.Second
	// learnGrace is added to the time to live of an address, so that a guest that uses an
	// answer at the end of its time to live still reaches the address.
	learnGrace = 5 * time.Second
	// maxDNSMessage is the largest message over UDP that the proxy reads.
	maxDNSMessage = 4096
)

var errNoUpstream = errors.New("no upstream resolver answered")

// proxyGuest is a guest of the proxy: its link and the rules by name of its policy.
type proxyGuest struct {
	addrs []netip.Addr
	link  *chaindrive.Link
	rules []nameRule
}

type dnsProxy struct {
	network   string
	upstreams []netip.AddrPort

	udp *net.UDPConn
	tcp *net.TCPListener

	mu     sync.Mutex
	guests map[string]*proxyGuest     // by the UID of the microVM
	byAddr map[netip.Addr]*proxyGuest // by an address of the guest
}

// proxyOf returns the DNS proxy of a network, which it starts the first time.
func (s *service) proxyOf(network Network) (*dnsProxy, error) {
	s.proxiesMu.Lock()
	defer s.proxiesMu.Unlock()

	if p, ok := s.proxies[network.Name]; ok {
		return p, nil
	}

	upstreams := network.Upstreams
	if len(upstreams) == 0 {
		var err error
		if upstreams, err = hostResolvers(); err != nil {
			return nil, err
		}
	}

	p := &dnsProxy{
		network: network.Name, upstreams: upstreams,
		guests: map[string]*proxyGuest{}, byAddr: map[netip.Addr]*proxyGuest{},
	}

	listen := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		if err := conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), network.VRF) }); err != nil {
			return fmt.Errorf("binding to VRF %s: %w", network.VRF, err)
		}

		return sockErr
	}}

	address := netip.AddrPortFrom(network.DNSProxy, dnsPort).String()

	udp, err := listen.ListenPacket(context.Background(), "udp", address)
	if err != nil {
		return nil, fmt.Errorf("serving DNS of network %s at %s: %w", network.Name, address, err)
	}

	tcp, err := listen.Listen(context.Background(), "tcp", address)
	if err != nil {
		_ = udp.Close()

		return nil, fmt.Errorf("serving DNS of network %s at %s: %w", network.Name, address, err)
	}

	p.udp, p.tcp = udp.(*net.UDPConn), tcp.(*net.TCPListener)

	go p.serveUDP()
	go p.serveTCP()

	s.proxies[network.Name] = p

	return p, nil
}

// register lets the guest of a microVM use the proxy, with the rules by name of its policy.
func (p *dnsProxy) register(uid string, addrs []netip.Addr, link *chaindrive.Link, rules []nameRule) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.removeLocked(uid)

	guest := &proxyGuest{addrs: addrs, link: link, rules: rules}
	p.guests[uid] = guest

	for _, addr := range addrs {
		p.byAddr[addr] = guest
	}
}

// setRules changes the rules by name of the guest of a microVM.
func (p *dnsProxy) setRules(uid string, rules []nameRule) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if guest, ok := p.guests[uid]; ok {
		guest.rules = rules
	}
}

func (p *dnsProxy) unregister(uid string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.removeLocked(uid)
}

func (p *dnsProxy) removeLocked(uid string) {
	guest, ok := p.guests[uid]
	if !ok {
		return
	}

	for _, addr := range guest.addrs {
		if p.byAddr[addr] == guest {
			delete(p.byAddr, addr)
		}
	}

	delete(p.guests, uid)
}

func (p *dnsProxy) serveUDP() {
	buf := make([]byte, maxDNSMessage)

	for {
		n, from, err := p.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}

		query := append([]byte(nil), buf[:n]...)

		go func() {
			answer, err := p.resolve(from.Addr().Unmap(), query)
			if err != nil {
				logrus.Warnf("dns proxy of network %s: %s", p.network, err)

				return
			}

			_, _ = p.udp.WriteToUDPAddrPort(answer, from)
		}()
	}
}

func (p *dnsProxy) serveTCP() {
	for {
		conn, err := p.tcp.AcceptTCP()
		if err != nil {
			return
		}

		go p.serveConn(conn)
	}
}

func (p *dnsProxy) serveConn(conn *net.TCPConn) {
	defer conn.Close()

	from, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}

	for {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

		query, err := readTCPMessage(conn)
		if err != nil {
			return
		}

		answer, err := p.resolve(from.Addr().Unmap(), query)
		if err != nil {
			return
		}

		if err := writeTCPMessage(conn, answer); err != nil {
			return
		}
	}
}

// resolve forwards the query of a guest to an upstream resolver, and lets the guest reach
// the addresses of the answer if a rule of its policy allows the name, before it returns
// the answer.
func (p *dnsProxy) resolve(from netip.Addr, query []byte) ([]byte, error) {
	answer, err := p.exchange(query)
	if err != nil {
		return nil, err
	}

	p.learn(from, answer)

	return answer, nil
}

// exchange asks each upstream resolver in turn, over UDP and, for an answer that did not
// fit, over TCP.
func (p *dnsProxy) exchange(query []byte) ([]byte, error) {
	errs := make([]error, 0, len(p.upstreams))

	for _, upstream := range p.upstreams {
		answer, err := exchangeUDP(upstream, query)
		if err == nil && truncated(answer) {
			answer, err = exchangeTCP(upstream, query)
		}

		if err == nil {
			return answer, nil
		}

		errs = append(errs, err)
	}

	return nil, errors.Join(append(errs, errNoUpstream)...)
}

// learn lets the guest at from reach the addresses of an answer for a name that a rule of
// its policy allows, for the ports of the rules, until their time to live runs out.
func (p *dnsProxy) learn(from netip.Addr, answer []byte) {
	p.mu.Lock()
	guest, ok := p.byAddr[from]
	p.mu.Unlock()

	if !ok || len(guest.rules) == 0 {
		return
	}

	var parser dnsmessage.Parser

	if _, err := parser.Start(answer); err != nil {
		return
	}

	question, err := parser.Question()
	if err != nil {
		return
	}

	ports, allowed := portsFor(guest.rules, question.Name.String())
	if !allowed {
		return
	}

	_ = parser.SkipAllQuestions()

	for {
		header, err := parser.AnswerHeader()
		if err != nil {
			return
		}

		var addr netip.Addr

		switch header.Type { //nolint:exhaustive // only addresses are learned, not a CNAME of the chain
		case dnsmessage.TypeA:
			resource, err := parser.AResource()
			if err != nil {
				return
			}

			addr = netip.AddrFrom4(resource.A)
		case dnsmessage.TypeAAAA:
			resource, err := parser.AAAAResource()
			if err != nil {
				return
			}

			addr = netip.AddrFrom16(resource.AAAA)
		default:
			if err := parser.SkipAnswer(); err != nil {
				return
			}

			continue
		}

		ttl := time.Duration(header.TTL)*time.Second + learnGrace
		if err := guest.link.Learn(addr, ports, ttl); err != nil {
			logrus.Warnf("dns proxy of network %s: learning %s: %s", p.network, addr, err)
		}
	}
}

// portsFor returns the ports that the rules allow for a name: none for all, when a rule has
// no ports; and whether any rule allows it.
func portsFor(rules []nameRule, name string) ([]chaindrive.PortRange, bool) {
	var (
		ports   []chaindrive.PortRange
		allowed bool
	)

	for _, rule := range rules {
		if !rule.matches(name) {
			continue
		}

		if len(rule.ports) == 0 {
			return nil, true
		}

		allowed = true
		ports = append(ports, rule.ports...)
	}

	if len(ports) > chaindrive.MaxPortRanges {
		ports = ports[:chaindrive.MaxPortRanges]
	}

	return ports, allowed
}

func truncated(answer []byte) bool {
	var parser dnsmessage.Parser

	header, err := parser.Start(answer)

	return err == nil && header.Truncated
}

func exchangeUDP(upstream netip.AddrPort, query []byte) ([]byte, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(upstream))
	if err != nil {
		return nil, fmt.Errorf("asking %s: %w", upstream, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))

	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("asking %s: %w", upstream, err)
	}

	buf := make([]byte, maxDNSMessage)

	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("asking %s: %w", upstream, err)
	}

	return buf[:n], nil
}

func exchangeTCP(upstream netip.AddrPort, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", upstream.String(), upstreamTimeout)
	if err != nil {
		return nil, fmt.Errorf("asking %s: %w", upstream, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))

	if err := writeTCPMessage(conn, query); err != nil {
		return nil, fmt.Errorf("asking %s: %w", upstream, err)
	}

	return readTCPMessage(conn)
}

func readTCPMessage(conn net.Conn) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, fmt.Errorf("reading a message: %w", err)
	}

	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, message); err != nil {
		return nil, fmt.Errorf("reading a message: %w", err)
	}

	return message, nil
}

func writeTCPMessage(conn net.Conn, message []byte) error {
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(message)))
	if _, err := conn.Write(append(framed, message...)); err != nil {
		return fmt.Errorf("writing a message: %w", err)
	}

	return nil
}

// hostResolvers returns the nameservers of /etc/resolv.conf of the host.
func hostResolvers() ([]netip.AddrPort, error) {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("reading the resolvers of the host: %w", err)
	}
	defer file.Close()

	var resolvers []netip.AddrPort

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}

		if addr, err := netip.ParseAddr(fields[1]); err == nil {
			resolvers = append(resolvers, netip.AddrPortFrom(addr, dnsPort))
		}
	}

	if len(resolvers) == 0 {
		return nil, fmt.Errorf("%w: /etc/resolv.conf has no nameserver", errNoUpstream)
	}

	return resolvers, nil
}
