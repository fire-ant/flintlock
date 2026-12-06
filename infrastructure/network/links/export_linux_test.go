package links

import (
	"net/netip"

	"github.com/liquidmetal-dev/flintlock/core/ports"
)

// ErrNeedsGateway is the error of an IPv4 guest of a routed network without a gateway.
var ErrNeedsGateway = errNeedsGateway

// ResolveAs resolves a query with the DNS proxy of a network, as the guest at from would.
func ResolveAs(svc ports.LinkService, network string, from netip.Addr, query []byte) ([]byte, error) {
	s := svc.(*service)

	proxy, err := s.proxyOf(s.networks[network])
	if err != nil {
		return nil, err
	}

	return proxy.resolve(from, query)
}

// StopLearners stops the learners of a service, as a stopped flintlockd would.
func StopLearners(svc ports.LinkService) {
	s := svc.(*service)

	s.learnMu.Lock()
	names := make([]string, 0, len(s.learners))

	for name := range s.learners {
		names = append(names, name)
	}
	s.learnMu.Unlock()

	for _, name := range names {
		s.stopLearning(name)
	}
}
