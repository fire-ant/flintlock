package routed

import (
	"net/netip"

	"github.com/liquidmetal-dev/flintlock/core/ports"
)

// ResolveAs resolves a query with the DNS proxy of a network, as the guest at from would.
func ResolveAs(svc ports.RoutedNetworkService, network string, from netip.Addr, query []byte) ([]byte, error) {
	s := svc.(*service)

	proxy, err := s.proxyOf(s.networks[network])
	if err != nil {
		return nil, err
	}

	return proxy.resolve(from, query)
}
