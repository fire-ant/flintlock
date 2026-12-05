package shared

import (
	"errors"
	"fmt"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

// ErrRoutedNamespace is returned for a microvm whose interfaces cannot boot in the network
// namespace of a routed link.
var ErrRoutedNamespace = errors.New("a microvm on a routed network needs one routed interface and no other")

// IsRouted reports whether an interface is on a routed network.
func IsRouted(iface *models.NetworkInterface) bool {
	_, routed := iface.RoutedNetwork()

	return routed
}

// RoutedNamespace returns the network namespace that a microvm on a routed interface boots
// in, or "" for a microvm on none. The namespace holds the link of one interface, and the
// taps of other interfaces are in the namespace of the host, so a microvm on a routed
// interface has no other.
func RoutedNamespace(vm *models.MicroVM) (string, error) {
	namespace, routed, other := "", 0, 0

	for i := range vm.Spec.NetworkInterfaces {
		iface := &vm.Spec.NetworkInterfaces[i]
		if !IsRouted(iface) {
			other++

			continue
		}

		routed++

		status, ok := vm.Status.NetworkInterfaces[iface.GuestDeviceName]
		if !ok || status.Namespace == "" {
			return "", fmt.Errorf("%w: interface %s has no network namespace", ErrRoutedNamespace, iface.GuestDeviceName)
		}

		namespace = status.Namespace
	}

	switch {
	case routed > 1:
		return "", fmt.Errorf("%w: it has %d routed interfaces", ErrRoutedNamespace, routed)
	case routed > 0 && other > 0:
		return "", fmt.Errorf("%w: it also has interfaces that are not routed", ErrRoutedNamespace)
	}

	return namespace, nil
}
