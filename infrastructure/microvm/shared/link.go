package shared

import (
	"errors"
	"fmt"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

// ErrLinkNamespace is returned for a microvm whose interfaces cannot boot in the network
// namespace of a link.
var ErrLinkNamespace = errors.New("a microvm on a network needs one interface on a network and no other")

// IsLinked reports whether an interface is on a network.
func IsLinked(iface *models.NetworkInterface) bool {
	_, linked := iface.LinkNetwork()

	return linked
}

// LinkNamespace returns the network namespace that a microvm with an interface on a network boots
// in, or "" for a microvm on none. The namespace holds the link of one interface, and the
// taps of other interfaces are in the namespace of the host, so a microvm with an interface on
// a network has no other.
func LinkNamespace(vm *models.MicroVM) (string, error) {
	namespace, linked, other := "", 0, 0

	for i := range vm.Spec.NetworkInterfaces {
		iface := &vm.Spec.NetworkInterfaces[i]
		if !IsLinked(iface) {
			other++

			continue
		}

		linked++

		status, ok := vm.Status.NetworkInterfaces[iface.GuestDeviceName]
		if !ok || status.Namespace == "" {
			return "", fmt.Errorf("%w: interface %s has no network namespace", ErrLinkNamespace, iface.GuestDeviceName)
		}

		namespace = status.Namespace
	}

	switch {
	case linked > 1:
		return "", fmt.Errorf("%w: it has %d interfaces on a network", ErrLinkNamespace, linked)
	case linked > 0 && other > 0:
		return "", fmt.Errorf("%w: it also has interfaces that are not on a network", ErrLinkNamespace)
	}

	return namespace, nil
}
