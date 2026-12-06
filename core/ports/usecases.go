package ports

import (
	"context"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

// MicroVMCommandUseCases is the interface for uses cases that are actions (a.k.a commands) against a microvm.
type MicroVMCommandUseCases interface {
	// CreateMicroVM is a use case for creating a microvm.
	CreateMicroVM(ctx context.Context, mvm *models.MicroVM) (*models.MicroVM, error)
	// DeleteMicroVM is a use case for deleting a microvm.
	DeleteMicroVM(ctx context.Context, vmid string) error
	// UpdateNetworkPolicy is a use case for changing the egress policy or the rate limit of
	// an interface of a microvm on a network while it runs.
	UpdateNetworkPolicy(
		ctx context.Context, uid, deviceID string, update models.NetworkPolicyUpdate,
	) (*models.MicroVM, error)
}

// MicroVMQueryUseCases is the interface for uses cases that are queries for microvms.
type MicroVMQueryUseCases interface {
	// GetMicroVM is a use case for getting details of a specific microvm.
	GetMicroVM(ctx context.Context, vmid string) (*models.MicroVM, error)
	// GetAllMicroVM is a use case for getting details of all microvms in a given namespace.
	GetAllMicroVM(ctx context.Context, query models.ListMicroVMQuery) ([]*models.MicroVM, error)
	// GetNetworkState is a use case for reading what the links of the interfaces of a
	// microvm on networks keep of their traffic.
	GetNetworkState(ctx context.Context, uid string) ([]InterfaceNetworkState, error)
	// WatchNetworkEvents is a use case for following the drops of the links of the
	// interfaces of a microvm on networks, until ctx is done or send fails.
	WatchNetworkEvents(ctx context.Context, uid string, send func(InterfaceNetworkEvent) error) error
	// HostNetworks is a use case for listing the networks of the host, which interfaces may
	// name.
	HostNetworks(ctx context.Context) []models.HostNetwork
}

// InterfaceNetworkState is what the link of an interface on a network keeps of its traffic.
type InterfaceNetworkState struct {
	DeviceID string
	Network  string
	State    LinkState
}

// InterfaceNetworkEvent is a drop of the link of an interface on a network.
type InterfaceNetworkEvent struct {
	DeviceID string
	Event    LinkEvent
}

// ReconcileMicroVMsUseCase is the interface for use cases that are related to reconciling microvms.
type ReconcileMicroVMsUseCase interface {
	// ReconcileMicroVM is a use case for reconciling a specific microvm.
	ReconcileMicroVM(ctx context.Context, vmid models.VMID) error
}
