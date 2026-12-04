package network

import (
	"context"
	"fmt"

	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/core/errors"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
	"github.com/liquidmetal-dev/flintlock/pkg/planner"
)

// NewRoutedAttach returns the step that attaches an interface to its routed network.
func NewRoutedAttach(vmid *models.VMID,
	iface *models.NetworkInterface,
	status *models.NetworkInterfaceStatus,
	svc ports.RoutedNetworkService,
) planner.Procedure {
	return &routedAttach{vmid: vmid, iface: iface, status: status, svc: svc}
}

type routedAttach struct {
	vmid   *models.VMID
	iface  *models.NetworkInterface
	status *models.NetworkInterfaceStatus

	svc ports.RoutedNetworkService
}

// Name is the name of the procedure/operation.
func (s *routedAttach) Name() string {
	return "network_routed_attach"
}

// ShouldDo is true while the link of the interface is not on the host. A link whose devices
// remain after a restart of flintlockd is left as it is: it drops the traffic of the microVM
// until it is adopted (ADR 1439).
func (s *routedAttach) ShouldDo(ctx context.Context) (bool, error) {
	if s.status == nil || s.status.HostDeviceName == "" {
		return true, nil
	}

	exists, err := s.svc.Exists(ctx, ports.RoutedDetachInput{HostDeviceName: s.status.HostDeviceName})
	if err != nil {
		return false, fmt.Errorf("checking if routed link %s exists: %w", s.status.HostDeviceName, err)
	}

	return !exists, nil
}

// Do attaches the interface and records the link in its status.
func (s *routedAttach) Do(ctx context.Context) ([]planner.Procedure, error) {
	network, routed := s.iface.RoutedNetwork()

	logger := log.GetLogger(ctx).WithFields(logrus.Fields{
		"step":    s.Name(),
		"iface":   s.iface.GuestDeviceName,
		"network": network,
	})
	logger.Debug("running step to attach a routed network")

	if s.iface.GuestDeviceName == "" {
		return nil, errors.ErrGuestDeviceNameRequired
	}

	if s.status == nil {
		return nil, errors.ErrMissingStatusInfo
	}

	if !routed {
		return nil, fmt.Errorf("%w: %s", errNotRouted, s.iface.GuestDeviceName)
	}

	// A link that is built again keeps the MAC of the first, which the network-config of
	// the guest matches: cloud-init applies it on the first boot of the instance only.
	input := ports.RoutedAttachInput{VMID: *s.vmid, Network: network, MAC: s.iface.GuestMAC}
	if input.MAC == "" {
		input.MAC = s.status.MACAddress
	}
	if s.iface.StaticAddress != nil {
		input.Address = s.iface.StaticAddress.Address
	}

	attachment, err := s.svc.Attach(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("attaching interface %s to routed network %s: %w", s.iface.GuestDeviceName, network, err)
	}

	s.status.HostDeviceName = attachment.HostDeviceName
	s.status.Index = attachment.Index
	s.status.MACAddress = attachment.MAC
	s.status.Namespace = attachment.Namespace
	s.status.TapName = attachment.TapName
	s.status.RouteMTU = attachment.RouteMTU

	return nil, nil
}

func (s *routedAttach) Verify(_ context.Context) error {
	return nil
}
