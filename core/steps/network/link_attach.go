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

// NewLinkAttach returns the step that attaches an interface to its network.
// callerNetworkConfig is true when flintlockd does not write the network-config of the guest.
func NewLinkAttach(vmid *models.VMID,
	iface *models.NetworkInterface,
	status *models.NetworkInterfaceStatus,
	callerNetworkConfig bool,
	svc ports.LinkService,
) planner.Procedure {
	return &linkAttach{vmid: vmid, iface: iface, status: status, callerNetworkConfig: callerNetworkConfig, svc: svc}
}

type linkAttach struct {
	vmid                *models.VMID
	iface               *models.NetworkInterface
	status              *models.NetworkInterfaceStatus
	callerNetworkConfig bool

	svc ports.LinkService
}

// Name is the name of the procedure/operation.
func (s *linkAttach) Name() string {
	return "network_link_attach"
}

// ShouldDo is true while the service does not hold the link of the interface: before it is
// built, and after a restart of flintlockd, when Attach adopts the pinned link (ADR 1439).
func (s *linkAttach) ShouldDo(ctx context.Context) (bool, error) {
	if s.status == nil || s.status.HostDeviceName == "" {
		return true, nil
	}

	return !s.svc.Holds(ctx, s.status.HostDeviceName), nil
}

// Do attaches the interface and records the link in its status.
func (s *linkAttach) Do(ctx context.Context) ([]planner.Procedure, error) {
	network, linked := s.iface.LinkNetwork()

	logger := log.GetLogger(ctx).WithFields(logrus.Fields{
		"step":    s.Name(),
		"iface":   s.iface.GuestDeviceName,
		"network": network,
	})
	logger.Debug("running step to attach a network")

	if s.iface.GuestDeviceName == "" {
		return nil, errors.ErrGuestDeviceNameRequired
	}

	if s.status == nil {
		return nil, errors.ErrMissingStatusInfo
	}

	if !linked {
		return nil, fmt.Errorf("%w: %s", errNotLinked, s.iface.GuestDeviceName)
	}

	// A link that is built again keeps the MAC of the first, which the network-config of
	// the guest matches: cloud-init applies it on the first boot of the instance only.
	input := ports.LinkAttachInput{
		VMID: *s.vmid, Network: network, MAC: s.iface.GuestMAC,
		Shared: s.iface.SharedAddresses, Routed: s.iface.RoutedPrefixes, Policy: s.iface.Egress,
		RateLimit:           s.iface.RateLimit,
		PortForwards:        s.iface.PortForwards,
		LearnPrefixes:       s.iface.LearnPrefixes,
		CallerNetworkConfig: s.callerNetworkConfig,
	}

	// What the guest saw of its link stays for its life.
	if s.status.HostDeviceName != "" {
		input.Recorded = true
		input.Gateway, input.MTU, input.Egress = s.status.Gateway, s.status.RouteMTU, s.status.Egress
		input.Masquerade = s.status.Masquerade
		input.Address6, input.RepliesOnly = s.status.Address6, s.status.RepliesOnly
		input.Nameservers = s.status.Nameservers
	}
	if input.MAC == "" {
		input.MAC = s.status.MACAddress
	}

	// An address that the network allocated stays for the life of the microVM. The service
	// takes it as the guest's address and allocates nothing, so it stays recorded here.
	allocated := ""
	if s.iface.StaticAddress == nil && s.status.Address != "" {
		allocated = s.status.Address
		input.Address = models.IPAddressCIDR(allocated)
	}

	if s.iface.StaticAddress != nil {
		input.Address = s.iface.StaticAddress.Address
		if !input.Recorded {
			input.Nameservers = s.iface.StaticAddress.Nameservers
		}

		if s.iface.StaticAddress.Gateway != nil {
			input.AddressGateway = string(*s.iface.StaticAddress.Gateway)
		}
	}

	attachment, err := s.svc.Attach(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("attaching interface %s to network %s: %w", s.iface.GuestDeviceName, network, err)
	}

	s.status.HostDeviceName = attachment.HostDeviceName
	s.status.Index = attachment.Index
	s.status.MACAddress = attachment.MAC
	s.status.Namespace = attachment.Namespace
	s.status.TapName = attachment.TapName
	s.status.RouteMTU = attachment.RouteMTU
	s.status.Gateway = attachment.Gateway
	s.status.Egress = attachment.Egress
	s.status.Nameservers = attachment.Nameservers
	s.status.Address = attachment.Address
	if s.status.Address == "" {
		s.status.Address = allocated
	}
	s.status.Masquerade = attachment.Masquerade
	s.status.Address6 = attachment.Address6
	s.status.RepliesOnly = attachment.RepliesOnly
	s.status.Bridged = attachment.Bridged
	s.status.Policy = s.iface.Egress.Clone()
	s.status.RateLimit = s.iface.RateLimit.Clone()

	return nil, nil
}

func (s *linkAttach) Verify(_ context.Context) error {
	return nil
}
