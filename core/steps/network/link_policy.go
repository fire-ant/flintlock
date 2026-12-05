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

// NewLinkPolicy returns the step that puts the egress policy and the rate limit of the spec
// of an interface in place on its link, after UpdateNetworkPolicy changed them.
func NewLinkPolicy(vmid *models.VMID,
	iface *models.NetworkInterface,
	status *models.NetworkInterfaceStatus,
	svc ports.LinkService,
) planner.Procedure {
	return &linkPolicy{vmid: vmid, iface: iface, status: status, svc: svc}
}

type linkPolicy struct {
	vmid   *models.VMID
	iface  *models.NetworkInterface
	status *models.NetworkInterfaceStatus

	svc ports.LinkService
}

// Name is the name of the procedure/operation.
func (s *linkPolicy) Name() string {
	return "network_link_policy"
}

// ShouldDo is true when the link has another policy than the spec. The link of an interface
// that is not attached yet gets the policy of the spec when it is attached.
func (s *linkPolicy) ShouldDo(_ context.Context) (bool, error) {
	if s.status == nil || s.status.HostDeviceName == "" {
		return false, nil
	}

	return !s.status.Policy.Equal(s.iface.Egress) || !s.status.RateLimit.Equal(s.iface.RateLimit), nil
}

// Do puts the policy in place and records it.
func (s *linkPolicy) Do(ctx context.Context) ([]planner.Procedure, error) {
	network, linked := s.iface.LinkNetwork()

	logger := log.GetLogger(ctx).WithFields(logrus.Fields{
		"step":    s.Name(),
		"iface":   s.iface.GuestDeviceName,
		"network": network,
	})
	logger.Debug("running step to update the egress policy of a network")

	if s.status == nil {
		return nil, errors.ErrMissingStatusInfo
	}

	if !linked {
		return nil, fmt.Errorf("%w: %s", errNotLinked, s.iface.GuestDeviceName)
	}

	// An attach of this plan, which adopted the link, may have put them in place.
	if !s.status.Policy.Equal(s.iface.Egress) {
		text, err := s.svc.UpdateEgress(ctx, ports.LinkPolicyInput{
			VMID: *s.vmid, Network: network, HostDeviceName: s.status.HostDeviceName, Policy: s.iface.Egress,
		})
		if err != nil {
			return nil, fmt.Errorf("updating the egress policy of interface %s: %w", s.iface.GuestDeviceName, err)
		}

		logger.Infof("put the egress policy %s in place on link %s", s.iface.Egress.Summary(), s.status.HostDeviceName)

		s.status.Egress = text
		s.status.Policy = s.iface.Egress.Clone()
	}

	if !s.status.RateLimit.Equal(s.iface.RateLimit) {
		err := s.svc.UpdateLimits(ctx, ports.LinkLimitsInput{
			VMID: *s.vmid, HostDeviceName: s.status.HostDeviceName, RateLimit: s.iface.RateLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("updating the rate limit of interface %s: %w", s.iface.GuestDeviceName, err)
		}

		logger.Infof("put the rate limit %s in place on link %s", s.iface.RateLimit.Summary(), s.status.HostDeviceName)

		s.status.RateLimit = s.iface.RateLimit.Clone()
	}

	return nil, nil
}

func (s *linkPolicy) Verify(_ context.Context) error {
	return nil
}
