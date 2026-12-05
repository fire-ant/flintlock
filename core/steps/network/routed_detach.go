package network

import (
	"context"
	stderrors "errors"
	"fmt"

	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/core/errors"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
	"github.com/liquidmetal-dev/flintlock/pkg/planner"
)

var errNotRouted = stderrors.New("the interface is not on a routed network")

// NewRoutedDetach returns the step that removes the routed link of an interface and the
// network namespace of its microVM. It runs after the VMM has stopped.
func NewRoutedDetach(vmid *models.VMID,
	status *models.NetworkInterfaceStatus,
	svc ports.RoutedNetworkService,
) planner.Procedure {
	return &routedDetach{vmid: vmid, status: status, svc: svc}
}

type routedDetach struct {
	vmid   *models.VMID
	status *models.NetworkInterfaceStatus

	svc ports.RoutedNetworkService
}

// Name is the name of the procedure/operation.
func (s *routedDetach) Name() string {
	return "network_routed_detach"
}

func (s *routedDetach) input() ports.RoutedDetachInput {
	return ports.RoutedDetachInput{
		VMID: *s.vmid, HostDeviceName: s.status.HostDeviceName, Namespace: s.status.Namespace,
	}
}

// ShouldDo is true while the link or the network namespace is on the host.
func (s *routedDetach) ShouldDo(ctx context.Context) (bool, error) {
	if s.status == nil || (s.status.HostDeviceName == "" && s.status.Namespace == "") {
		return false, nil
	}

	exists, err := s.svc.Exists(ctx, s.input())
	if err != nil {
		return false, fmt.Errorf("checking if routed link %s exists: %w", s.status.HostDeviceName, err)
	}

	return exists, nil
}

// Do removes the link and the namespace.
func (s *routedDetach) Do(ctx context.Context) ([]planner.Procedure, error) {
	if s.status == nil {
		return nil, errors.ErrMissingStatusInfo
	}

	logger := log.GetLogger(ctx).WithFields(logrus.Fields{
		"step":  s.Name(),
		"iface": s.status.HostDeviceName,
		"vm":    s.vmid.String(),
	})
	logger.Debug("running step to detach a routed network")

	if err := s.svc.Detach(ctx, s.input()); err != nil {
		return nil, fmt.Errorf("detaching routed link %s: %w", s.status.HostDeviceName, err)
	}

	return nil, nil
}

func (s *routedDetach) Verify(_ context.Context) error {
	return nil
}
