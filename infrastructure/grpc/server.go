package grpc

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"

	mvmv1 "github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/internal/version"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
)

// InfoConfig carries the runtime facts ServerInfo needs beyond what's
// already available as internal/version package vars: when the server
// started, and whether/where the guest-agent exec and ssh-proxy services
// are registered.
type InfoConfig struct {
	StartTime       time.Time
	ExecEnabled     bool
	SSHProxyEnabled bool
	// GRPCAPIEndpoint is the listen address shared by the exec and ssh-proxy
	// services, when enabled.
	GRPCAPIEndpoint string
}

// NewServer creates a new server instance.
func NewServer(
	commandUC ports.MicroVMCommandUseCases,
	queryUC ports.MicroVMQueryUseCases,
	info InfoConfig,
) ports.MicroVMGRPCService {
	return &server{
		commandUC: commandUC,
		queryUC:   queryUC,
		info:      info,
	}
}

type server struct {
	commandUC ports.MicroVMCommandUseCases
	queryUC   ports.MicroVMQueryUseCases
	info      InfoConfig
}

func (s *server) CreateMicroVM(
	ctx context.Context,
	req *mvmv1.CreateMicroVMRequest,
) (*mvmv1.CreateMicroVMResponse, error) {
	logger := log.GetLogger(ctx)
	logger.Trace("converting request to model")

	if req == nil || req.Microvm == nil {
		logger.Error("invalid create microvm request: MicroVMSpec required")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid create microvm request: MicroVMSpec required")
	}

	sanitizeMicroVMImageReferences(logger, req.Microvm)
	modelSpec, err := convertMicroVMToModel(req.Microvm)
	if err != nil {
		return nil, fmt.Errorf("converting request: %w", err)
	}

	logger.Infof("creating microvm %s", modelSpec.ID)

	createdModel, err := s.commandUC.CreateMicroVM(ctx, modelSpec)
	if err != nil {
		logger.Errorf("failed to create microvm: %s", err)

		return nil, fmt.Errorf("creating microvm: %w", err)
	}

	resp := &mvmv1.CreateMicroVMResponse{
		Microvm: &types.MicroVM{
			Version: int32(createdModel.Version),
			Spec:    convertModelToMicroVMSpec(createdModel),
			Status:  convertModelToMicroVMStatus(createdModel),
		},
	}

	return resp, nil
}

func (s *server) DeleteMicroVM(ctx context.Context, req *mvmv1.DeleteMicroVMRequest) (*emptypb.Empty, error) {
	logger := log.GetLogger(ctx)

	if req == nil || req.Uid == "" {
		logger.Error("invalid delete microvm request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}

	logger.Infof("deleting microvm %s", req.Uid)

	if err := s.commandUC.DeleteMicroVM(ctx, req.Uid); err != nil {
		logger.Errorf("failed to delete microvm: %s", err)

		return nil, fmt.Errorf("deleting microvm: %w", err)
	}

	return &emptypb.Empty{}, nil
}

func (s *server) GetMicroVM(ctx context.Context, req *mvmv1.GetMicroVMRequest) (*mvmv1.GetMicroVMResponse, error) {
	logger := log.GetLogger(ctx)

	if req == nil || req.Uid == "" {
		logger.Error("invalid get microvm request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}

	logger.Infof("getting microvm %s", req.Uid)

	foundMicrovm, err := s.queryUC.GetMicroVM(ctx, req.Uid)
	if err != nil {
		logger.Errorf("failed to get microvm: %s", err)

		return nil, fmt.Errorf("getting microvm: %w", err)
	}

	logger.Trace("converting model to response")

	resp := &mvmv1.GetMicroVMResponse{
		Microvm: &types.MicroVM{
			Version: int32(foundMicrovm.Version),
			Spec:    convertModelToMicroVMSpec(foundMicrovm),
			Status:  convertModelToMicroVMStatus(foundMicrovm),
		},
	}

	return resp, nil
}

func (s *server) ListMicroVMs(ctx context.Context,
	req *mvmv1.ListMicroVMsRequest,
) (*mvmv1.ListMicroVMsResponse, error) {
	logger := log.GetLogger(ctx)

	if req == nil {
		logger.Error("invalid get microvm request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}

	logger.Infof("getting all microvms in %s", req.Namespace)

	query := models.ListMicroVMQuery{"namespace": req.Namespace}

	if req.Name != nil {
		query["name"] = *req.Name
	}

	foundMicrovms, err := s.queryUC.GetAllMicroVM(ctx, query)
	if err != nil {
		logger.Errorf("failed to getting all microvm: %s", err)

		return nil, fmt.Errorf("getting all microvms: %w", err)
	}

	logger.Trace("converting model to response")

	resp := &mvmv1.ListMicroVMsResponse{
		Microvm: []*types.MicroVM{},
	}

	for _, mvm := range foundMicrovms {
		converted := &types.MicroVM{
			Version: int32(mvm.Version),
			Spec:    convertModelToMicroVMSpec(mvm),
			Status:  convertModelToMicroVMStatus(mvm),
		}
		resp.Microvm = append(resp.Microvm, converted)
	}

	return resp, nil
}

func (s *server) ListMicroVMsStream(
	req *mvmv1.ListMicroVMsRequest,
	streamServer mvmv1.MicroVM_ListMicroVMsStreamServer,
) error {
	ctx := streamServer.Context()
	logger := log.GetLogger(ctx)

	if req == nil || req.Namespace == "" {
		logger.Error("invalid get microvm request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return status.Error(codes.InvalidArgument, "invalid request")
	}

	logger.Infof("getting all microvms in %s", req.Namespace)

	foundMicrovms, err := s.queryUC.GetAllMicroVM(
		ctx,
		models.ListMicroVMQuery{"namespace": req.Namespace},
	)
	if err != nil {
		logger.Errorf("failed to getting all microvm: %s", err)

		return fmt.Errorf("getting all microvms: %w", err)
	}

	logger.Info("streaming found microvm results")

	for _, mvm := range foundMicrovms {
		resp := &mvmv1.ListMessage{
			Microvm: &types.MicroVM{
				Version: int32(mvm.Version),
				Spec:    convertModelToMicroVMSpec(mvm),
				Status:  convertModelToMicroVMStatus(mvm),
			},
		}

		if err := streamServer.Send(resp); err != nil {
			logger.Errorf("failed to stream response to client: %s", err)

			return fmt.Errorf("streaming response to client: %w", err)
		}
	}

	return nil
}

func (s *server) ServerInfo(ctx context.Context, _ *emptypb.Empty) (*mvmv1.ServerInfoResponse, error) {
	// StartTime may be unset (e.g. a server constructed directly rather than
	// via the usual wiring) or, in principle, in the future; guard against
	// both so we never report a bogus multi-decade or negative uptime.
	var uptime time.Duration
	if !s.info.StartTime.IsZero() {
		if elapsed := time.Since(s.info.StartTime); elapsed > 0 {
			uptime = elapsed
		}
	}

	resp := &mvmv1.ServerInfoResponse{
		Version: &mvmv1.VersionInfo{
			Version:    version.Version,
			BuildDate:  version.BuildDate,
			CommitHash: version.CommitHash,
		},
		Uptime:   durationpb.New(uptime),
		Exec:     &mvmv1.GuestAgentServiceInfo{Enabled: s.info.ExecEnabled},
		SshProxy: &mvmv1.GuestAgentServiceInfo{Enabled: s.info.SSHProxyEnabled},
		Networks: convertHostNetworks(s.queryUC.HostNetworks(ctx)),
	}

	if s.info.ExecEnabled {
		resp.Exec.Address = s.info.GRPCAPIEndpoint
	}

	if s.info.SSHProxyEnabled {
		resp.SshProxy.Address = s.info.GRPCAPIEndpoint
	}

	return resp, nil
}

func (s *server) UpdateNetworkPolicy(
	ctx context.Context, req *mvmv1.UpdateNetworkPolicyRequest,
) (*mvmv1.UpdateNetworkPolicyResponse, error) {
	logger := log.GetLogger(ctx)

	if req == nil || req.Uid == "" || req.DeviceId == "" {
		logger.Error("invalid update network policy request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}

	// The caller goes with the logger of the request, so that the log of the change names it.
	logger = logger.WithField("caller", callerOf(ctx))
	ctx = log.WithLogger(ctx, logger)

	logger.Infof("updating the network policy of interface %s of microvm %s", req.DeviceId, req.Uid)

	updated, err := s.commandUC.UpdateNetworkPolicy(ctx, req.Uid, req.DeviceId, models.NetworkPolicyUpdate{
		SetEgress: req.Egress != nil, Egress: convertEgressPolicyToModel(req.Egress),
		SetRateLimit: req.RateLimit != nil, RateLimit: convertRateLimitToModel(req.RateLimit),
	})
	if err != nil {
		logger.Errorf("failed to update the network policy: %s", err)

		return nil, fmt.Errorf("updating the network policy: %w", err)
	}

	return &mvmv1.UpdateNetworkPolicyResponse{
		Microvm: &types.MicroVM{
			Version: int32(updated.Version),
			Spec:    convertModelToMicroVMSpec(updated),
			Status:  convertModelToMicroVMStatus(updated),
		},
	}, nil
}

func (s *server) GetNetworkState(
	ctx context.Context, req *mvmv1.GetNetworkStateRequest,
) (*mvmv1.GetNetworkStateResponse, error) {
	logger := log.GetLogger(ctx)

	if req == nil || req.Uid == "" {
		logger.Error("invalid get network state request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}

	states, err := s.queryUC.GetNetworkState(ctx, req.Uid)
	if err != nil {
		logger.Errorf("failed to get the network state: %s", err)

		return nil, fmt.Errorf("getting the network state: %w", err)
	}

	resp := &mvmv1.GetNetworkStateResponse{}
	for _, state := range states {
		resp.Interfaces = append(resp.Interfaces, convertInterfaceNetworkState(state))
	}

	return resp, nil
}

func (s *server) WatchNetworkEvents(
	req *mvmv1.WatchNetworkEventsRequest, stream mvmv1.MicroVM_WatchNetworkEventsServer,
) error {
	ctx := stream.Context()
	logger := log.GetLogger(ctx)

	if req == nil || req.Uid == "" {
		logger.Error("invalid watch network events request")

		//nolint:wrapcheck // don't wrap grpc errors when using the status package
		return status.Error(codes.InvalidArgument, "invalid request")
	}

	logger.Infof("watching the network events of microvm %s", req.Uid)

	err := s.queryUC.WatchNetworkEvents(ctx, req.Uid, func(event ports.InterfaceNetworkEvent) error {
		return stream.Send(&mvmv1.NetworkEvent{
			DeviceId:     event.DeviceID,
			TimeUnixNano: event.Event.Time.UnixNano(),
			Reason:       event.Event.Reason,
			Direction:    event.Event.Direction,
			Protocol:     event.Event.Protocol,
			Source:       event.Event.Source,
			Destination:  event.Event.Destination,
		})
	})
	if err != nil {
		return fmt.Errorf("watching the network events: %w", err)
	}

	return nil
}

func convertInterfaceNetworkState(state ports.InterfaceNetworkState) *mvmv1.InterfaceNetworkState {
	converted := &mvmv1.InterfaceNetworkState{
		DeviceId:     state.DeviceID,
		Network:      state.Network,
		Counters:     state.State.Counters,
		FlowCapacity: uint32(state.State.FlowCapacity),
		NatEntries:   uint32(state.State.NATEntries),
		NatCapacity:  uint32(state.State.NATCapacity),

		LearnedAddresses: state.State.LearnedSources,
	}

	for _, conn := range state.State.Connections {
		kind := mvmv1.Connection_INBOUND
		if conn.Masquerade {
			kind = mvmv1.Connection_MASQUERADE
		}

		converted.Connections = append(converted.Connections, &mvmv1.Connection{
			Kind: kind, Protocol: conn.Protocol, Guest: conn.Guest, Peer: conn.Peer,
			NatPort: uint32(conn.NATPort), IdleMs: conn.Idle.Milliseconds(),
		})
	}

	return converted
}

// callerOf describes the caller of a request for a log: its address, and the subject of its
// client certificate when it authenticated with one.
func callerOf(ctx context.Context) string {
	caller, ok := peer.FromContext(ctx)
	if !ok || caller.Addr == nil {
		return "unknown"
	}

	text := caller.Addr.String()

	if info, ok := caller.AuthInfo.(credentials.TLSInfo); ok && len(info.State.VerifiedChains) > 0 &&
		len(info.State.VerifiedChains[0]) > 0 {
		text += " " + info.State.VerifiedChains[0][0].Subject.String()
	}

	return text
}
