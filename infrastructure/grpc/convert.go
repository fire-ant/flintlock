package grpc

import (
	"fmt"

	mvmv1 "github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/client/cloudinit/instance"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/pkg/defaults"
	"github.com/liquidmetal-dev/flintlock/pkg/ptr"
)

func convertMicroVMToModel(spec *types.MicroVMSpec) (*models.MicroVM, error) {
	uid := ""

	if spec.Uid != nil {
		uid = *spec.Uid
	}

	if spec.Kernel == nil {
		// Add the kernel to the spec if it's missing so that we can correctly progress to the validate step
		spec.Kernel = &types.Kernel{}
	}

	vmid, err := models.NewVMID(spec.Id, spec.Namespace, uid)
	if err != nil {
		return nil, fmt.Errorf("creating vmid from spec: %w", err)
	}

	convertedModel := &models.MicroVM{
		ID: *vmid,
		// Labels
		Spec: models.MicroVMSpec{
			Kernel: models.Kernel{
				Image:            models.ContainerImage(spec.Kernel.Image),
				CmdLine:          spec.Kernel.Cmdline,
				AddNetworkConfig: spec.Kernel.AddNetworkConfig,
			},
			VCPU:            int64(spec.Vcpu),
			MemoryInMb:      int64(spec.MemoryInMb),
			Metadata:        instance.New(),
			AllowGuestAgent: spec.AllowGuestAgent,
		},
	}

	if convertedModel.Spec.VCPU == 0 {
		convertedModel.Spec.VCPU = defaults.VCPU
	}

	if convertedModel.Spec.MemoryInMb == 0 {
		convertedModel.Spec.MemoryInMb = defaults.MemoryInMb
	}

	if spec.Kernel.Filename != nil {
		convertedModel.Spec.Kernel.Filename = *spec.Kernel.Filename
	}

	if spec.Initrd != nil {
		convertedModel.Spec.Initrd = &models.Initrd{
			Image: models.ContainerImage(spec.Initrd.Image),
		}
		if spec.Initrd.Filename != nil {
			convertedModel.Spec.Initrd.Filename = *spec.Initrd.Filename
		}
	}

	if spec.RootVolume != nil {
		convertedModel.Spec.RootVolume = *convertVolumeToModel(spec.RootVolume)
	}

	for _, volume := range spec.AdditionalVolumes {
		convertedVolume := convertVolumeToModel(volume)
		convertedModel.Spec.AdditionalVolumes = append(convertedModel.Spec.AdditionalVolumes, *convertedVolume)
	}

	for _, netInt := range spec.Interfaces {
		convertedNetInt := convertNetworkInterfaceToModel(netInt)
		convertedModel.Spec.NetworkInterfaces = append(convertedModel.Spec.NetworkInterfaces, *convertedNetInt)
	}

	convertedModel.Spec.Metadata = map[string]string{}
	for metadataKey, metadataValue := range spec.Metadata {
		convertedModel.Spec.Metadata[metadataKey] = metadataValue
	}

	if spec.Provider != nil {
		convertedModel.Spec.Provider = *spec.Provider
	}

	if spec.CpuConfig != nil {
		convertedModel.Spec.CPUConfig = &models.CPUConfig{
			FeaturesToEnable:         spec.CpuConfig.FeaturesToEnable,
			KVMCapabilitiesToDisable: spec.CpuConfig.KvmCapabilitiesToDisable,
		}
	}

	if spec.Balloon != nil {
		convertedModel.Spec.Balloon = &models.Balloon{
			FreePageReporting: spec.Balloon.FreePageReporting,
		}
	}

	return convertedModel, nil
}

func convertNetworkInterfaceToModel(netInt *types.NetworkInterface) *models.NetworkInterface {
	converted := &models.NetworkInterface{
		GuestDeviceName:       netInt.DeviceId,
		AllowMetadataRequests: false,
	}

	if netInt.GuestMac != nil {
		converted.GuestMAC = *netInt.GuestMac
	}

	if netInt.Address != nil {
		converted.StaticAddress = &models.StaticAddress{
			Address:     models.IPAddressCIDR(netInt.Address.Address),
			Nameservers: []string{},
		}
		if netInt.Address.Gateway != nil {
			converted.StaticAddress.Gateway = (*models.IPAddressCIDR)(netInt.Address.Gateway)
		}

		converted.StaticAddress.Nameservers = append(converted.StaticAddress.Nameservers, netInt.Address.Nameservers...)
	}
	if netInt.Overrides != nil && netInt.Overrides.BridgeName != nil {
		converted.BridgeName = *netInt.Overrides.BridgeName
	}

	converted.Network = netInt.GetNetwork()
	converted.Group = netInt.GetGroup()
	converted.SharedAddresses = append([]string(nil), netInt.SharedAddresses...)
	converted.RoutedPrefixes = append([]string(nil), netInt.RoutedPrefixes...)
	converted.Egress = convertEgressPolicyToModel(netInt.Egress)
	converted.RateLimit = convertRateLimitToModel(netInt.RateLimit)

	converted.LearnPrefixes = append([]string(nil), netInt.LearnPrefixes...)

	for _, forward := range netInt.PortForwards {
		protocol := models.ProtocolTCP
		if forward.GetProtocol() == types.PortRange_UDP {
			protocol = models.ProtocolUDP
		}

		converted.PortForwards = append(converted.PortForwards, models.PortForward{
			Protocol: protocol, Port: clampPort(forward.GetPort()), GuestPort: clampPort(forward.GetGuestPort()),
		})
	}

	switch netInt.Type {
	case types.NetworkInterface_MACVTAP:
		converted.Type = models.IfaceTypeMacvtap
	case types.NetworkInterface_TAP:
		converted.Type = models.IfaceTypeTap
	}

	return converted
}

func convertVolumeToModel(volume *types.Volume) *models.Volume {
	convertedVol := &models.Volume{
		ID:         volume.Id,
		IsReadOnly: volume.IsReadOnly,
		Mode:       convertVolumeModeToModel(volume.Mode),
	}

	if volume.PartitionId != nil {
		convertedVol.PartitionID = *volume.PartitionId
	}

	if volume.SizeInMb != nil {
		convertedVol.Size = *volume.SizeInMb
	}
	if volume.Source != nil {
		if volume.Source.ContainerSource != nil {
			convertedVol.Source.Container = &models.ContainerVolumeSource{
				Image: models.ContainerImage(*volume.Source.ContainerSource),
			}
		}
		if volume.Source.VirtiofsSource != nil {
			convertedVol.Source.VirtioFS = &models.VirtioFSVolumeSource{
				Path: *volume.Source.VirtiofsSource,
			}
		}
	}

	if volume.MountPoint != nil {
		convertedVol.MountPoint = *volume.MountPoint
	}

	return convertedVol
}

// convertVolumeModeToModel maps the proto volume mode to the model. FULL is the
// proto default, so a request from a client that predates the field is full.
func convertVolumeModeToModel(mode types.VolumeMode) models.VolumeMode {
	if mode == types.VolumeMode_OVERLAY {
		return models.VolumeModeOverlay
	}

	return models.VolumeModeFull
}

func convertModelToVolumeMode(mode models.VolumeMode) types.VolumeMode {
	if mode == models.VolumeModeOverlay {
		return types.VolumeMode_OVERLAY
	}

	return types.VolumeMode_FULL
}

func convertModelToMicroVMSpec(mvm *models.MicroVM) *types.MicroVMSpec {
	converted := &types.MicroVMSpec{
		Id:        mvm.ID.Name(),
		Namespace: mvm.ID.Namespace(),
		Uid:       ptr.String(mvm.ID.UID()),
		// Labels: ,
		Vcpu:            int32(mvm.Spec.VCPU),
		MemoryInMb:      int32(mvm.Spec.MemoryInMb),
		AllowGuestAgent: mvm.Spec.AllowGuestAgent,
		Kernel: &types.Kernel{
			Image:            string(mvm.Spec.Kernel.Image),
			Cmdline:          mvm.Spec.Kernel.CmdLine,
			Filename:         &mvm.Spec.Kernel.Filename,
			AddNetworkConfig: mvm.Spec.Kernel.AddNetworkConfig,
		},
	}

	if mvm.Spec.Initrd != nil {
		converted.Initrd = &types.Initrd{
			Image:    (string)(mvm.Spec.Initrd.Image),
			Filename: &mvm.Spec.Initrd.Filename,
		}
	}

	for i := range mvm.Spec.NetworkInterfaces {
		convertedNetInt := convertModelToNetworkInterface(&mvm.Spec.NetworkInterfaces[i])
		converted.Interfaces = append(converted.Interfaces, convertedNetInt)
	}

	if (models.Volume{}) != mvm.Spec.RootVolume {
		converted.RootVolume = convertModelToVolumne(&mvm.Spec.RootVolume)
	}

	for i := range mvm.Spec.AdditionalVolumes {
		convertedVol := convertModelToVolumne(&mvm.Spec.AdditionalVolumes[i])
		converted.AdditionalVolumes = append(converted.AdditionalVolumes, convertedVol)
	}

	converted.Metadata = map[string]string{}

	for metadataKey, metadataValue := range mvm.Spec.Metadata {
		converted.Metadata[metadataKey] = metadataValue
	}

	if mvm.Spec.CPUConfig != nil {
		converted.CpuConfig = &types.CPUConfig{
			FeaturesToEnable:         mvm.Spec.CPUConfig.FeaturesToEnable,
			KvmCapabilitiesToDisable: mvm.Spec.CPUConfig.KVMCapabilitiesToDisable,
		}
	}

	if mvm.Spec.Balloon != nil {
		converted.Balloon = &types.Balloon{
			FreePageReporting: mvm.Spec.Balloon.FreePageReporting,
		}
	}

	return converted
}

func convertModelToVolumne(modelVolume *models.Volume) *types.Volume {
	convertedVol := &types.Volume{
		Id:          modelVolume.ID,
		IsReadOnly:  modelVolume.IsReadOnly,
		PartitionId: &modelVolume.PartitionID,
		SizeInMb:    &modelVolume.Size,
		Mode:        convertModelToVolumeMode(modelVolume.Mode),
	}

	if modelVolume.MountPoint != "" {
		convertedVol.MountPoint = &modelVolume.MountPoint
	}

	volumeSource := &types.VolumeSource{}

	if modelVolume.Source.Container != nil {
		volumeSource.ContainerSource = (*string)(&modelVolume.Source.Container.Image)
	}
	if modelVolume.Source.VirtioFS != nil {
		volumeSource.VirtiofsSource = &modelVolume.Source.VirtioFS.Path
	}

	// Assign the populated VolumeSource to the converted Volume
	convertedVol.Source = volumeSource

	return convertedVol
}

func convertModelToNetworkInterface(modelNetInt *models.NetworkInterface) *types.NetworkInterface {
	converted := &types.NetworkInterface{
		GuestMac: &modelNetInt.GuestMAC,
		DeviceId: modelNetInt.GuestDeviceName,
		// HostDevice
	}

	switch modelNetInt.Type {
	case models.IfaceTypeMacvtap:
		converted.Type = types.NetworkInterface_MACVTAP
	case models.IfaceTypeTap:
		converted.Type = types.NetworkInterface_TAP
	case models.IfaceTypeUnsupported:
	}

	if modelNetInt.StaticAddress != nil {
		converted.Address = &types.StaticAddress{
			Address:     string(modelNetInt.StaticAddress.Address),
			Nameservers: []string{},
		}

		if modelNetInt.StaticAddress.Gateway != nil {
			converted.Address.Gateway = (*string)(modelNetInt.StaticAddress.Gateway)
		}

		converted.Address.Nameservers = append(converted.Address.Nameservers, modelNetInt.StaticAddress.Nameservers...)
	}

	if modelNetInt.Network != "" {
		converted.Network = &modelNetInt.Network
		converted.SharedAddresses = append([]string(nil), modelNetInt.SharedAddresses...)
		converted.RoutedPrefixes = append([]string(nil), modelNetInt.RoutedPrefixes...)
	}

	if modelNetInt.Group != "" {
		converted.Group = &modelNetInt.Group
	}

	converted.Egress = convertModelToEgressPolicy(modelNetInt.Egress)
	converted.RateLimit = convertModelToRateLimit(modelNetInt.RateLimit)

	converted.LearnPrefixes = append([]string(nil), modelNetInt.LearnPrefixes...)

	for _, forward := range modelNetInt.PortForwards {
		protocol := types.PortRange_TCP
		if forward.Protocol == models.ProtocolUDP {
			protocol = types.PortRange_UDP
		}

		converted.PortForwards = append(converted.PortForwards, &types.PortForward{
			Protocol: protocol, Port: uint32(forward.Port), GuestPort: uint32(forward.GuestPort),
		})
	}

	return converted
}

// convertRateLimitToModel converts a rate limit of the API; nil or zeros are none.
func convertRateLimitToModel(limit *types.RateLimit) *models.RateLimit {
	if limit == nil {
		return nil
	}

	return (&models.RateLimit{
		EgressBitsPerSecond:     limit.EgressBitsPerSecond,
		IngressBitsPerSecond:    limit.IngressBitsPerSecond,
		EgressPacketsPerSecond:  limit.EgressPacketsPerSecond,
		NewConnectionsPerSecond: limit.NewConnectionsPerSecond,
	}).Clone()
}

func convertModelToRateLimit(limit *models.RateLimit) *types.RateLimit {
	if limit.IsZero() {
		return nil
	}

	return &types.RateLimit{
		EgressBitsPerSecond:     limit.EgressBitsPerSecond,
		IngressBitsPerSecond:    limit.IngressBitsPerSecond,
		EgressPacketsPerSecond:  limit.EgressPacketsPerSecond,
		NewConnectionsPerSecond: limit.NewConnectionsPerSecond,
	}
}

// egressModes maps the modes of the API to those of the model; NETWORK is a nil policy.
var egressModes = map[types.EgressPolicy_Mode]string{
	types.EgressPolicy_NONE:     models.EgressNone,
	types.EgressPolicy_INTERNET: models.EgressInternet,
	types.EgressPolicy_ALLOW:    models.EgressAllow,
}

// convertEgressPolicyToModel converts a policy of the API. Nil and mode NETWORK are the
// policy of the network, nil. A mode that the API does not know stays unknown, for the
// validation to refuse.
func convertEgressPolicyToModel(policy *types.EgressPolicy) *models.EgressPolicy {
	if policy == nil || policy.Mode == types.EgressPolicy_NETWORK {
		return nil
	}

	mode, ok := egressModes[policy.Mode]
	if !ok {
		mode = policy.Mode.String()
	}

	converted := &models.EgressPolicy{Mode: mode, Deny: append([]string(nil), policy.Deny...)}

	for _, rule := range policy.Allow {
		allow := models.EgressRule{Prefix: rule.GetPrefix(), FQDN: rule.GetFqdn()}

		for _, ports := range rule.GetPorts() {
			protocol := models.ProtocolTCP
			if ports.GetProtocol() == types.PortRange_UDP {
				protocol = models.ProtocolUDP
			}

			last := ports.GetLast()
			if last == 0 {
				last = ports.GetFirst()
			}

			allow.Ports = append(allow.Ports, models.PortRange{
				Protocol: protocol, First: clampPort(ports.GetFirst()), Last: clampPort(last),
			})
		}

		converted.Allow = append(converted.Allow, allow)
	}

	return converted
}

// clampPort makes a port of the API, a uint32, a uint16; one too big becomes 0, which the
// validation refuses.
func clampPort(port uint32) uint16 {
	if port > 0xffff {
		return 0
	}

	return uint16(port)
}

func convertModelToEgressPolicy(policy *models.EgressPolicy) *types.EgressPolicy {
	if policy == nil {
		return nil
	}

	converted := &types.EgressPolicy{Deny: append([]string(nil), policy.Deny...)}

	for mode, name := range egressModes {
		if name == policy.Mode {
			converted.Mode = mode
		}
	}

	for _, rule := range policy.Allow {
		allow := &types.EgressRule{Prefix: rule.Prefix, Fqdn: rule.FQDN}

		for _, ports := range rule.Ports {
			protocol := types.PortRange_TCP
			if ports.Protocol == models.ProtocolUDP {
				protocol = types.PortRange_UDP
			}

			allow.Ports = append(allow.Ports, &types.PortRange{
				Protocol: protocol, First: uint32(ports.First), Last: uint32(ports.Last),
			})
		}

		converted.Allow = append(converted.Allow, allow)
	}

	return converted
}

func convertModelToMicroVMStatus(mvm *models.MicroVM) *types.MicroVMStatus {
	converted := &types.MicroVMStatus{
		Retry:     int32(mvm.Status.Retry),
		VsockPath: mvm.Status.VSockPath,
	}

	switch mvm.Status.State {
	case models.PendingState:
		converted.State = types.MicroVMStatus_PENDING
	case models.CreatedState:
		converted.State = types.MicroVMStatus_CREATED
	case models.FailedState:
		converted.State = types.MicroVMStatus_FAILED
	case models.DeletingState:
		converted.State = types.MicroVMStatus_DELETING
	}

	converted.Volumes = make(map[string]*types.VolumeStatus, len(mvm.Status.Volumes))
	for volName, volStatus := range mvm.Status.Volumes {
		converted.Volumes[volName] = convertModelToVolumeStatus(volStatus)
	}

	if mvm.Status.KernelMount != nil {
		converted.KernelMount = convertModelToVolumeMount(mvm.Status.KernelMount)
	}

	if mvm.Status.InitrdMount != nil {
		converted.InitrdMount = convertModelToVolumeMount(mvm.Status.InitrdMount)
	}

	converted.NetworkInterfaces = make(map[string]*types.NetworkInterfaceStatus, len(mvm.Status.NetworkInterfaces))
	for netIfaceName, netIfaceStatus := range mvm.Status.NetworkInterfaces {
		converted.NetworkInterfaces[netIfaceName] = convertModelToNetworkInterfaceStatus(netIfaceStatus)
	}

	return converted
}

func convertModelToVolumeStatus(volStatus *models.VolumeStatus) *types.VolumeStatus {
	converted := &types.VolumeStatus{
		Mount:      convertModelToVolumeMount(&volStatus.Mount),
		BaseDigest: volStatus.BaseDigest,
	}

	if volStatus.BaseMount != nil {
		converted.BaseMount = convertModelToVolumeMount(volStatus.BaseMount)
	}

	return converted
}

func convertModelToVolumeMount(volMount *models.Mount) *types.Mount {
	converted := &types.Mount{
		Source: volMount.Source,
	}

	switch volMount.Type {
	case models.MountTypeDev:
		converted.Type = types.Mount_DEV
	case models.MountTypeHostPath:
		converted.Type = types.Mount_HOSTPATH
	case models.MountTypeFile:
		converted.Type = types.Mount_FILE
	}

	return converted
}

func convertModelToNetworkInterfaceStatus(netStatus *models.NetworkInterfaceStatus) *types.NetworkInterfaceStatus {
	converted := &types.NetworkInterfaceStatus{
		HostDeviceName: netStatus.HostDeviceName,
		Index:          int32(netStatus.Index),
		MacAddress:     netStatus.MACAddress,
		Address:        netStatus.Address,
	}

	if netStatus.Address6 != "" {
		converted.Address6 = netStatus.Address6 + "/128"
	}

	return converted
}

func convertHostNetworks(networks []models.HostNetwork) []*mvmv1.HostNetwork {
	converted := make([]*mvmv1.HostNetwork, 0, len(networks))

	for _, network := range networks {
		mode := mvmv1.HostNetwork_ROUTED
		if network.Bridged {
			mode = mvmv1.HostNetwork_BRIDGED
		}

		converted = append(converted, &mvmv1.HostNetwork{
			Name: network.Name, Mode: mode, Gateway: network.Gateway, Allocate: network.Allocate,
			Prefix6: network.Prefix6, Masquerade: network.Masquerade, DnsProxy: network.DNSProxy,
			Egress: network.Egress, IngressRepliesOnly: network.IngressRepliesOnly,
		})
	}

	return converted
}
