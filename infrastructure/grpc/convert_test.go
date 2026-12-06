package grpc

import (
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/core/models"
)

func TestConvert_AllowGuestAgentRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	spec := &types.MicroVMSpec{
		Id:              "test",
		Namespace:       "ns",
		AllowGuestAgent: true,
	}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.AllowGuestAgent).To(g.BeTrue())

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.AllowGuestAgent).To(g.BeTrue())
}

func TestConvert_CPUConfigRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	spec := &types.MicroVMSpec{
		Id:        "test",
		Namespace: "ns",
		CpuConfig: &types.CPUConfig{
			FeaturesToEnable:         []string{"amx"},
			KvmCapabilitiesToDisable: []string{"56"},
		},
	}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.CPUConfig).NotTo(g.BeNil())
	g.Expect(model.Spec.CPUConfig.FeaturesToEnable).To(g.ConsistOf("amx"))
	g.Expect(model.Spec.CPUConfig.KVMCapabilitiesToDisable).To(g.ConsistOf("56"))

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.CpuConfig).NotTo(g.BeNil())
	g.Expect(back.CpuConfig.FeaturesToEnable).To(g.ConsistOf("amx"))
	g.Expect(back.CpuConfig.KvmCapabilitiesToDisable).To(g.ConsistOf("56"))
}

func TestConvert_CPUConfigNil(t *testing.T) {
	g.RegisterTestingT(t)

	spec := &types.MicroVMSpec{Id: "test", Namespace: "ns"}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.CPUConfig).To(g.BeNil())

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.CpuConfig).To(g.BeNil())
}

func TestConvert_Balloon(t *testing.T) {
	g.RegisterTestingT(t)

	spec := &types.MicroVMSpec{
		Id:        "test",
		Namespace: "ns",
		Balloon:   &types.Balloon{FreePageReporting: true},
	}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.Balloon).To(g.Equal(&models.Balloon{FreePageReporting: true}))

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.Balloon).NotTo(g.BeNil())
	g.Expect(back.Balloon.FreePageReporting).To(g.BeTrue())
}

func TestConvert_BalloonNil(t *testing.T) {
	g.RegisterTestingT(t)

	spec := &types.MicroVMSpec{Id: "test", Namespace: "ns"}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.Balloon).To(g.BeNil())

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.Balloon).To(g.BeNil())
}

func TestConvert_StatusVsockPath(t *testing.T) {
	g.RegisterTestingT(t)

	mvm := &models.MicroVM{
		Status: models.MicroVMStatus{VSockPath: "/var/lib/flintlock/vm/guest-agent.vsock"},
	}

	status := convertModelToMicroVMStatus(mvm)
	g.Expect(status.VsockPath).To(g.Equal("/var/lib/flintlock/vm/guest-agent.vsock"))
}

func TestConvert_VolumeMode(t *testing.T) {
	tt := []struct {
		name      string
		spec      *types.Volume
		wantModel models.VolumeMode
		wantProto types.VolumeMode
	}{
		{
			name:      "unset mode is full",
			spec:      &types.Volume{Id: "root"},
			wantModel: models.VolumeModeFull,
			wantProto: types.VolumeMode_FULL,
		},
		{
			name:      "full mode",
			spec:      &types.Volume{Id: "root", Mode: types.VolumeMode_FULL},
			wantModel: models.VolumeModeFull,
			wantProto: types.VolumeMode_FULL,
		},
		{
			name:      "overlay mode",
			spec:      &types.Volume{Id: "root", Mode: types.VolumeMode_OVERLAY},
			wantModel: models.VolumeModeOverlay,
			wantProto: types.VolumeMode_OVERLAY,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			model := convertVolumeToModel(tc.spec)
			g.Expect(model.Mode).To(g.Equal(tc.wantModel))

			back := convertModelToVolumne(model)
			g.Expect(back.Mode).To(g.Equal(tc.wantProto))
		})
	}
}

func TestConvert_VolumeModeUnsetInModel(t *testing.T) {
	g.RegisterTestingT(t)

	// A spec stored before the mode field existed has no mode. It is a full volume.
	back := convertModelToVolumne(&models.Volume{ID: "root"})
	g.Expect(back.Mode).To(g.Equal(types.VolumeMode_FULL))
}

func TestConvert_VolumeStatusOverlay(t *testing.T) {
	g.RegisterTestingT(t)

	mvm := &models.MicroVM{
		Status: models.MicroVMStatus{
			Volumes: models.VolumeStatuses{
				"root": {
					Mount:      models.Mount{Type: models.MountTypeFile, Source: "volumes/root.rw"},
					BaseMount:  &models.Mount{Type: models.MountTypeFile, Source: "volumes/root.base"},
					BaseDigest: "sha256:abc",
				},
				"data": {
					Mount: models.Mount{Type: models.MountTypeDev, Source: "/dev/mapper/data"},
				},
			},
		},
	}

	status := convertModelToMicroVMStatus(mvm)

	root := status.Volumes["root"]
	g.Expect(root.Mount.Type).To(g.Equal(types.Mount_FILE))
	g.Expect(root.Mount.Source).To(g.Equal("volumes/root.rw"))
	g.Expect(root.BaseMount).NotTo(g.BeNil())
	g.Expect(root.BaseMount.Type).To(g.Equal(types.Mount_FILE))
	g.Expect(root.BaseMount.Source).To(g.Equal("volumes/root.base"))
	g.Expect(root.BaseDigest).To(g.Equal("sha256:abc"))

	data := status.Volumes["data"]
	g.Expect(data.Mount.Type).To(g.Equal(types.Mount_DEV))
	g.Expect(data.BaseMount).To(g.BeNil())
	g.Expect(data.BaseDigest).To(g.BeEmpty())
}

func TestConvert_VolumeRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	mountPoint := "/mnt/share"
	sharePath := "/srv/share"
	spec := &types.MicroVMSpec{
		Id:        "vm",
		Namespace: "ns",
		AdditionalVolumes: []*types.Volume{{
			Id:         "share",
			MountPoint: &mountPoint,
			Source:     &types.VolumeSource{VirtiofsSource: &sharePath},
		}},
	}

	model, err := convertMicroVMToModel(spec)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(model.Spec.AdditionalVolumes).To(g.HaveLen(1))
	g.Expect(model.Spec.AdditionalVolumes[0].MountPoint).To(g.Equal(mountPoint))
	g.Expect(model.Spec.AdditionalVolumes[0].Source.VirtioFS.Path).To(g.Equal(sharePath))

	back := convertModelToMicroVMSpec(model)
	g.Expect(back.AdditionalVolumes).To(g.HaveLen(1))
	g.Expect(back.AdditionalVolumes[0].MountPoint).To(g.HaveValue(g.Equal(mountPoint)))
	g.Expect(back.AdditionalVolumes[0].Source.VirtiofsSource).To(g.HaveValue(g.Equal(sharePath)))
}

func TestConvert_NetworkRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	network, group := "infra", "cluster-a"
	iface := &types.NetworkInterface{
		DeviceId: "eth0", Type: types.NetworkInterface_TAP, Network: &network, Group: &group,
		SharedAddresses: []string{"10.1.0.100"}, RoutedPrefixes: []string{"10.244.1.0/24"},
	}

	model := convertNetworkInterfaceToModel(iface)
	g.Expect(model.Network).To(g.Equal("infra"))
	g.Expect(model.Group).To(g.Equal("cluster-a"))
	g.Expect(model.SharedAddresses).To(g.Equal([]string{"10.1.0.100"}))
	g.Expect(model.RoutedPrefixes).To(g.Equal([]string{"10.244.1.0/24"}))

	back := convertModelToNetworkInterface(model)
	g.Expect(back.GetNetwork()).To(g.Equal("infra"))
	g.Expect(back.GetGroup()).To(g.Equal("cluster-a"))
	g.Expect(back.SharedAddresses).To(g.Equal(iface.SharedAddresses))
	g.Expect(back.RoutedPrefixes).To(g.Equal(iface.RoutedPrefixes))

	// Overrides without a bridge name are not a nil dereference.
	plain := convertNetworkInterfaceToModel(&types.NetworkInterface{DeviceId: "eth1", Overrides: &types.NetworkOverrides{}})
	g.Expect(plain.BridgeName).To(g.BeEmpty())
	g.Expect(plain.Network).To(g.BeEmpty())
}

func TestConvert_EgressPolicyRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	policy := &types.EgressPolicy{
		Mode: types.EgressPolicy_ALLOW,
		Allow: []*types.EgressRule{{Prefix: "203.0.113.0/24", Ports: []*types.PortRange{
			{Protocol: types.PortRange_TCP, First: 443},
			{Protocol: types.PortRange_UDP, First: 8000, Last: 8100},
		}}},
		Deny: []string{"198.51.100.0/24"},
	}

	model := convertEgressPolicyToModel(policy)
	g.Expect(model).To(g.Equal(&models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{
		Prefix: "203.0.113.0/24", Ports: []models.PortRange{
			{Protocol: models.ProtocolTCP, First: 443, Last: 443},
			{Protocol: models.ProtocolUDP, First: 8000, Last: 8100},
		},
	}}, Deny: []string{"198.51.100.0/24"}}), "a single port has its first port as the last")

	back := convertModelToEgressPolicy(model)
	g.Expect(back.Mode).To(g.Equal(types.EgressPolicy_ALLOW))
	g.Expect(back.Allow[0].Ports[1].Last).To(g.Equal(uint32(8100)))

	g.Expect(convertEgressPolicyToModel(&types.EgressPolicy{Mode: types.EgressPolicy_NETWORK})).To(g.BeNil(),
		"NETWORK is the policy of the network")
	g.Expect(convertEgressPolicyToModel(nil)).To(g.BeNil())

	tooBig := convertEgressPolicyToModel(&types.EgressPolicy{Mode: types.EgressPolicy_ALLOW, Allow: []*types.EgressRule{{
		Prefix: "203.0.113.0/24", Ports: []*types.PortRange{{First: 70000}},
	}}})
	g.Expect(tooBig.Validate()).To(g.MatchError(models.ErrInvalidEgress), "a port beyond 65535 is refused")
}

func TestConvert_RateLimitRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	limit := &types.RateLimit{EgressBitsPerSecond: 8 << 20, NewConnectionsPerSecond: 5}

	model := convertRateLimitToModel(limit)
	g.Expect(model).To(g.Equal(&models.RateLimit{EgressBitsPerSecond: 8 << 20, NewConnectionsPerSecond: 5}))
	g.Expect(convertModelToRateLimit(model)).To(g.Equal(limit))
	g.Expect(convertRateLimitToModel(&types.RateLimit{})).To(g.BeNil(), "zeros are no limit")
	g.Expect(convertModelToRateLimit(nil)).To(g.BeNil())
}

func TestConvert_PortForwardsRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	iface := &types.NetworkInterface{DeviceId: "eth0", PortForwards: []*types.PortForward{
		{Protocol: types.PortRange_TCP, Port: 30080, GuestPort: 8000},
		{Protocol: types.PortRange_UDP, Port: 30053, GuestPort: 53},
	}}

	model := convertNetworkInterfaceToModel(iface)
	g.Expect(model.PortForwards).To(g.Equal([]models.PortForward{
		{Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 8000},
		{Protocol: models.ProtocolUDP, Port: 30053, GuestPort: 53},
	}))

	model.Network = "sandbox"
	g.Expect(convertModelToNetworkInterface(model).PortForwards).To(g.Equal(iface.PortForwards))

	// A port beyond 65535 is not cut down to another port: it is refused.
	tooBig := &types.NetworkInterface{DeviceId: "eth0", PortForwards: []*types.PortForward{
		{Protocol: types.PortRange_TCP, Port: 65536 + 80, GuestPort: 8000},
	}}
	g.Expect(models.ValidatePortForwards(convertNetworkInterfaceToModel(tooBig).PortForwards)).
		To(g.MatchError(models.ErrInvalidPortForward))
}

func TestConvert_LearnPrefixesRoundTrip(t *testing.T) {
	g.RegisterTestingT(t)

	iface := &types.NetworkInterface{DeviceId: "eth0", LearnPrefixes: []string{"10.2.0.0/24", "2001:db8:2::/64"}}

	model := convertNetworkInterfaceToModel(iface)
	g.Expect(model.LearnPrefixes).To(g.Equal(iface.LearnPrefixes))

	model.Network = "ci"
	g.Expect(convertModelToNetworkInterface(model).LearnPrefixes).To(g.Equal(iface.LearnPrefixes))
}

func TestConvert_StatusAllocatedAddresses(t *testing.T) {
	g.RegisterTestingT(t)

	mvm := &models.MicroVM{
		Status: models.MicroVMStatus{NetworkInterfaces: models.NetworkInterfaceStatuses{
			"eth0": {HostDeviceName: "flnk00000001", Address: "100.64.0.2/16", Address6: "2a01:4f8:ffff:1:ff::2"},
			"eth1": {HostDeviceName: "flnk00000002"},
		}},
	}

	status := convertModelToMicroVMStatus(mvm)
	g.Expect(status.NetworkInterfaces["eth0"].Address).To(g.Equal("100.64.0.2/16"))
	g.Expect(status.NetworkInterfaces["eth0"].Address6).To(g.Equal("2a01:4f8:ffff:1:ff::2/128"))
	g.Expect(status.NetworkInterfaces["eth1"].Address).To(g.BeEmpty())
	g.Expect(status.NetworkInterfaces["eth1"].Address6).To(g.BeEmpty(), "no /128 of an empty address")
}
