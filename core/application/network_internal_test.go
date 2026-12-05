package application

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	g "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/mock"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
)

func microVMOn(name, network, group string, shared ...string) *models.MicroVM {
	id, _ := models.NewVMID(name, "ns", "uid-"+name)

	return &models.MicroVM{ID: *id, Spec: models.MicroVMSpec{NetworkInterfaces: []models.NetworkInterface{{
		GuestDeviceName: "eth0", Type: models.IfaceTypeTap, Network: network, Group: group, SharedAddresses: shared,
	}}}}
}

// TestCheckNetworks checks the shared addresses of a new microVM against the microVMs of the
// host: an address of another group on the same network is refused, and the same address
// of the same group, or of another network, is not.
func TestCheckNetworks(t *testing.T) {
	existing := []*models.MicroVM{
		microVMOn("cp-a1", "infra", "cluster-a", "10.1.0.100"),
		microVMOn("cp-c1", "tenant-c", "cluster-c", "10.1.0.200"),
	}

	for _, tc := range []struct {
		name string
		vm   *models.MicroVM
		err  error
	}{
		{"another node of the same group", microVMOn("cp-a2", "infra", "cluster-a", "10.1.0.100"), nil},
		{"another group, another address", microVMOn("cp-b1", "infra", "cluster-b", "10.1.0.101"), nil},
		{"another group on another network", microVMOn("cp-b1", "tenant-c", "cluster-b", "10.1.0.100"), nil},
		{"the address of another group", microVMOn("cp-b1", "infra", "cluster-b", "10.1.0.100"), models.ErrAddressOfAnotherGroup},
		{"the address of another group on its network", microVMOn("cp-b1", "tenant-c", "cluster-b", "10.1.0.200"),
			models.ErrAddressOfAnotherGroup},
		{"shared addresses without a group", microVMOn("cp-b1", "infra", "", "10.1.0.101"), models.ErrSharedNeedsGroup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			repo := mock.NewMockMicroVMRepository(gomock.NewController(t))
			repo.EXPECT().GetAll(gomock.Any(), models.ListMicroVMQuery{}).Return(existing, nil).AnyTimes()
			a := &app{ports: &ports.Collection{Repo: repo}}

			err := a.checkNetworks(context.Background(), tc.vm)
			if tc.err == nil {
				g.Expect(err).NotTo(g.HaveOccurred())
			} else {
				g.Expect(err).To(g.MatchError(tc.err))
			}
		})
	}
}

// TestCheckNetworksWithoutSharedAddresses does not list the microVMs when nothing is shared,
// and refuses a create when the list fails.
func TestCheckNetworksWithoutSharedAddresses(t *testing.T) {
	g.RegisterTestingT(t)

	repo := mock.NewMockMicroVMRepository(gomock.NewController(t))
	a := &app{ports: &ports.Collection{Repo: repo}}

	g.Expect(a.checkNetworks(context.Background(), microVMOn("plain", "infra", ""))).To(g.Succeed())

	repo.EXPECT().GetAll(gomock.Any(), models.ListMicroVMQuery{}).Return(nil, errors.New("containerd is down"))
	g.Expect(a.checkNetworks(context.Background(), microVMOn("cp", "infra", "cluster-a", "10.1.0.100"))).
		To(g.MatchError(g.ContainSubstring("containerd is down")))
}

// TestUpdateNetworkPolicy saves the policy of an interface on a network and publishes an
// update, and refuses an interface that is not there or not on a network, a policy that is
// not valid, and a microVM that is being deleted.
func TestUpdateNetworkPolicy(t *testing.T) {
	ctx := context.Background()
	none := &models.EgressPolicy{Mode: models.EgressNone}

	newApp := func(t *testing.T, vm *models.MicroVM) (*app, *mock.MockMicroVMRepository, *mock.MockEventService) {
		t.Helper()

		ctrl := gomock.NewController(t)
		repo, events := mock.NewMockMicroVMRepository(ctrl), mock.NewMockEventService(ctrl)
		repo.EXPECT().Get(gomock.Any(), ports.RepositoryGetOptions{UID: "uid-cp"}).Return(vm, nil).AnyTimes()

		return &app{ports: &ports.Collection{Repo: repo, EventService: events}}, repo, events
	}

	t.Run("saves and publishes", func(t *testing.T) {
		g.RegisterTestingT(t)

		vm := microVMOn("cp", "infra", "")
		a, repo, events := newApp(t, vm)

		repo.EXPECT().Save(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, saved *models.MicroVM) (*models.MicroVM, error) {
				g.Expect(saved.Spec.NetworkInterfaces[0].Egress).To(g.Equal(none))

				return saved, nil
			})
		events.EXPECT().Publish(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)

		updated, err := a.UpdateNetworkPolicy(ctx, "uid-cp", "eth0", models.NetworkPolicyUpdate{SetEgress: true, Egress: none})
		g.Expect(err).NotTo(g.HaveOccurred())
		g.Expect(updated.Spec.NetworkInterfaces[0].Egress).To(g.Equal(none))
	})

	for _, tc := range []struct {
		name   string
		vm     *models.MicroVM
		device string
		policy *models.EgressPolicy
		err    error
	}{
		{"no such interface", microVMOn("cp", "infra", ""), "eth9", none, errNoInterface},
		{"not on a network", microVMOn("cp", "", ""), "eth0", none, errNotOnANetwork},
		{"a policy that is not valid", microVMOn("cp", "infra", ""), "eth0", &models.EgressPolicy{Mode: "all"},
			models.ErrInvalidEgress},
		{"a microvm being deleted", func() *models.MicroVM {
			vm := microVMOn("cp", "infra", "")
			vm.Spec.DeletedAt = 1

			return vm
		}(), "eth0", none, errMicroVMDeleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			a, _, _ := newApp(t, tc.vm)

			_, err := a.UpdateNetworkPolicy(ctx, "uid-cp", tc.device, models.NetworkPolicyUpdate{SetEgress: true, Egress: tc.policy})
			g.Expect(err).To(g.MatchError(tc.err))
		})
	}
}

func attachedOn(network string) *models.MicroVM {
	vm := microVMOn("cp", network, "")
	vm.Status.NetworkInterfaces = models.NetworkInterfaceStatuses{
		"eth0": {HostDeviceName: "flnk00000001", Index: 7},
	}

	return vm
}

// TestGetNetworkState reads the state of the link of each attached interface on a network.
func TestGetNetworkState(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	ctrl := gomock.NewController(t)
	repo, svc := mock.NewMockMicroVMRepository(ctrl), mock.NewMockLinkService(ctrl)
	vm := attachedOn("infra")
	repo.EXPECT().Get(gomock.Any(), ports.RepositoryGetOptions{UID: "uid-cp"}).Return(vm, nil)
	svc.EXPECT().State(gomock.Any(), ports.LinkInput{
		VMID: vm.ID, Network: "infra", HostDeviceName: "flnk00000001", Index: 7,
	}).Return(&ports.LinkState{Counters: map[string]uint64{"out_pass": 3}}, nil)

	a := &app{ports: &ports.Collection{Repo: repo, LinkService: svc}}

	states, err := a.GetNetworkState(ctx, "uid-cp")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(states).To(g.Equal([]ports.InterfaceNetworkState{{
		DeviceID: "eth0", Network: "infra", State: ports.LinkState{Counters: map[string]uint64{"out_pass": 3}},
	}}))

	_, err = (&app{ports: &ports.Collection{Repo: repo}}).GetNetworkState(ctx, "uid-cp")
	g.Expect(err).To(g.MatchError(errNoLinkService))
}

// TestWatchNetworkEvents sends the drops of the link with the interface they are of, and
// refuses a microVM without an attached interface on a network.
func TestWatchNetworkEvents(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	ctrl := gomock.NewController(t)
	repo, svc := mock.NewMockMicroVMRepository(ctrl), mock.NewMockLinkService(ctrl)
	a := &app{ports: &ports.Collection{Repo: repo, LinkService: svc}}

	repo.EXPECT().Get(gomock.Any(), ports.RepositoryGetOptions{UID: "uid-cp"}).Return(attachedOn("infra"), nil)
	svc.EXPECT().WatchEvents(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, _ ports.LinkInput, send func(ports.LinkEvent) error) error {
			return send(ports.LinkEvent{Reason: "out_drop_denied"})
		})

	var got []ports.InterfaceNetworkEvent

	g.Expect(a.WatchNetworkEvents(ctx, "uid-cp", func(event ports.InterfaceNetworkEvent) error {
		got = append(got, event)

		return nil
	})).To(g.Succeed())
	g.Expect(got).To(g.Equal([]ports.InterfaceNetworkEvent{{DeviceID: "eth0", Event: ports.LinkEvent{Reason: "out_drop_denied"}}}))

	repo.EXPECT().Get(gomock.Any(), ports.RepositoryGetOptions{UID: "uid-cp"}).Return(microVMOn("cp", "infra", ""), nil)
	g.Expect(a.WatchNetworkEvents(ctx, "uid-cp", func(ports.InterfaceNetworkEvent) error { return nil })).
		To(g.MatchError(errNoLinkedInterface), "not attached yet")
}

// TestUpdateNetworkPolicyRateLimit changes the rate limit of an interface and keeps its egress
// policy, refuses a bandwidth too low, and lifts the rate limit with zeros.
func TestUpdateNetworkPolicyRateLimit(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	ctrl := gomock.NewController(t)
	repo, events := mock.NewMockMicroVMRepository(ctrl), mock.NewMockEventService(ctrl)
	vm := microVMOn("cp", "infra", "")
	vm.Spec.NetworkInterfaces[0].Egress = &models.EgressPolicy{Mode: models.EgressInternet}
	repo.EXPECT().Get(gomock.Any(), ports.RepositoryGetOptions{UID: "uid-cp"}).Return(vm, nil).AnyTimes()
	repo.EXPECT().Save(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, saved *models.MicroVM) (*models.MicroVM, error) { return saved, nil }).AnyTimes()
	events.EXPECT().Publish(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	a := &app{ports: &ports.Collection{Repo: repo, EventService: events}}
	limit := &models.RateLimit{IngressBitsPerSecond: 16 << 20}

	updated, err := a.UpdateNetworkPolicy(ctx, "uid-cp", "eth0", models.NetworkPolicyUpdate{SetRateLimit: true, RateLimit: limit})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(updated.Spec.NetworkInterfaces[0].RateLimit).To(g.Equal(limit))
	g.Expect(updated.Spec.NetworkInterfaces[0].Egress).To(g.Equal(&models.EgressPolicy{Mode: models.EgressInternet}),
		"an update without an egress policy keeps it")

	_, err = a.UpdateNetworkPolicy(ctx, "uid-cp", "eth0", models.NetworkPolicyUpdate{
		SetRateLimit: true, RateLimit: &models.RateLimit{EgressBitsPerSecond: 1000},
	})
	g.Expect(err).To(g.MatchError(models.ErrInvalidRateLimit))

	updated, err = a.UpdateNetworkPolicy(ctx, "uid-cp", "eth0", models.NetworkPolicyUpdate{
		SetRateLimit: true, RateLimit: &models.RateLimit{},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(updated.Spec.NetworkInterfaces[0].RateLimit).To(g.BeNil(), "zeros lift it")
}

// TestCheckNetworksPortForwards refuses a port forward of a port that a microVM has on the
// same network, and not one of another network.
func TestCheckNetworksPortForwards(t *testing.T) {
	g.RegisterTestingT(t)

	web := models.PortForward{Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 8000}
	existing := microVMOn("web", "sandbox", "")
	existing.Spec.NetworkInterfaces[0].PortForwards = []models.PortForward{web}

	repo := mock.NewMockMicroVMRepository(gomock.NewController(t))
	repo.EXPECT().GetAll(gomock.Any(), models.ListMicroVMQuery{}).Return([]*models.MicroVM{existing}, nil).AnyTimes()
	a := &app{ports: &ports.Collection{Repo: repo}}

	same := microVMOn("other", "sandbox", "")
	same.Spec.NetworkInterfaces[0].PortForwards = []models.PortForward{web}
	g.Expect(a.checkNetworks(context.Background(), same)).To(g.MatchError(models.ErrInvalidPortForward))

	elsewhere := microVMOn("other", "infra", "")
	elsewhere.Spec.NetworkInterfaces[0].PortForwards = []models.PortForward{web}
	g.Expect(a.checkNetworks(context.Background(), elsewhere)).To(g.Succeed())
}

// TestCheckNetworksSameAddress refuses a static address or a MAC that another microVM on the
// same network has, and not one of another network.
func TestCheckNetworksSameAddress(t *testing.T) {
	g.RegisterTestingT(t)

	on := func(name, network, address, mac string) *models.MicroVM {
		vm := microVMOn(name, network, "")
		vm.Spec.NetworkInterfaces[0].GuestMAC = mac

		if address != "" {
			vm.Spec.NetworkInterfaces[0].StaticAddress = &models.StaticAddress{Address: models.IPAddressCIDR(address)}
		}

		return vm
	}

	existing := []*models.MicroVM{on("runner-1", "ci", "10.2.0.5/24", "02:aa:00:00:00:05"), on("v6", "ci", "2001:db8:2::5/64", "")}

	repo := mock.NewMockMicroVMRepository(gomock.NewController(t))
	repo.EXPECT().GetAll(gomock.Any(), models.ListMicroVMQuery{}).Return(existing, nil).AnyTimes()
	a := &app{ports: &ports.Collection{Repo: repo}}

	g.Expect(a.checkNetworks(context.Background(), on("runner-2", "ci", "10.2.0.5/24", ""))).
		To(g.MatchError(models.ErrAddressInUse), "the address")
	g.Expect(a.checkNetworks(context.Background(), on("runner-2", "ci", "2001:db8:2:0::5/64", ""))).
		To(g.MatchError(models.ErrAddressInUse), "the address, written another way")
	g.Expect(a.checkNetworks(context.Background(), on("runner-2", "ci", "10.2.0.6/24", "02:AA:00:00:00:05"))).
		To(g.MatchError(models.ErrAddressInUse), "the MAC")
	g.Expect(a.checkNetworks(context.Background(), on("runner-2", "ci", "10.2.0.6/24", "02:aa:00:00:00:06"))).
		To(g.Succeed())
	g.Expect(a.checkNetworks(context.Background(), on("runner-2", "infra", "10.2.0.5/24", "02:aa:00:00:00:05"))).
		To(g.Succeed(), "another network")
}

// TestUpdateNetworkPolicyLogsTheChange logs a change of the policy of a guest at info level,
// with what it was, what it is, and the caller of the request, for an audit.
func TestUpdateNetworkPolicyLogsTheChange(t *testing.T) {
	g.RegisterTestingT(t)

	ctrl := gomock.NewController(t)
	repo, events := mock.NewMockMicroVMRepository(ctrl), mock.NewMockEventService(ctrl)
	vm := microVMOn("cp", "infra", "")
	vm.Spec.NetworkInterfaces[0].RateLimit = &models.RateLimit{EgressPacketsPerSecond: 100}
	repo.EXPECT().Get(gomock.Any(), gomock.Any()).Return(vm, nil)
	repo.EXPECT().Save(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, saved *models.MicroVM) (*models.MicroVM, error) { return saved, nil })
	events.EXPECT().Publish(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
	a := &app{ports: &ports.Collection{Repo: repo, EventService: events}}

	logger, hook := logtest.NewNullLogger()
	ctx := log.WithLogger(context.Background(), logrus.NewEntry(logger).WithField("caller", "192.0.2.9:50000"))

	_, err := a.UpdateNetworkPolicy(ctx, "uid-cp", "eth0", models.NetworkPolicyUpdate{
		SetEgress: true, Egress: &models.EgressPolicy{Mode: models.EgressNone},
		SetRateLimit: true,
	})
	g.Expect(err).NotTo(g.HaveOccurred())

	var change *logrus.Entry

	for _, entry := range hook.AllEntries() {
		if entry.Level == logrus.InfoLevel && strings.Contains(entry.Message, "changed the network policy") {
			change = entry
		}
	}

	g.Expect(change).NotTo(g.BeNil(), "an info entry for the change")
	g.Expect(change.Data).To(g.SatisfyAll(
		g.HaveKeyWithValue("caller", "192.0.2.9:50000"),
		g.HaveKeyWithValue("uid", "uid-cp"),
		g.HaveKeyWithValue("iface", "eth0"),
		g.HaveKeyWithValue("egress_before", "the policy of the network"),
		g.HaveKeyWithValue("egress_after", "mode=none allow=[] deny=[]"),
		g.HaveKeyWithValue("rate_limit_before", "egress_packets=100/s"),
		g.HaveKeyWithValue("rate_limit_after", "none"),
	))
}
