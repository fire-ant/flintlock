package application

import (
	"context"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/mock"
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
