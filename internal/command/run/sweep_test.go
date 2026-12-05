package run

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

func microVM(t *testing.T, uid string, deleted bool) *models.MicroVM {
	t.Helper()

	id, err := models.NewVMID("vm", "ns", uid)
	g.Expect(err).NotTo(g.HaveOccurred())

	vm := &models.MicroVM{ID: *id}
	if deleted {
		vm.Spec.DeletedAt = 1
	}

	return vm
}

// TestSweep checks that the sweep keeps the links of every microvm in the repository, the
// ones marked deleted too, since their delete detaches them.
func TestSweep(t *testing.T) {
	g.RegisterTestingT(t)

	ctrl := gomock.NewController(t)
	repo := mock.NewMockMicroVMRepository(ctrl)
	routed := mock.NewMockRoutedNetworkService(ctrl)
	ctx := context.Background()

	repo.EXPECT().GetAll(ctx, models.ListMicroVMQuery{}).
		Return([]*models.MicroVM{microVM(t, "uid-running", false), microVM(t, "uid-deleted", true)}, nil)
	routed.EXPECT().Sweep(ctx, gomock.InAnyOrder([]string{"uid-running", "uid-deleted"})).Return(nil)

	g.Expect(sweep(ctx, &ports.Collection{Repo: repo, RoutedNetworkService: routed})).To(g.Succeed())
}

// TestSweepNotWithoutTheList checks that a failure to list the microvms sweeps nothing: an
// empty list would remove the link of every running microvm.
func TestSweepNotWithoutTheList(t *testing.T) {
	g.RegisterTestingT(t)

	ctrl := gomock.NewController(t)
	repo := mock.NewMockMicroVMRepository(ctrl)
	routed := mock.NewMockRoutedNetworkService(ctrl) // fails the test if Sweep is called
	ctx := context.Background()

	repo.EXPECT().GetAll(ctx, models.ListMicroVMQuery{}).Return(nil, errors.New("containerd is down"))

	err := sweep(ctx, &ports.Collection{Repo: repo, RoutedNetworkService: routed})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("not sweeping")))
}
