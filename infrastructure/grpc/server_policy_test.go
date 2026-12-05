package grpc_test

import (
	"context"
	"net"
	"testing"

	"github.com/golang/mock/gomock"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc/peer"

	mvm1 "github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/grpc"
	"github.com/liquidmetal-dev/flintlock/infrastructure/mock"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
)

// TestUpdateNetworkPolicyNamesTheCaller gives the app a logger that names the caller of the
// request, so that its log of the change says who made it.
func TestUpdateNetworkPolicyNamesTheCaller(t *testing.T) {
	RegisterTestingT(t)

	mockCtrl := gomock.NewController(t)
	cm := mock.NewMockMicroVMCommandUseCases(mockCtrl)
	qm := mock.NewMockMicroVMQueryUseCases(mockCtrl)

	vmid, _ := models.NewVMID("mvm1", "ns", "uid1")
	cm.EXPECT().UpdateNetworkPolicy(gomock.Any(), "uid1", "eth0", gomock.Any()).DoAndReturn(
		func(ctx context.Context, _, _ string, _ models.NetworkPolicyUpdate) (*models.MicroVM, error) {
			Expect(log.GetLogger(ctx).Data).To(HaveKeyWithValue("caller", "192.0.2.9:50000"))

			return &models.MicroVM{ID: *vmid}, nil
		})

	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.9"), Port: 50000}})

	_, err := grpc.NewServer(cm, qm, grpc.InfoConfig{}).UpdateNetworkPolicy(ctx, &mvm1.UpdateNetworkPolicyRequest{
		Uid: "uid1", DeviceId: "eth0", Egress: &types.EgressPolicy{Mode: types.EgressPolicy_NONE},
	})
	Expect(err).NotTo(HaveOccurred())
}
