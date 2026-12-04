package cloudhypervisor

import (
	"context"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

// TestCreateCloudInitImageRejectsRoutedWithoutNetworkConfig checks that a routed interface
// fails the create when flintlockd does not write the network-config, rather than boot a
// guest with the network-config of the caller, which cannot know the link.
func TestCreateCloudInitImageRejectsRoutedWithoutNetworkConfig(t *testing.T) {
	g.RegisterTestingT(t)

	p, _, vmState := newTestProvider(t)

	vm := &models.MicroVM{Spec: models.MicroVMSpec{
		Kernel: models.Kernel{AddNetworkConfig: false},
		NetworkInterfaces: []models.NetworkInterface{{
			GuestDeviceName: "eth0",
			Type:            models.IfaceTypeTap,
			BridgeName:      models.RoutedNetworkPrefix + "infra",
		}},
		Metadata: map[string]string{},
	}}

	// The disk service of the test provider is nil: the check fails before the image is made.
	err := p.createCloudInitImage(context.Background(), vm, vmState)
	g.Expect(err).To(g.MatchError(errRoutedNeedsNetworkConfig))
	g.Expect(err).To(g.MatchError(g.ContainSubstring("routed network infra")))
}
