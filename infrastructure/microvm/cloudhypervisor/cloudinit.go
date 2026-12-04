package cloudhypervisor

import (
	"context"
	"errors"
	"fmt"

	"github.com/liquidmetal-dev/flintlock/client/cloudinit"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/microvm/shared"
)

const (
	cloudInitDiskSize = "8Mb"
)

var errRoutedNeedsNetworkConfig = errors.New("add_network_config is off")

func (p *provider) createCloudInitImage(ctx context.Context, vm *models.MicroVM, state State) error {
	imagePath := state.CloudInitImage()

	// The network of a routed interface is known only to flintlockd, so a network-config
	// of the caller cannot configure it.
	if !vm.Spec.Kernel.AddNetworkConfig {
		for i := range vm.Spec.NetworkInterfaces {
			if network, routed := vm.Spec.NetworkInterfaces[i].RoutedNetwork(); routed {
				return fmt.Errorf("interface %s is on routed network %s, which needs the network-config of flintlockd: %w",
					vm.Spec.NetworkInterfaces[i].GuestDeviceName, network, errRoutedNeedsNetworkConfig)
			}
		}
	}

	if vm.Spec.Kernel.AddNetworkConfig {
		networkConfig, err := shared.GenerateNetworkConfig(vm)
		if err != nil {
			return fmt.Errorf("generating kernel network-config: %w", err)
		}
		vm.Spec.Metadata["network-config"] = networkConfig
	}

	files := []ports.DiskFile{}
	for k, v := range vm.Spec.Metadata {
		if !isCloudInitKey(k) {
			continue
		}

		dest := "/" + k
		files = append(files, ports.DiskFile{
			Path:          dest,
			ContentBase64: v,
		})
	}

	input := ports.DiskCreateInput{
		Path:       imagePath,
		Size:       cloudInitDiskSize,
		VolumeName: cloudinit.VolumeName,
		Type:       ports.DiskTypeFat32,
		Overwrite:  true,
		Files:      files,
	}
	if err := p.diskSvc.Create(ctx, input); err != nil {
		return fmt.Errorf("creating cloud-init volume %s: %w", imagePath, err)
	}

	return nil
}

func isCloudInitKey(keyName string) bool {
	switch keyName {
	case cloudinit.InstanceDataKey:
		return true
	case cloudinit.NetworkConfigDataKey:
		return true
	case cloudinit.UserdataKey:
		return true
	case cloudinit.VendorDataKey:
		return true
	default:
		return false
	}
}
