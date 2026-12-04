package ports

import (
	"time"

	"github.com/spf13/afero"
)

type Collection struct {
	Repo              MicroVMRepository
	MicrovmProviders  map[string]MicroVMService
	EventService      EventService
	IdentifierService IDService
	NetworkService    NetworkService
	// RoutedNetworkService is nil when flintlockd has no routed networks.
	RoutedNetworkService RoutedNetworkService
	ImageService         ImageService
	DiskService          DiskService
	FileSystem           afero.Fs
	Clock                func() time.Time
	VirtioFSService      VirtioFSService
	VolumeService        VolumeService
}
