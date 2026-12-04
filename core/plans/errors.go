package plans

import "errors"

var (
	errVolumeServiceMissing     = errors.New("volume service is not available: an overlay root volume needs it")
	errRoutedServiceMissing     = errors.New("the routed network service is not available")
	errRoutedUnsupported        = errors.New("the microvm provider does not support routed networks")
	errRoutedNotAlone           = errors.New("a microvm on a routed interface can have no other interface")
	errRoutedNeedsNetworkConfig = errors.New(
		"a routed interface needs add_network_config: the network-config of the caller cannot know the link")
)
