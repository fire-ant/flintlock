package plans

import "errors"

var (
	errVolumeServiceMissing = errors.New("volume service is not available: an overlay root volume needs it")
	errRoutedServiceMissing = errors.New("no routed networks are configured: a routed interface needs one")
	errRoutedUnsupported    = errors.New("the microvm provider does not support routed networks")
	errRoutedTwice          = errors.New("a microvm can have one routed interface")
)
