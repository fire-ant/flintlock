package plans

import "errors"

var (
	errVolumeServiceMissing = errors.New("volume service is not available: an overlay root volume needs it")
	errLinkServiceMissing   = errors.New("the link service is not available")
	errLinkUnsupported      = errors.New("the microvm provider does not support interfaces on a network")
	errLinkNotAlone         = errors.New("a microvm with an interface on a network can have no other interface")
)
