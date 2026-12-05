package ports

import (
	"context"
	"time"

	mvmv1 "github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	mvmexecv1 "github.com/liquidmetal-dev/flintlock/api/services/microvmexec/v1alpha1"
	mvmsshproxyv1 "github.com/liquidmetal-dev/flintlock/api/services/microvmsshproxy/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/core/models"
)

// MicroVMService is the port definition for a microvm service.
type MicroVMService interface {
	// Capabilities returns a list of the capabilities the provider supports.
	Capabilities() models.Capabilities
	// Drives returns the drives the provider presents to a microvm, in the
	// order the guest sees them. The path of a drive is empty until its
	// volume has been mounted.
	Drives(vm *models.MicroVM) (models.Drives, error)

	// Create will create a new microvm.
	Create(ctx context.Context, vm *models.MicroVM) error
	// Delete will delete a VM and its runtime state.
	Delete(ctx context.Context, id string) error
	// Start will start a created microvm.
	Start(ctx context.Context, vm *models.MicroVM) error
	// State returns the state of a microvm.
	State(ctx context.Context, id string) (MicroVMState, error)
	// Metrics returns with the metrics of a microvm.
	Metrics(ctx context.Context, id models.VMID) (MachineMetrics, error)
}

// This state represents the state of the Firecracker MVM process itself
// The state for the entire Flintlock MVM is represented in models.MicroVMState.
type MicroVMState string

// MachineMetrics is a metrics interface for providers.
type MachineMetrics interface {
	ToPrometheus() []byte
}

const (
	MicroVMStateUnknown    MicroVMState = "unknown"
	MicroVMStatePending    MicroVMState = "pending"
	MicroVMStateConfigured MicroVMState = "configured"
	MicroVMStateRunning    MicroVMState = "running"
)

// MicroVMGRPCService is a port for a microvm grpc service.
type MicroVMGRPCService interface {
	mvmv1.MicroVMServer
}

// MicroVMExecGRPCService is a port for the microvm exec-over-guest-agent grpc service.
type MicroVMExecGRPCService interface {
	mvmexecv1.MicroVMExecServer
}

// MicroVMSSHProxyGRPCService is a port for the microvm ssh-proxy-over-guest-agent grpc service.
type MicroVMSSHProxyGRPCService interface {
	mvmsshproxyv1.MicroVMSSHProxyServer
}

// IDService is a port for a service for working with identifiers.
type IDService interface {
	// GenerateRandom will create a random identifier.
	GenerateRandom() (string, error)
}

// EventService is a port for a service that acts as a event bus.
type EventService interface {
	// Publish will publish an event to a specific topic.
	Publish(ctx context.Context, topic string, eventToPublish interface{}) error
	// SubscribeTopic will subscribe to events on a named topic..
	SubscribeTopic(ctx context.Context, topic string) (ch <-chan *EventEnvelope, errs <-chan error)
	// SubscribeTopics will subscribe to events on a set of named topics.
	SubscribeTopics(ctx context.Context, topics []string) (ch <-chan *EventEnvelope, errs <-chan error)
	// Subscribe will subscribe to events on all topics
	Subscribe(ctx context.Context) (ch <-chan *EventEnvelope, errs <-chan error)
}

type EventEnvelope struct {
	Timestamp time.Time
	Namespace string
	Topic     string
	Event     interface{}
}

// ImageService is a port for a service that interacts with OCI images.
type ImageService interface {
	// Pull will get (i.e. pull) the image for a specific owner.
	Pull(ctx context.Context, input *ImageSpec) error
	// PullAndMount will get (i.e. pull) the image for a specific owner and then
	// make it available via a mount point.
	PullAndMount(ctx context.Context, input *ImageMountSpec) ([]models.Mount, error)
	// Exists checks if the image already exists on the machine.
	Exists(ctx context.Context, input *ImageSpec) (bool, error)
	// IsMounted checks if the image is pulled and mounted.
	IsMounted(ctx context.Context, input *ImageMountSpec) (bool, error)
}

type ImageSpec struct {
	// ImageName is the name of the image to get.
	ImageName string
	// Owner is the name of the owner of the image.
	Owner string
}

// ImageMountSpec is the declaration of an image that needs to be pulled and mounted.
type ImageMountSpec struct {
	// ImageName is the name of the image to get.
	ImageName string
	// Owner is the name of the owner of the image.
	Owner string
	// Use is an indicator of what the image will be used for.
	Use models.ImageUse
	// OwnerUsageID is an identifier from the owner.
	OwnerUsageID string
}

// NetworkService is a port for a service that interacts with the network
// stack on the host machine.
type NetworkService interface {
	// IfaceCreate will create the network interface.
	IfaceCreate(ctx context.Context, input IfaceCreateInput) (*IfaceDetails, error)
	// IfaceDelete is used to delete a network interface
	IfaceDelete(ctx context.Context, input DeleteIfaceInput) error
	// IfaceExists will check if an interface with the given name exists
	IfaceExists(ctx context.Context, name string) (bool, error)
	// IfaceDetails will get the details of the supplied network interface.
	IfaceDetails(ctx context.Context, name string) (*IfaceDetails, error)
}

// RoutedNetworkService attaches network interfaces of microVMs to the routed networks of
// the host (ADR 1440). It makes a network namespace for the microVM and builds the routed
// link of the interface in it: the tap that the VMM opens, and the netkit pair, eBPF
// programs and host route that connect it to the VRF of the network.
type RoutedNetworkService interface {
	// Attach builds the routed link of an interface, or adopts the one that an earlier
	// flintlockd built and pinned.
	Attach(ctx context.Context, input RoutedAttachInput) (*RoutedAttachment, error)
	// Detach removes the routed link of an interface and the network namespace of the
	// microVM. It does nothing for what is already gone.
	Detach(ctx context.Context, input RoutedDetachInput) error
	// Exists reports whether the routed link of an interface, or the network namespace of
	// its microVM, is still on the host.
	Exists(ctx context.Context, input RoutedDetachInput) (bool, error)
	// Holds reports whether the service holds the routed link with the given primary, so
	// that it can check and change it. After a restart of flintlockd it holds no link until
	// Attach adopts it.
	Holds(ctx context.Context, hostDeviceName string) bool
	// Sweep removes the routed links, their pins and the network namespaces of microVMs whose
	// UIDs are not in live. flintlockd sweeps when it starts, before it accepts or reconciles
	// microVMs, with the UIDs of all the microVMs in its repository.
	Sweep(ctx context.Context, live []string) error
	// UpdateEgress puts an egress policy in place on the routed link that the service holds,
	// and returns it as the status records it.
	UpdateEgress(ctx context.Context, input RoutedPolicyInput) (string, error)
	// UpdateLimits puts a rate limit in place on the routed link that the service holds; nil
	// lifts it.
	UpdateLimits(ctx context.Context, input RoutedLimitsInput) error
	// State reads what the link of an interface keeps of its traffic, from its pins, so it
	// needs no adoption.
	State(ctx context.Context, input RoutedLinkInput) (*RoutedState, error)
	// WatchEvents sends the drops of the link of an interface to send until ctx is done or
	// send fails. The watchers of a link share one reader of its events, and a watcher that
	// does not keep up misses events.
	WatchEvents(ctx context.Context, input RoutedLinkInput, send func(RoutedEvent) error) error
}

// RoutedLimitsInput is the rate limit of an interface on a routed network.
type RoutedLimitsInput struct {
	VMID           models.VMID
	HostDeviceName string
	RateLimit      *models.RateLimit
}

// RoutedLinkInput is the link of an interface on a routed network.
type RoutedLinkInput struct {
	VMID           models.VMID
	Network        string
	HostDeviceName string
	// Index is the index of the primary of the link.
	Index int
}

// RoutedState is what a routed link keeps of its traffic.
type RoutedState struct {
	// Counters are the counters of the link by name, such as out_drop_denied and out_bytes.
	Counters    map[string]uint64
	Connections []RoutedConnection
	// FlowCapacity is how many inbound connections the link tracks before the oldest go.
	FlowCapacity int
	// NATEntries and NATCapacity are the connections of the masquerade of the network, of
	// all its guests, and how many it maps. Zero without one.
	NATEntries  int
	NATCapacity int
	// LearnedSources are the addresses that the guest of a bridged link learned.
	LearnedSources []string
}

// RoutedConnection is a connection that a routed link or its masquerade tracks.
type RoutedConnection struct {
	// Masquerade is true for a connection of the guest through the masquerade, and false
	// for one that a peer opened to the guest.
	Masquerade bool
	Protocol   string
	Guest      string
	Peer       string
	NATPort    uint16
	Idle       time.Duration
}

// RoutedEvent is a packet that a routed link dropped.
type RoutedEvent struct {
	Time        time.Time
	Reason      string
	Direction   string
	Protocol    string
	Source      string
	Destination string
}

// RoutedPolicyInput is the egress policy of an interface on a routed network.
type RoutedPolicyInput struct {
	// VMID is the microVM of the interface.
	VMID models.VMID
	// Network is the name of the routed network.
	Network string
	// HostDeviceName is the primary of the link.
	HostDeviceName string
	// Policy is the policy of the spec of the interface. Nil is the policy of the network.
	Policy *models.EgressPolicy
}

type RoutedAttachInput struct {
	// VMID is the microVM of the interface.
	VMID models.VMID
	// Network is the name of the routed network.
	Network string
	// Address is the address of the guest, with the prefix length of the API, which the
	// link ignores. Empty asks a network that allocates for one.
	Address models.IPAddressCIDR
	// MAC is the MAC address of the guest. Empty means a generated one.
	MAC string
	// Shared are virtual IPs that the guest may send from (ADR 1436).
	Shared []string
	// Routed are prefixes that the guest routes, which the network routes to it.
	Routed []string
	// Policy is the egress policy of the spec of the interface, which an adopted link gets
	// whatever its rules were. Nil is the policy of the network, or the one recorded.
	Policy *models.EgressPolicy
	// RateLimit is the rate limit of the spec of the interface, which an adopted link gets
	// whatever it had. Nil is none.
	RateLimit *models.RateLimit
	// PortForwards are ports of the masquerade of the network forwarded to the guest.
	PortForwards []models.PortForward
	// LearnPrefixes are prefixes of a bridged network that the guest may learn addresses of.
	LearnPrefixes []string
	// Address6 is the IPv6 address that the network allocated the guest first, recorded.
	// Empty allocates one for a new guest of a network with an IPv6 prefix.
	Address6 string
	// RepliesOnly is what the guest got first, recorded: whether it gets replies only.
	RepliesOnly bool
	// AddressGateway is the gateway of the address in the API, if it gives one. It must be
	// the gateway of the network.
	AddressGateway string
	// Nameservers are the DNS servers of the address. Empty means those of the network.
	Nameservers []string
	// Recorded is true when the interface was attached before: Gateway, MTU, Egress and
	// Nameservers are then those it got, for the life of the microVM, empty or not, and the
	// network does not change them.
	Recorded   bool
	Gateway    string
	MTU        int
	Egress     string
	Masquerade bool
	// CallerNetworkConfig is true when flintlockd does not write the network-config of the
	// guest. The guest must then configure itself with DHCP, which needs a network with a
	// gateway.
	CallerNetworkConfig bool
}

type RoutedAttachment struct {
	// HostDeviceName is the name of the netkit primary on the host.
	HostDeviceName string
	// Index is the index of the netkit primary on the host.
	Index int
	// Namespace is the path of the network namespace of the microVM.
	Namespace string
	// TapName is the name of the tap in Namespace.
	TapName string
	// MAC is the MAC address of the guest.
	MAC string
	// RouteMTU is the MTU of the guest, or 0 for the MTU of the link.
	RouteMTU int
	// Gateway is the IPv4 gateway of the guest with the prefix of the link, or empty for the
	// link-local gateway.
	Gateway string
	// Egress is the egress policy of the guest, or empty for the default policy.
	Egress string
	// Nameservers are the DNS servers of the guest.
	Nameservers []string
	// Address is the address that the network allocated, with its prefix, or empty for an
	// interface with an address of its own.
	Address string
	// Masquerade is true when the guest reaches the outside through the masquerade of its
	// network.
	Masquerade bool
	// Address6 is the IPv6 address that the network allocated, without a prefix, or empty.
	Address6 string
	// RepliesOnly is true when the guest gets only replies to the connections it opened.
	RepliesOnly bool
	// Bridged is true when the link is a port of the bridge of a bridged network: the guest
	// has the neighbours of its segment, and Gateway is the router of the segment.
	Bridged bool
}

type RoutedDetachInput struct {
	// VMID is the microVM of the interface.
	VMID models.VMID
	// HostDeviceName is the name of the netkit primary on the host.
	HostDeviceName string
	// Namespace is the path of the network namespace of the microVM.
	Namespace string
}

type IfaceCreateInput struct {
	// DeviceName is the name of the network interface to create on the host.
	DeviceName string
	// Type is the type of network interface to create.
	Type models.IfaceType
	// MAC allows the specifying of a specific MAC address to use for the interface. If
	// not supplied a autogenerated MAC address will be used.
	MAC string
	// Attach indicates if this device should be attached to the parent bridge. Only applicable to TAP devices.
	Attach bool
	// BridgeName is the name of the bridge to attach to. Only if this is a tap device and attach is true.
	BridgeName string
}

type IfaceDetails struct {
	// DeviceName is the name of the network interface created on the host.
	DeviceName string
	// Type is the type of network interface created.
	Type models.IfaceType
	// MAC is the MAC address of the created interface.
	MAC string
	// Index is the network interface index on the host.
	Index int
}

type DeleteIfaceInput struct {
	// DeviceName is the name of the network interface to delete from the host.
	DeviceName string
}

// DiskService is a port for a service that creates disk images.
type DiskService interface {
	// Create will create a new disk.
	Create(ctx context.Context, input DiskCreateInput) error
}

// DiskType represents the type of disk.
type DiskType int

const (
	// DiskTypeFat32 is a FAT32 compatible filesystem.
	DiskTypeFat32 DiskType = iota
	// DiskTypeISO9660 is an iso filesystem.
	DiskTypeISO9660
)

// DiskCreateInput are the input options for creating a disk.
type DiskCreateInput struct {
	// Path is the filesystem path of where to create the disk.
	Path string
	// Size is how big the disk should be. It uses human readable formats
	// such as 8Mb, 10Kb.
	Size string
	// VolumeName is the name to give to the volume.
	VolumeName string
	// Type is the type of disk to create.
	Type DiskType
	// Files are the files to create in the new disk.
	Files []DiskFile
	// Overwrite specifies if the image file already exists whether
	// we should overwrite it or return an error.
	Overwrite bool
}

// DiskFile represents a file to create in a disk.
type DiskFile struct {
	// Path is the path in the disk image for the file.
	Path string
	// ContentBase64 is the content of the file encoded as base64.
	ContentBase64 string
}

// Create VirtioFSInput are the input options for creating a disk.
type VirtioFSCreateInput struct {
	Path string
}

type VirtioFSDeleteInput struct {
	Path string
}

// VirtiofsService is the port definition for a VirtioFS service.
type VirtioFSService interface {
	// Create will create a new virtiofs share.
	Create(ctx context.Context, vmid *models.VMID, input VirtioFSCreateInput) (*models.Mount, error)
	Delete(ctx context.Context, vmid *models.VMID) error
	HasVirtioFSDProcess(ctx context.Context, vmid *models.VMID) (bool, error)
}

// VolumeService provisions the drives of a volume in VolumeModeOverlay: a
// link to the shared read-only base and a writable disk for the microvm.
type VolumeService interface {
	// Create provisions the drives of an overlay volume for a microvm. It is
	// idempotent: a writable disk that exists is kept, and a base link that
	// resolves to the base of the image is kept.
	Create(ctx context.Context, input VolumeCreateInput) (*VolumeMounts, error)
	// Release removes the writable disk and the base link of a microvm. It is
	// idempotent: files that are already gone are a success. It also removes
	// bases that no microvm links to and whose last use is older than the
	// retention period.
	Release(ctx context.Context, ref VolumeRef) error
}

// VolumeRef names one volume of one microvm.
type VolumeRef struct {
	// VMID is the identifier of the microvm.
	VMID models.VMID
	// VolumeID is the identifier of the volume in the spec.
	VolumeID string
}

// VolumeCreateInput is the input of VolumeService.Create.
type VolumeCreateInput struct {
	VolumeRef
	// ImageRef is the OCI image the base is built from.
	ImageRef string
	// SizeMB is the size of the writable disk in megabytes. Zero selects the
	// daemon default.
	SizeMB int32
	// Owner is the owner of the image content, used for the containerd lease.
	Owner string
}

// VolumeMounts is the output of VolumeService.Create.
type VolumeMounts struct {
	// BaseMount is the mount of the read-only base. Its type is MountTypeFile.
	BaseMount models.Mount
	// RWMount is the mount of the writable disk. Its type is MountTypeFile.
	RWMount models.Mount
	// BaseDigest is the sha256 of the base file in hex.
	BaseDigest string
}
