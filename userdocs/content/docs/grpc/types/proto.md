---
title: flintlock.types
editURL: https://github.com/liquidmetal-dev/flintlock/edit/main/api/types/microvm.proto
---
<a name="top"></a>

## Table of Contents

- [types/microvm.proto](#types_microvm-proto)
    - [Balloon](#flintlock-types-Balloon)
    - [CPUConfig](#flintlock-types-CPUConfig)
    - [ContainerVolumeSource](#flintlock-types-ContainerVolumeSource)
    - [EgressPolicy](#flintlock-types-EgressPolicy)
    - [EgressRule](#flintlock-types-EgressRule)
    - [Initrd](#flintlock-types-Initrd)
    - [Kernel](#flintlock-types-Kernel)
    - [Kernel.CmdlineEntry](#flintlock-types-Kernel-CmdlineEntry)
    - [MicroVM](#flintlock-types-MicroVM)
    - [MicroVMSpec](#flintlock-types-MicroVMSpec)
    - [MicroVMSpec.LabelsEntry](#flintlock-types-MicroVMSpec-LabelsEntry)
    - [MicroVMSpec.MetadataEntry](#flintlock-types-MicroVMSpec-MetadataEntry)
    - [MicroVMStatus](#flintlock-types-MicroVMStatus)
    - [MicroVMStatus.NetworkInterfacesEntry](#flintlock-types-MicroVMStatus-NetworkInterfacesEntry)
    - [MicroVMStatus.VolumesEntry](#flintlock-types-MicroVMStatus-VolumesEntry)
    - [Mount](#flintlock-types-Mount)
    - [NetworkInterface](#flintlock-types-NetworkInterface)
    - [NetworkInterfaceStatus](#flintlock-types-NetworkInterfaceStatus)
    - [NetworkOverrides](#flintlock-types-NetworkOverrides)
    - [PortForward](#flintlock-types-PortForward)
    - [PortRange](#flintlock-types-PortRange)
    - [RateLimit](#flintlock-types-RateLimit)
    - [StaticAddress](#flintlock-types-StaticAddress)
    - [VirtioFSVolumeSource](#flintlock-types-VirtioFSVolumeSource)
    - [Volume](#flintlock-types-Volume)
    - [VolumeSource](#flintlock-types-VolumeSource)
    - [VolumeStatus](#flintlock-types-VolumeStatus)
  
    - [EgressPolicy.Mode](#flintlock-types-EgressPolicy-Mode)
    - [MicroVMStatus.MicroVMState](#flintlock-types-MicroVMStatus-MicroVMState)
    - [Mount.MountType](#flintlock-types-Mount-MountType)
    - [NetworkInterface.IfaceType](#flintlock-types-NetworkInterface-IfaceType)
    - [PortRange.Protocol](#flintlock-types-PortRange-Protocol)
    - [VolumeMode](#flintlock-types-VolumeMode)
  
- [Scalar Value Types](#scalar-value-types)



<a name="types_microvm-proto"></a>
<p align="right"><a href="#top">Top</a></p>

## types/microvm.proto



<a name="flintlock-types-Balloon"></a>

### Balloon
Balloon represents the configuration of a microvm's memory balloon device.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| free_page_reporting | [bool](#bool) |  | FreePageReporting, when true, makes the guest report the memory it frees, and the VMM returns that memory to the host. The guest kernel needs CONFIG_PAGE_REPORTING. |






<a name="flintlock-types-CPUConfig"></a>

### CPUConfig
CPUConfig represents CPU feature configuration for a microvm.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| features_to_enable | [string](#string) | repeated | FeaturesToEnable is a list of optional CPU features to enable. Supported by all providers, but the accepted values are provider specific (e.g. named features such as "amx" for Cloud Hypervisor, or numeric KVM capability IDs for Firecracker). The "!" prefix is reserved for KVMCapabilitiesToDisable and is not allowed here. |
| kvm_capabilities_to_disable | [string](#string) | repeated | KVMCapabilitiesToDisable is a list of KVM capability IDs to disable. Only supported by providers that declare the KVMCapabilitiesDisable capability (currently Firecracker only). |






<a name="flintlock-types-ContainerVolumeSource"></a>

### ContainerVolumeSource
ContainerVolumeSource represents the details of a volume coming from a OCI image.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| image | [string](#string) |  | Image specifies the conatiner image to use for the volume. |






<a name="flintlock-types-EgressPolicy"></a>

### EgressPolicy
EgressPolicy is what a guest may send to (ADR 1433). The DNS servers of the guest stay
reachable on UDP and TCP port 53 with any mode but NONE, and the metadata services of
cloud providers are always blocked.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| mode | [EgressPolicy.Mode](#flintlock-types-EgressPolicy-Mode) |  |  |
| allow | [EgressRule](#flintlock-types-EgressRule) | repeated | Allow are destinations that the guest may reach: the only ones with ALLOW, exceptions to the denied ranges with INTERNET. |
| deny | [string](#string) | repeated | Deny are prefixes that the guest may not reach, replies included. |






<a name="flintlock-types-EgressRule"></a>

### EgressRule
EgressRule is a destination of an egress policy: a prefix, or a name.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| prefix | [string](#string) |  | Prefix is the destination, in CIDR notation. |
| fqdn | [string](#string) |  | Fqdn is the destination by name, such as api.example.com, or *.example.com for the names under it, in place of a prefix. The guest reaches the addresses that it resolves the name to, through the DNS proxy of its network, until their time to live runs out. |
| ports | [PortRange](#flintlock-types-PortRange) | repeated | Ports limit the rule to these ports. None means every protocol and port. |






<a name="flintlock-types-Initrd"></a>

### Initrd
Initrd represents the configuration for the initial ramdisk.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| image | [string](#string) |  | Image is the container image to use. |
| filename | [string](#string) | optional | Filename is used to specify the name of the kernel file in the Image. Defaults to initrd |






<a name="flintlock-types-Kernel"></a>

### Kernel
Kernel represents the configuration for a kernel.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| image | [string](#string) |  | Image is the container image to use. |
| cmdline | [Kernel.CmdlineEntry](#flintlock-types-Kernel-CmdlineEntry) | repeated | Cmdline is the additional kernel command line args. Each provider has its own recommended list, they will be used automatically. This field is for additional values. |
| filename | [string](#string) | optional | Filename is used to specify the name of the kernel file in the Image. |
| add_network_config | [bool](#bool) |  | AddNetworkConfig if set to true indicates that the network-config kernel argument should be generated. |






<a name="flintlock-types-Kernel-CmdlineEntry"></a>

### Kernel.CmdlineEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |






<a name="flintlock-types-MicroVM"></a>

### MicroVM
MicroVM represents a microvm machine that is created via a provider.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| version | [int32](#int32) |  |  |
| spec | [MicroVMSpec](#flintlock-types-MicroVMSpec) |  | Spec is the specification of the microvm. |
| status | [MicroVMStatus](#flintlock-types-MicroVMStatus) |  | Status is the runtime status of the microvm. |






<a name="flintlock-types-MicroVMSpec"></a>

### MicroVMSpec
MicroVMSpec represents the specification for a microvm.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| id | [string](#string) |  | ID is the identifier of the microvm. If this empty at creation time a ID will be automatically generated. |
| namespace | [string](#string) |  | Namespace is the name of the namespace the microvm belongs to. |
| labels | [MicroVMSpec.LabelsEntry](#flintlock-types-MicroVMSpec-LabelsEntry) | repeated | Labels allows you to include extra data for the microvms. |
| vcpu | [int32](#int32) |  | VCPU specifies how many vcpu the machine will be allocated. |
| memory_in_mb | [int32](#int32) |  | MemoryInMb is the amount of memory in megabytes that the machine will be allocated. |
| kernel | [Kernel](#flintlock-types-Kernel) |  | Kernel is the details of the kernel to use . |
| initrd | [Initrd](#flintlock-types-Initrd) | optional | Initrd is the optional details of the initial ramdisk. |
| root_volume | [Volume](#flintlock-types-Volume) |  | RootVolume specifies the root volume mount for the MicroVM. |
| additional_volumes | [Volume](#flintlock-types-Volume) | repeated | AdditionalVolumes specifies the volumes to be attached to the microvm. |
| interfaces | [NetworkInterface](#flintlock-types-NetworkInterface) | repeated | Interfaces specifies the network interfaces to be attached to the microvm. Device names on the guest machine are determined by the order defined in the list starting from eth1, eth2, ..., ethN. |
| metadata | [MicroVMSpec.MetadataEntry](#flintlock-types-MicroVMSpec-MetadataEntry) | repeated | Metadata allows you to specify data to be added to the metadata service. The key is the name of the metadata item and the value is the base64 encoded contents of the metadata. |
| created_at | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | CreatedAt indicates the time the microvm was created at. |
| updated_at | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | UpdatedAt indicates the time the microvm was last updated. |
| deleted_at | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | DeletedAt indicates the time the microvm was marked as deleted. |
| uid | [string](#string) | optional | UID is a globally unique identifier of the microvm. |
| provider | [string](#string) | optional | Provider allows you to specify the name of the microvm provider to use. If this isn't supplied then the default provider will be used. |
| allow_guest_agent | [bool](#bool) |  | AllowGuestAgent, when true, attaches a vsock device to the microvm so the in-guest guest-agent (https://github.com/liquidmetal-dev/guest-agent) can communicate with the host. |
| cpu_config | [CPUConfig](#flintlock-types-CPUConfig) | optional | CPUConfig allows you to customise the CPU features presented to the guest. Support and semantics vary by provider. |
| balloon | [Balloon](#flintlock-types-Balloon) | optional | Balloon, when set, attaches a memory balloon device to the microvm. The balloon starts empty and deflates when the guest runs out of memory. |






<a name="flintlock-types-MicroVMSpec-LabelsEntry"></a>

### MicroVMSpec.LabelsEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |






<a name="flintlock-types-MicroVMSpec-MetadataEntry"></a>

### MicroVMSpec.MetadataEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |






<a name="flintlock-types-MicroVMStatus"></a>

### MicroVMStatus
MicroVMStatus contains the runtime status of the microvm.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| state | [MicroVMStatus.MicroVMState](#flintlock-types-MicroVMStatus-MicroVMState) |  | State stores information about the last known state of the vm and the spec. |
| volumes | [MicroVMStatus.VolumesEntry](#flintlock-types-MicroVMStatus-VolumesEntry) | repeated | Volumes holds the status of the volumes. |
| kernel_mount | [Mount](#flintlock-types-Mount) |  | KernelMount holds the status of the kernel mount point. |
| initrd_mount | [Mount](#flintlock-types-Mount) |  | InitrdMount holds the status of the initrd mount point. |
| network_interfaces | [MicroVMStatus.NetworkInterfacesEntry](#flintlock-types-MicroVMStatus-NetworkInterfacesEntry) | repeated | NetworkInterfaces holds the status of the network interfaces. |
| retry | [int32](#int32) |  | Retry is a counter about how many times we retried to reconcile. |
| vsock_path | [string](#string) |  | VsockPath is the host unix-domain socket path for the guest-agent vsock device. Empty unless allow_guest_agent is set on the spec. Use with the vsock-connect host helper. |






<a name="flintlock-types-MicroVMStatus-NetworkInterfacesEntry"></a>

### MicroVMStatus.NetworkInterfacesEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [NetworkInterfaceStatus](#flintlock-types-NetworkInterfaceStatus) |  |  |






<a name="flintlock-types-MicroVMStatus-VolumesEntry"></a>

### MicroVMStatus.VolumesEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [VolumeStatus](#flintlock-types-VolumeStatus) |  |  |






<a name="flintlock-types-Mount"></a>

### Mount
Mount represents a volume mount point.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| type | [Mount.MountType](#flintlock-types-Mount-MountType) |  | Type specifies the type of the mount (e.g. device or directory). |
| source | [string](#string) |  | Source is the location of the mounted volume. |






<a name="flintlock-types-NetworkInterface"></a>

### NetworkInterface



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| device_id | [string](#string) |  | DeviceID is the ID of the interface. If guest_mac is not set, this value is also used to match the interface by name inside the guest, so it effectively becomes the guest interface name. Do not set this to `eth0`: Firecracker reserves that name for its own use, which causes a misleading network-interfaces error when creating the microvm. Use a different device_id (e.g. `eth1`) or set guest_mac to match by MAC address instead. |
| type | [NetworkInterface.IfaceType](#flintlock-types-NetworkInterface-IfaceType) |  | IfaceType specifies the type of network interface to create for use by the guest. |
| guest_mac | [string](#string) | optional | GuestMAC allows the specifying of a specifi MAC address to use for the interface. If not supplied a autogenerated MAC address will be used. |
| address | [StaticAddress](#flintlock-types-StaticAddress) | optional | Address is an optional static IP address to manually assign to this interface. If not supplied then DHCP will be used. |
| overrides | [NetworkOverrides](#flintlock-types-NetworkOverrides) | optional | Overrides is optional overrides applicable for network configuration. |
| network | [string](#string) | optional | Network is the name of a network that the host defines (ADR 1440), such as a routed network of flintlockd. The interface joins it instead of a bridge: it must be a TAP interface without a bridge name in its overrides. |
| group | [string](#string) | optional | Group is the group of microVMs that may share addresses, such as the nodes of one cluster (ADR 1436). A shared address of one group is refused to the microVMs of another group on the same network of the host. |
| shared_addresses | [string](#string) | repeated | SharedAddresses are virtual IPs that the guest may send from, such as the endpoint of a control plane, which the microVMs of its group share (ADR 1436). Routes to them belong to whoever moves them, such as a routing agent of the host. They need a network and a group. |
| routed_prefixes | [string](#string) | repeated | RoutedPrefixes are prefixes that the guest routes and may send from, such as its pod network (ADR 1436). The network routes them to the guest. They need a network. |
| egress | [EgressPolicy](#flintlock-types-EgressPolicy) | optional | Egress is the egress policy of the guest on its network, in place of the policy of the network. It needs a network. UpdateNetworkPolicy changes it while the microVM runs. |
| rate_limit | [RateLimit](#flintlock-types-RateLimit) | optional | RateLimit limits the traffic of the guest on its network. It needs a network. UpdateNetworkPolicy changes it while the microVM runs. |
| port_forwards | [PortForward](#flintlock-types-PortForward) | repeated | PortForwards are ports of the address of the masquerade of the network, which the connections that peers open to them reach ports of the guest through. They need a network with a masquerade, and an IPv4 address. |
| learn_prefixes | [string](#string) | repeated | LearnPrefixes are prefixes of a bridged network that the guest may learn addresses of, from DHCP or SLAAC of its segment, for a segment of one tenant (ADR 1438). An address that the guest claims becomes its own when it answers a probe of flintlockd for it. With them, the interface needs no address of its own. At most 16; they need a bridged network. |






<a name="flintlock-types-NetworkInterfaceStatus"></a>

### NetworkInterfaceStatus



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| host_device_name | [string](#string) |  | HostDeviceName is the name of the network interface used from the host. This will be a tuntap or macvtap interface. |
| index | [int32](#int32) |  | Index is the index of the network interface on the host. |
| mac_address | [string](#string) |  | MACAddress is the MAC address of the host interface. |
| address | [string](#string) |  | Address is the IPv4 address that the network of the interface allocated to the guest, with the prefix of the network, such as 100.64.0.2/16. It is empty for an interface with an address in its spec, or on a network that does not allocate. |
| address6 | [string](#string) |  | Address6 is the IPv6 address that the network of the interface allocated to the guest from its IPv6 prefix, as a /128, or empty. |






<a name="flintlock-types-NetworkOverrides"></a>

### NetworkOverrides
NetworkOverrides represents override values for a network interface.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| bridge_name | [string](#string) | optional | BridgeName is the name of the Linux bridge to attach TAP devices to. This overrides any value set at the overall flintlock level. |






<a name="flintlock-types-PortForward"></a>

### PortForward
PortForward forwards a port of the address of the masquerade of a network to a port of the
guest. A port of the address of the host must be outside its local port range and unused.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| protocol | [PortRange.Protocol](#flintlock-types-PortRange-Protocol) |  |  |
| port | [uint32](#uint32) |  | Port is the port of the masquerade. |
| guest_port | [uint32](#uint32) |  | GuestPort is the port of the guest. |






<a name="flintlock-types-PortRange"></a>

### PortRange
PortRange is a range of ports of a protocol.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| protocol | [PortRange.Protocol](#flintlock-types-PortRange-Protocol) |  |  |
| first | [uint32](#uint32) |  | First is the first port of the range. |
| last | [uint32](#uint32) |  | Last is the last port of the range. Zero means first. |






<a name="flintlock-types-RateLimit"></a>

### RateLimit
RateLimit limits the traffic of a guest; zero is no limit. Bandwidth is paced: a packet
leaves at the earliest time that the bandwidth allows, and one that would leave more than
two seconds ahead is dropped. Packets and new connections a second are token buckets that
hold a second of tokens, and drop what finds none.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| egress_bits_per_second | [uint64](#uint64) |  | EgressBitsPerSecond is the bandwidth that the guest sends at, at least 262144. |
| ingress_bits_per_second | [uint64](#uint64) |  | IngressBitsPerSecond is the bandwidth that the guest gets at, at least 262144. |
| egress_packets_per_second | [uint32](#uint32) |  | EgressPacketsPerSecond is the packets that the guest sends a second. |
| new_connections_per_second | [uint32](#uint32) |  | NewConnectionsPerSecond is the connections that the guest opens a second: TCP SYNs, and UDP and ICMP echo to a destination that it has not sent to lately. |






<a name="flintlock-types-StaticAddress"></a>

### StaticAddress
StaticAddress represents a static IPv4 or IPv6 address.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| address | [string](#string) |  | Address is the static IP address (IPv4 or IPv6) to assign to this interface. Must be CIDR notation. |
| gateway | [string](#string) | optional | Gateway is used to optionaly set the default gateway for IPv4 or IPv6. |
| nameservers | [string](#string) | repeated | Nameservers allows you to optionaly specify nameservers for the interface. |






<a name="flintlock-types-VirtioFSVolumeSource"></a>

### VirtioFSVolumeSource
VirtioFSVolumeSource represents the details of a volume which is a directory of the
host, shared with virtiofs.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| path | [string](#string) |  | Path on the host machine to pass through. |






<a name="flintlock-types-Volume"></a>

### Volume
Volume represents the configuration for a volume to be attached to a microvm.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| id | [string](#string) |  | ID is the uinique identifier of the volume. |
| is_read_only | [bool](#bool) |  | IsReadOnly specifies that the volume is to be mounted readonly. It is not supported for a virtiofs volume, and a spec that sets it for one is rejected. |
| mount_point | [string](#string) | optional | MountPoint allows you to optionally specify a mount point for the volume. This only applies to additional volumes and it will use cloud-init to mount the volumes. A virtiofs volume is mounted by its tag with the virtiofs filesystem type, which the guest kernel has to support. |
| source | [VolumeSource](#flintlock-types-VolumeSource) |  | Source is where the volume will be sourced from. |
| partition_id | [string](#string) | optional | PartitionID is the uuid of the boot partition. |
| size_in_mb | [int32](#int32) | optional | Size is the size to resize this volume to. In overlay mode it is the size of the writable disk, and the minimum is 64 MB. |
| mode | [VolumeMode](#flintlock-types-VolumeMode) |  | Mode selects how the volume is provisioned. The default is FULL. Only the root volume can use OVERLAY, and a read-only root cannot use it.

TODO: add rate limiting |






<a name="flintlock-types-VolumeSource"></a>

### VolumeSource
VolumeSource is the source of a volume. Based loosely on the volumes in Kubernetes Pod specs.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| container_source | [string](#string) | optional | Container is used to specify a source of a volume as a OCI container. |
| virtiofs_source | [string](#string) | optional | Used for the virtiofs source path |






<a name="flintlock-types-VolumeStatus"></a>

### VolumeStatus



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| mount | [Mount](#flintlock-types-Mount) |  | Mount represents a volume mount point. In overlay mode it is the writable disk. |
| base_mount | [Mount](#flintlock-types-Mount) |  | BaseMount represents the mount point of the read-only base in overlay mode. It is unset in full mode. |
| base_digest | [string](#string) |  | BaseDigest is the sha256 digest of the base in overlay mode. It is empty in full mode. |





 <!-- end messages -->


<a name="flintlock-types-EgressPolicy-Mode"></a>

### EgressPolicy.Mode


| Name | Number | Description |
| ---- | ------ | ----------- |
| NETWORK | 0 | NETWORK is the policy of the network of the interface. |
| NONE | 1 | NONE drops everything that the guest sends. |
| INTERNET | 2 | INTERNET passes public destinations and drops ranges that are not globally reachable, but those of allow. |
| ALLOW | 3 | ALLOW passes the destinations of allow only. |



<a name="flintlock-types-MicroVMStatus-MicroVMState"></a>

### MicroVMStatus.MicroVMState


| Name | Number | Description |
| ---- | ------ | ----------- |
| PENDING | 0 |  |
| CREATED | 1 |  |
| FAILED | 2 |  |
| DELETING | 3 |  |



<a name="flintlock-types-Mount-MountType"></a>

### Mount.MountType


| Name | Number | Description |
| ---- | ------ | ----------- |
| DEV | 0 | DEV is a block device. |
| HOSTPATH | 1 | HOSTPATH is a directory on the host. |
| FILE | 2 | FILE is a file on the host, such as a disk image. |



<a name="flintlock-types-NetworkInterface-IfaceType"></a>

### NetworkInterface.IfaceType


| Name | Number | Description |
| ---- | ------ | ----------- |
| MACVTAP | 0 | MACVTAP represents a network interface that is macvtap. |
| TAP | 1 | TAP represents a network interface that is a tap. |



<a name="flintlock-types-PortRange-Protocol"></a>

### PortRange.Protocol


| Name | Number | Description |
| ---- | ------ | ----------- |
| TCP | 0 |  |
| UDP | 1 |  |



<a name="flintlock-types-VolumeMode"></a>

### VolumeMode
VolumeMode selects how a volume is provisioned.

| Name | Number | Description |
| ---- | ------ | ----------- |
| FULL | 0 | FULL provisions the volume as a full copy of the image in a containerd snapshot. |
| OVERLAY | 1 | OVERLAY provisions the volume as a shared read-only base built from the image, plus a writable disk for the microvm. The guest's init joins them with overlayfs. |


 <!-- end enums -->

 <!-- end HasExtensions -->

 <!-- end services -->



## Scalar Value Types

| .proto Type | Notes | C++ | Java | Python | Go | C# | PHP | Ruby |
| ----------- | ----- | --- | ---- | ------ | -- | -- | --- | ---- |
| <a name="double" /> double |  | double | double | float | float64 | double | float | Float |
| <a name="float" /> float |  | float | float | float | float32 | float | float | Float |
| <a name="int32" /> int32 | Uses variable-length encoding. Inefficient for encoding negative numbers – if your field is likely to have negative values, use sint32 instead. | int32 | int | int | int32 | int | integer | Bignum or Fixnum (as required) |
| <a name="int64" /> int64 | Uses variable-length encoding. Inefficient for encoding negative numbers – if your field is likely to have negative values, use sint64 instead. | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="uint32" /> uint32 | Uses variable-length encoding. | uint32 | int | int/long | uint32 | uint | integer | Bignum or Fixnum (as required) |
| <a name="uint64" /> uint64 | Uses variable-length encoding. | uint64 | long | int/long | uint64 | ulong | integer/string | Bignum or Fixnum (as required) |
| <a name="sint32" /> sint32 | Uses variable-length encoding. Signed int value. These more efficiently encode negative numbers than regular int32s. | int32 | int | int | int32 | int | integer | Bignum or Fixnum (as required) |
| <a name="sint64" /> sint64 | Uses variable-length encoding. Signed int value. These more efficiently encode negative numbers than regular int64s. | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="fixed32" /> fixed32 | Always four bytes. More efficient than uint32 if values are often greater than 2^28. | uint32 | int | int | uint32 | uint | integer | Bignum or Fixnum (as required) |
| <a name="fixed64" /> fixed64 | Always eight bytes. More efficient than uint64 if values are often greater than 2^56. | uint64 | long | int/long | uint64 | ulong | integer/string | Bignum |
| <a name="sfixed32" /> sfixed32 | Always four bytes. | int32 | int | int | int32 | int | integer | Bignum or Fixnum (as required) |
| <a name="sfixed64" /> sfixed64 | Always eight bytes. | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="bool" /> bool |  | bool | boolean | boolean | bool | bool | boolean | TrueClass/FalseClass |
| <a name="string" /> string | A string must always contain UTF-8 encoded or 7-bit ASCII text. | string | String | str/unicode | string | string | string | String (UTF-8) |
| <a name="bytes" /> bytes | May contain any arbitrary sequence of bytes. | string | ByteString | str | []byte | ByteString | string | String (ASCII-8BIT) |

