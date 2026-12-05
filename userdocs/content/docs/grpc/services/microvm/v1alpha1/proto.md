---
title: microvm.services.api.v1alpha1
editURL: https://github.com/liquidmetal-dev/flintlock/edit/main/api/services/microvm/v1alpha1/microvms.proto
---
<a name="top"></a>

## Table of Contents

- [services/microvm/v1alpha1/microvms.proto](#services_microvm_v1alpha1_microvms-proto)
    - [Connection](#microvm-services-api-v1alpha1-Connection)
    - [CreateMicroVMRequest](#microvm-services-api-v1alpha1-CreateMicroVMRequest)
    - [CreateMicroVMRequest.MetadataEntry](#microvm-services-api-v1alpha1-CreateMicroVMRequest-MetadataEntry)
    - [CreateMicroVMResponse](#microvm-services-api-v1alpha1-CreateMicroVMResponse)
    - [DeleteMicroVMRequest](#microvm-services-api-v1alpha1-DeleteMicroVMRequest)
    - [GetMicroVMRequest](#microvm-services-api-v1alpha1-GetMicroVMRequest)
    - [GetMicroVMResponse](#microvm-services-api-v1alpha1-GetMicroVMResponse)
    - [GetNetworkStateRequest](#microvm-services-api-v1alpha1-GetNetworkStateRequest)
    - [GetNetworkStateResponse](#microvm-services-api-v1alpha1-GetNetworkStateResponse)
    - [GuestAgentServiceInfo](#microvm-services-api-v1alpha1-GuestAgentServiceInfo)
    - [InterfaceNetworkState](#microvm-services-api-v1alpha1-InterfaceNetworkState)
    - [InterfaceNetworkState.CountersEntry](#microvm-services-api-v1alpha1-InterfaceNetworkState-CountersEntry)
    - [ListMessage](#microvm-services-api-v1alpha1-ListMessage)
    - [ListMicroVMsRequest](#microvm-services-api-v1alpha1-ListMicroVMsRequest)
    - [ListMicroVMsResponse](#microvm-services-api-v1alpha1-ListMicroVMsResponse)
    - [NetworkEvent](#microvm-services-api-v1alpha1-NetworkEvent)
    - [ServerInfoResponse](#microvm-services-api-v1alpha1-ServerInfoResponse)
    - [UpdateNetworkPolicyRequest](#microvm-services-api-v1alpha1-UpdateNetworkPolicyRequest)
    - [UpdateNetworkPolicyResponse](#microvm-services-api-v1alpha1-UpdateNetworkPolicyResponse)
    - [VersionInfo](#microvm-services-api-v1alpha1-VersionInfo)
    - [WatchNetworkEventsRequest](#microvm-services-api-v1alpha1-WatchNetworkEventsRequest)
  
    - [Connection.Kind](#microvm-services-api-v1alpha1-Connection-Kind)
  
    - [MicroVM](#microvm-services-api-v1alpha1-MicroVM)
  
- [Scalar Value Types](#scalar-value-types)



<a name="services_microvm_v1alpha1_microvms-proto"></a>
<p align="right"><a href="#top">Top</a></p>

## services/microvm/v1alpha1/microvms.proto



<a name="microvm-services-api-v1alpha1-Connection"></a>

### Connection
Connection is a connection that a link or a masquerade tracks.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| kind | [Connection.Kind](#microvm-services-api-v1alpha1-Connection-Kind) |  |  |
| protocol | [string](#string) |  | Protocol is tcp, udp, icmp or ipv6-icmp. |
| guest | [string](#string) |  | Guest is the address and port of the guest, or the echo id of ICMP. |
| peer | [string](#string) |  | Peer is the address and port of the other end. |
| nat_port | [uint32](#uint32) |  | NatPort is the port of the masquerade, for MASQUERADE. |
| idle_ms | [int64](#int64) |  | IdleMs is the time since the last packet of the connection, in milliseconds. |






<a name="microvm-services-api-v1alpha1-CreateMicroVMRequest"></a>

### CreateMicroVMRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVMSpec](#flintlock-types-MicroVMSpec) |  |  |
| metadata | [CreateMicroVMRequest.MetadataEntry](#microvm-services-api-v1alpha1-CreateMicroVMRequest-MetadataEntry) | repeated |  |






<a name="microvm-services-api-v1alpha1-CreateMicroVMRequest-MetadataEntry"></a>

### CreateMicroVMRequest.MetadataEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [google.protobuf.Any](#google-protobuf-Any) |  |  |






<a name="microvm-services-api-v1alpha1-CreateMicroVMResponse"></a>

### CreateMicroVMResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVM](#flintlock-types-MicroVM) |  |  |






<a name="microvm-services-api-v1alpha1-DeleteMicroVMRequest"></a>

### DeleteMicroVMRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| uid | [string](#string) |  |  |






<a name="microvm-services-api-v1alpha1-GetMicroVMRequest"></a>

### GetMicroVMRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| uid | [string](#string) |  |  |






<a name="microvm-services-api-v1alpha1-GetMicroVMResponse"></a>

### GetMicroVMResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVM](#flintlock-types-MicroVM) |  |  |






<a name="microvm-services-api-v1alpha1-GetNetworkStateRequest"></a>

### GetNetworkStateRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| uid | [string](#string) |  | Uid is the UID of the microVM. |






<a name="microvm-services-api-v1alpha1-GetNetworkStateResponse"></a>

### GetNetworkStateResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| interfaces | [InterfaceNetworkState](#microvm-services-api-v1alpha1-InterfaceNetworkState) | repeated |  |






<a name="microvm-services-api-v1alpha1-GuestAgentServiceInfo"></a>

### GuestAgentServiceInfo
GuestAgentServiceInfo describes an optional gRPC service that shares the
main API listener. address is only populated when enabled is true.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| enabled | [bool](#bool) |  |  |
| address | [string](#string) |  |  |






<a name="microvm-services-api-v1alpha1-InterfaceNetworkState"></a>

### InterfaceNetworkState
InterfaceNetworkState is what the link of an interface keeps of its traffic.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| device_id | [string](#string) |  | DeviceId is the device_id of the interface. |
| network | [string](#string) |  | Network is the network of the interface. |
| counters | [InterfaceNetworkState.CountersEntry](#microvm-services-api-v1alpha1-InterfaceNetworkState-CountersEntry) | repeated | Counters are the counters of the link by name, such as out_drop_denied, and the bytes that the guest sent (out_bytes) and got (in_bytes). |
| connections | [Connection](#microvm-services-api-v1alpha1-Connection) | repeated | Connections are those that the link and the masquerade of its network track. |
| flow_capacity | [uint32](#uint32) |  | FlowCapacity is how many inbound connections the link tracks before the oldest go. |
| nat_entries | [uint32](#uint32) |  | NatEntries and NatCapacity are the connections that the masquerade of the network maps, of all its guests, and how many it maps before the oldest go. Zero without one. |
| nat_capacity | [uint32](#uint32) |  |  |
| learned_addresses | [string](#string) | repeated | LearnedAddresses are the addresses that the guest of a bridged interface learned and may send from (ADR 1438). |






<a name="microvm-services-api-v1alpha1-InterfaceNetworkState-CountersEntry"></a>

### InterfaceNetworkState.CountersEntry



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [uint64](#uint64) |  |  |






<a name="microvm-services-api-v1alpha1-ListMessage"></a>

### ListMessage



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVM](#flintlock-types-MicroVM) |  |  |






<a name="microvm-services-api-v1alpha1-ListMicroVMsRequest"></a>

### ListMicroVMsRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| namespace | [string](#string) |  |  |
| name | [string](#string) | optional |  |






<a name="microvm-services-api-v1alpha1-ListMicroVMsResponse"></a>

### ListMicroVMsResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVM](#flintlock-types-MicroVM) | repeated |  |






<a name="microvm-services-api-v1alpha1-NetworkEvent"></a>

### NetworkEvent
NetworkEvent is a packet that the link of an interface dropped.


| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| device_id | [string](#string) |  | DeviceId is the device_id of the interface. |
| time_unix_nano | [int64](#int64) |  | TimeUnixNano is when the link dropped the packet. |
| reason | [string](#string) |  | Reason is the counter of the drop, such as out_drop_denied. |
| direction | [string](#string) |  | Direction is out for what the guest sends, in for what the host sends to it, and tap for a frame that the link dropped before it was IP. |
| protocol | [string](#string) |  | Protocol, Source and Destination are those of the packet; empty for a frame. |
| source | [string](#string) |  |  |
| destination | [string](#string) |  |  |






<a name="microvm-services-api-v1alpha1-ServerInfoResponse"></a>

### ServerInfoResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| version | [VersionInfo](#microvm-services-api-v1alpha1-VersionInfo) |  |  |
| uptime | [google.protobuf.Duration](#google-protobuf-Duration) |  |  |
| exec | [GuestAgentServiceInfo](#microvm-services-api-v1alpha1-GuestAgentServiceInfo) |  |  |
| ssh_proxy | [GuestAgentServiceInfo](#microvm-services-api-v1alpha1-GuestAgentServiceInfo) |  |  |






<a name="microvm-services-api-v1alpha1-UpdateNetworkPolicyRequest"></a>

### UpdateNetworkPolicyRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| uid | [string](#string) |  | Uid is the UID of the microVM. |
| device_id | [string](#string) |  | DeviceId is the device_id of the interface. |
| egress | [flintlock.types.EgressPolicy](#flintlock-types-EgressPolicy) | optional | Egress is the new egress policy of the interface. Mode NETWORK goes back to the policy of the network. Without it, the policy stays as it is. |
| rate_limit | [flintlock.types.RateLimit](#flintlock-types-RateLimit) | optional | RateLimit is the new rate limit of the interface; one of zeros lifts it. Without it, the rate limit stays as it is. |






<a name="microvm-services-api-v1alpha1-UpdateNetworkPolicyResponse"></a>

### UpdateNetworkPolicyResponse



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| microvm | [flintlock.types.MicroVM](#flintlock-types-MicroVM) |  |  |






<a name="microvm-services-api-v1alpha1-VersionInfo"></a>

### VersionInfo



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| version | [string](#string) |  |  |
| build_date | [string](#string) |  |  |
| commit_hash | [string](#string) |  |  |






<a name="microvm-services-api-v1alpha1-WatchNetworkEventsRequest"></a>

### WatchNetworkEventsRequest



| Field | Type | Label | Description |
| ----- | ---- | ----- | ----------- |
| uid | [string](#string) |  | Uid is the UID of the microVM. |





 <!-- end messages -->


<a name="microvm-services-api-v1alpha1-Connection-Kind"></a>

### Connection.Kind


| Name | Number | Description |
| ---- | ------ | ----------- |
| INBOUND | 0 | INBOUND is a connection that a peer opened to the guest. |
| MASQUERADE | 1 | MASQUERADE is a connection of the guest through the masquerade of its network. |


 <!-- end enums -->

 <!-- end HasExtensions -->


<a name="microvm-services-api-v1alpha1-MicroVM"></a>

### MicroVM
MicroVM providers a service to create and manage the lifecycle of microvms.

| Method Name | Request Type | Response Type | Description |
| ----------- | ------------ | ------------- | ------------|
| CreateMicroVM | [CreateMicroVMRequest](#microvm-services-api-v1alpha1-CreateMicroVMRequest) | [CreateMicroVMResponse](#microvm-services-api-v1alpha1-CreateMicroVMResponse) |  |
| DeleteMicroVM | [DeleteMicroVMRequest](#microvm-services-api-v1alpha1-DeleteMicroVMRequest) | [.google.protobuf.Empty](#google-protobuf-Empty) |  |
| GetMicroVM | [GetMicroVMRequest](#microvm-services-api-v1alpha1-GetMicroVMRequest) | [GetMicroVMResponse](#microvm-services-api-v1alpha1-GetMicroVMResponse) |  |
| ListMicroVMs | [ListMicroVMsRequest](#microvm-services-api-v1alpha1-ListMicroVMsRequest) | [ListMicroVMsResponse](#microvm-services-api-v1alpha1-ListMicroVMsResponse) |  |
| ListMicroVMsStream | [ListMicroVMsRequest](#microvm-services-api-v1alpha1-ListMicroVMsRequest) | [ListMessage](#microvm-services-api-v1alpha1-ListMessage) stream |  |
| GetNetworkState | [GetNetworkStateRequest](#microvm-services-api-v1alpha1-GetNetworkStateRequest) | [GetNetworkStateResponse](#microvm-services-api-v1alpha1-GetNetworkStateResponse) | UpdateNetworkPolicy changes the egress policy or the rate limit of an interface of a microVM on a network while it runs, those that the request has. The microVM keeps them, and its link gets them when flintlockd reconciles the microVM. GetNetworkState returns what the links of the interfaces of a microVM on networks keep of their traffic: counters, and the connections that they track. |
| WatchNetworkEvents | [WatchNetworkEventsRequest](#microvm-services-api-v1alpha1-WatchNetworkEventsRequest) | [NetworkEvent](#microvm-services-api-v1alpha1-NetworkEvent) stream | WatchNetworkEvents streams the packets that the links of the interfaces of a microVM on networks drop, as they drop them. A link sends at most a few hundred events a second; its counters count the rest. |
| UpdateNetworkPolicy | [UpdateNetworkPolicyRequest](#microvm-services-api-v1alpha1-UpdateNetworkPolicyRequest) | [UpdateNetworkPolicyResponse](#microvm-services-api-v1alpha1-UpdateNetworkPolicyResponse) |  |
| ServerInfo | [.google.protobuf.Empty](#google-protobuf-Empty) | [ServerInfoResponse](#microvm-services-api-v1alpha1-ServerInfoResponse) |  |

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

