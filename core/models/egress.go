package models

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The egress modes of a policy.
const (
	// EgressNone drops everything that the guest sends.
	EgressNone = "none"
	// EgressInternet passes public destinations, and drops ranges that are not globally
	// reachable but those of Allow.
	EgressInternet = "internet"
	// EgressAllow passes the destinations of Allow only.
	EgressAllow = "allow"
)

// The protocols of a port range.
const (
	ProtocolTCP = "tcp"
	ProtocolUDP = "udp"
)

// ErrInvalidEgress is the error of an egress policy that is not valid.
var ErrInvalidEgress = errors.New("invalid egress policy")

// EgressPolicy is the egress policy of a guest on its network, in place of the policy of the
// network (ADR 1433).
type EgressPolicy struct {
	// Mode is EgressNone, EgressInternet or EgressAllow.
	Mode string `json:"mode"`
	// Allow are destinations that the guest may reach: the only ones with EgressAllow,
	// exceptions to the denied ranges with EgressInternet.
	Allow []EgressRule `json:"allow,omitempty"`
	// Deny are prefixes that the guest may not reach, replies included.
	Deny []string `json:"deny,omitempty"`
}

// EgressRule is a destination of an egress policy: a prefix, or a name.
type EgressRule struct {
	// Prefix is the destination, in CIDR notation.
	Prefix string `json:"prefix,omitempty"`
	// FQDN is the destination by name, such as api.example.com, or *.example.com for the
	// names under it. The guest reaches the addresses that it resolves the name to, through
	// the DNS proxy of its network, until their time to live runs out.
	FQDN string `json:"fqdn,omitempty"`
	// Ports limit the rule to these ports. None means every protocol and port.
	Ports []PortRange `json:"ports,omitempty"`
}

// PortRange is a range of ports of a protocol.
type PortRange struct {
	// Protocol is ProtocolTCP or ProtocolUDP.
	Protocol string `json:"protocol"`
	// First is the first port of the range.
	First uint16 `json:"first"`
	// Last is the last port of the range, not before First.
	Last uint16 `json:"last"`
}

// Validate checks the mode, prefixes and ports of the policy. The network of the guest
// checks the rest, such as the number of rules, when it applies the policy.
func (p *EgressPolicy) Validate() error {
	if p == nil {
		return nil
	}

	if !slices.Contains([]string{EgressNone, EgressInternet, EgressAllow}, p.Mode) {
		return fmt.Errorf("%w: mode %q", ErrInvalidEgress, p.Mode)
	}

	if p.Mode == EgressNone && (len(p.Allow) > 0 || len(p.Deny) > 0) {
		return fmt.Errorf("%w: mode none drops everything, so it takes no rules", ErrInvalidEgress)
	}

	for _, rule := range p.Allow {
		switch {
		case rule.FQDN != "" && rule.Prefix != "":
			return fmt.Errorf("%w: a rule has a prefix or a name, not both: %s %s", ErrInvalidEgress, rule.Prefix, rule.FQDN)
		case rule.FQDN != "":
			if !ValidFQDN(rule.FQDN) {
				return fmt.Errorf("%w: name %q", ErrInvalidEgress, rule.FQDN)
			}
		default:
			if err := validPrefix(rule.Prefix); err != nil {
				return err
			}
		}

		for _, ports := range rule.Ports {
			if ports.Protocol != ProtocolTCP && ports.Protocol != ProtocolUDP {
				return fmt.Errorf("%w: protocol %q of %s", ErrInvalidEgress, ports.Protocol, rule.Prefix)
			}

			if ports.First == 0 || ports.Last < ports.First {
				return fmt.Errorf("%w: ports %d-%d of %s", ErrInvalidEgress, ports.First, ports.Last, rule.Prefix)
			}
		}
	}

	for _, prefix := range p.Deny {
		if err := validPrefix(prefix); err != nil {
			return err
		}
	}

	return nil
}

// ValidFQDN reports whether a name of an egress rule is valid: lower-case labels of letters,
// digits and hyphens, the first of which may be *, for the names under the rest.
func ValidFQDN(name string) bool {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	if len(name) > 253 || len(labels) < 2 {
		return false
	}

	for i, label := range labels {
		if i == 0 && label == "*" {
			continue
		}

		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}

	return true
}

func validPrefix(value string) error {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix != prefix.Masked() {
		return fmt.Errorf("%w: prefix %q", ErrInvalidEgress, value)
	}

	return nil
}

// Clone returns a deep copy of the policy.
func (p *EgressPolicy) Clone() *EgressPolicy {
	if p == nil {
		return nil
	}

	clone := &EgressPolicy{Mode: p.Mode, Deny: slices.Clone(p.Deny)}
	for _, rule := range p.Allow {
		clone.Allow = append(clone.Allow, EgressRule{Prefix: rule.Prefix, FQDN: rule.FQDN, Ports: slices.Clone(rule.Ports)})
	}

	return clone
}

// Equal reports whether two policies are the same; nil is the policy of the network.
func (p *EgressPolicy) Equal(other *EgressPolicy) bool {
	if p == nil || other == nil {
		return p == nil && other == nil
	}

	return p.Mode == other.Mode && slices.Equal(p.Deny, other.Deny) &&
		slices.EqualFunc(p.Allow, other.Allow, func(a, b EgressRule) bool {
			return a.Prefix == b.Prefix && a.FQDN == b.FQDN && slices.Equal(a.Ports, b.Ports)
		})
}

// MinBitsPerSecond is the least bandwidth that a rate limit can have: a packet of 64 KiB then
// leaves within the two seconds that pacing looks ahead.
const MinBitsPerSecond = 64 << 10 * 8 / 2

// ErrInvalidRateLimit is the error of a rate limit that is not valid.
var ErrInvalidRateLimit = errors.New("invalid rate limit")

// RateLimit limits the traffic of a guest on its network; zero is no limit.
type RateLimit struct {
	// EgressBitsPerSecond is the bandwidth that the guest sends at.
	EgressBitsPerSecond uint64 `json:"egress_bits_per_second,omitempty"`
	// IngressBitsPerSecond is the bandwidth that the guest gets at.
	IngressBitsPerSecond uint64 `json:"ingress_bits_per_second,omitempty"`
	// EgressPacketsPerSecond is the packets that the guest sends a second.
	EgressPacketsPerSecond uint32 `json:"egress_packets_per_second,omitempty"`
	// NewConnectionsPerSecond is the connections that the guest opens a second.
	NewConnectionsPerSecond uint32 `json:"new_connections_per_second,omitempty"`
}

// Validate checks that a bandwidth is zero or enough for a packet within the pacing horizon.
func (r *RateLimit) Validate() error {
	if r == nil {
		return nil
	}

	for _, bits := range []uint64{r.EgressBitsPerSecond, r.IngressBitsPerSecond} {
		if bits != 0 && bits < MinBitsPerSecond {
			return fmt.Errorf("%w: a bandwidth of %d bits a second is less than %d", ErrInvalidRateLimit, bits, MinBitsPerSecond)
		}
	}

	return nil
}

// IsZero reports whether the rate limit limits nothing.
func (r *RateLimit) IsZero() bool {
	return r == nil || *r == RateLimit{}
}

// Clone returns a copy of the rate limit; nil for one that limits nothing.
func (r *RateLimit) Clone() *RateLimit {
	if r.IsZero() {
		return nil
	}

	clone := *r

	return &clone
}

// Equal reports whether two rate limits limit the same.
func (r *RateLimit) Equal(other *RateLimit) bool {
	if r.IsZero() || other.IsZero() {
		return r.IsZero() && other.IsZero()
	}

	return *r == *other
}

// NetworkPolicyUpdate is a change of the network policy of an interface: the egress policy,
// the rate limit, or both.
type NetworkPolicyUpdate struct {
	// SetEgress changes the egress policy to Egress; nil is the policy of the network.
	SetEgress bool
	Egress    *EgressPolicy
	// SetRateLimit changes the rate limit to RateLimit; nil lifts it.
	SetRateLimit bool
	RateLimit    *RateLimit
}

// ErrInvalidPortForward is the error of a port forward that is not valid.
var ErrInvalidPortForward = errors.New("invalid port forward")

// PortForward forwards a port of the address of the masquerade of a network to a port of the
// guest.
type PortForward struct {
	// Protocol is ProtocolTCP or ProtocolUDP.
	Protocol string `json:"protocol"`
	// Port is the port of the masquerade.
	Port uint16 `json:"port"`
	// GuestPort is the port of the guest.
	GuestPort uint16 `json:"guest_port"`
}

// ValidatePortForwards checks the protocols and ports of port forwards, and that no two have
// one port of the masquerade.
func ValidatePortForwards(forwards []PortForward) error {
	seen := map[PortForward]bool{}

	for _, forward := range forwards {
		if forward.Protocol != ProtocolTCP && forward.Protocol != ProtocolUDP {
			return fmt.Errorf("%w: protocol %q", ErrInvalidPortForward, forward.Protocol)
		}

		if forward.Port == 0 || forward.GuestPort == 0 {
			return fmt.Errorf("%w: port %d to %d", ErrInvalidPortForward, forward.Port, forward.GuestPort)
		}

		key := PortForward{Protocol: forward.Protocol, Port: forward.Port}
		if seen[key] {
			return fmt.Errorf("%w: port %s/%d is forwarded twice", ErrInvalidPortForward, forward.Protocol, forward.Port)
		}

		seen[key] = true
	}

	return nil
}

// maxSummaryRules is how many rules of each list Summary gives.
const maxSummaryRules = 16

// Summary describes the policy for a log: its mode and its rules, or "the policy of the
// network" for none.
func (p *EgressPolicy) Summary() string {
	if p == nil {
		return "the policy of the network"
	}

	allow := make([]string, 0, len(p.Allow))

	for _, rule := range p.Allow {
		destination := rule.Prefix
		if rule.FQDN != "" {
			destination = rule.FQDN
		}

		for _, ports := range rule.Ports {
			destination += fmt.Sprintf(":%s:%d-%d", ports.Protocol, ports.First, ports.Last)
		}

		allow = append(allow, destination)
	}

	return fmt.Sprintf("mode=%s allow=%s deny=%s", p.Mode, summaryList(allow), summaryList(p.Deny))
}

func summaryList(items []string) string {
	if len(items) <= maxSummaryRules {
		return "[" + strings.Join(items, " ") + "]"
	}

	return fmt.Sprintf("[%s +%d more]", strings.Join(items[:maxSummaryRules], " "), len(items)-maxSummaryRules)
}

// Summary describes the rate limit for a log: its limits that are not zero, or "none".
func (r *RateLimit) Summary() string {
	if r.IsZero() {
		return "none"
	}

	parts := make([]string, 0, 4)

	for _, limit := range []struct {
		name  string
		value uint64
		unit  string
	}{
		{"egress", r.EgressBitsPerSecond, "bit/s"},
		{"ingress", r.IngressBitsPerSecond, "bit/s"},
		{"egress_packets", uint64(r.EgressPacketsPerSecond), "/s"},
		{"new_connections", uint64(r.NewConnectionsPerSecond), "/s"},
	} {
		if limit.value != 0 {
			parts = append(parts, fmt.Sprintf("%s=%d%s", limit.name, limit.value, limit.unit))
		}
	}

	return strings.Join(parts, " ")
}
