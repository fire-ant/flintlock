package models

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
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

// EgressRule is a destination of an egress policy.
type EgressRule struct {
	// Prefix is the destination, in CIDR notation.
	Prefix string `json:"prefix"`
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
		if err := validPrefix(rule.Prefix); err != nil {
			return err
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
		clone.Allow = append(clone.Allow, EgressRule{Prefix: rule.Prefix, Ports: slices.Clone(rule.Ports)})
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
			return a.Prefix == b.Prefix && slices.Equal(a.Ports, b.Ports)
		})
}
