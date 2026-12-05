package routed

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

var errInvalidEgress = errors.New("invalid egress policy")

// The egress modes of a routed network.
var egressModes = map[string]chaindrive.EgressMode{
	"none":     chaindrive.EgressNone,
	"internet": chaindrive.EgressInternet,
	"allow":    chaindrive.EgressAllowList,
}

// egressPolicy is the egress policy of a routed network, as its options give it and as the
// status of an interface records it.
type egressPolicy struct {
	mode  string
	allow []string
	deny  []string
}

// String returns the policy as the status records it: the mode, then its rules, separated
// by semicolons, as in internet;allow=10.100.0.53/32:udp:53;deny=203.0.113.0/24.
func (p egressPolicy) String() string {
	if p.mode == "" {
		return ""
	}

	parts := []string{p.mode}
	for _, rule := range p.allow {
		parts = append(parts, "allow="+rule)
	}

	for _, prefix := range p.deny {
		parts = append(parts, "deny="+prefix)
	}

	return strings.Join(parts, ";")
}

// withOwnPrefixes denies the prefixes of a network in mode internet, so its guests do not
// reach each other: those of private ranges are denied already, and IPv6 prefixes are
// often public.
func (p egressPolicy) withOwnPrefixes(network Network) egressPolicy {
	if p.mode != "internet" {
		return p
	}

	for _, prefix := range []netip.Prefix{network.Gateway.Masked(), network.Prefix6} {
		if !prefix.IsValid() || covered(prefix, chaindrive.NonPublicPrefixes()) {
			continue
		}

		if text := prefix.String(); !slices.Contains(p.deny, text) {
			p.deny = append(p.deny, text)
		}
	}

	return p
}

// covered reports whether a prefix is in one of prefixes.
func covered(prefix netip.Prefix, prefixes []netip.Prefix) bool {
	for _, outer := range prefixes {
		if outer.Bits() <= prefix.Bits() && outer.Contains(prefix.Addr()) {
			return true
		}
	}

	return false
}

// egressFromModel returns the policy of the spec of an interface in the form of the options of
// a network.
func egressFromModel(policy *models.EgressPolicy) egressPolicy {
	result := egressPolicy{mode: policy.Mode, deny: slices.Clone(policy.Deny)}

	for _, rule := range policy.Allow {
		text := rule.Prefix

		ports := make([]string, 0, len(rule.Ports))
		for _, port := range rule.Ports {
			value := fmt.Sprintf("%s:%d", port.Protocol, port.First)
			if port.Last != port.First {
				value += fmt.Sprintf("-%d", port.Last)
			}

			ports = append(ports, value)
		}

		if len(ports) > 0 {
			text += ":" + strings.Join(ports, "+")
		}

		result.allow = append(result.allow, text)
	}

	return result
}

// parseEgressText parses a policy that the status of an interface records.
func parseEgressText(text string) (egressPolicy, error) {
	var p egressPolicy

	if text == "" {
		return p, nil
	}

	parts := strings.Split(text, ";")
	p.mode = parts[0]

	for _, part := range parts[1:] {
		key, value, _ := strings.Cut(part, "=")

		switch key {
		case "allow":
			p.allow = append(p.allow, value)
		case "deny":
			p.deny = append(p.deny, value)
		default:
			return p, fmt.Errorf("%w %q: unknown rule %q", errInvalidEgress, text, part)
		}
	}

	_, err := p.policy()

	return p, err
}

// withDNS allows the DNS servers of a network through a policy that would drop them, on UDP
// and TCP port 53.
func (p egressPolicy) withDNS(servers []netip.Addr) egressPolicy {
	// Without a policy everything passes, and none cuts the guest off, DNS too.
	if p.mode == "" || p.mode == "none" || len(servers) == 0 {
		return p
	}

	for _, server := range servers {
		rule := netip.PrefixFrom(server, server.BitLen()).String() + ":udp:53+tcp:53"
		if !slices.Contains(p.allow, rule) {
			p.allow = append(p.allow, rule)
		}
	}

	return p
}

// policy returns the chaindrive policy, or nil for a network without one, which allows every
// destination but the metadata services.
func (p egressPolicy) policy() (*chaindrive.EgressPolicy, error) {
	if p.mode == "" {
		if len(p.allow) > 0 || len(p.deny) > 0 {
			return nil, fmt.Errorf("%w: allow= and deny= need egress=", errInvalidEgress)
		}

		return nil, nil //nolint:nilnil // no policy is the default policy of chaindrive
	}

	if p.mode == "none" && (len(p.allow) > 0 || len(p.deny) > 0) {
		return nil, fmt.Errorf("%w: egress=none drops everything, so allow= and deny= do nothing", errInvalidEgress)
	}

	mode, ok := egressModes[p.mode]
	if !ok {
		return nil, fmt.Errorf("%w: unknown mode %q, want none, internet or allow", errInvalidEgress, p.mode)
	}

	policy := &chaindrive.EgressPolicy{Mode: mode}

	for _, value := range p.allow {
		rule, err := parseAllow(value)
		if err != nil {
			return nil, err
		}

		policy.Allow = append(policy.Allow, rule)
	}

	for _, value := range p.deny {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%w: deny=%s: %w", errInvalidEgress, value, err)
		}

		policy.Deny = append(policy.Deny, prefix)
	}

	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidEgress, err)
	}

	return policy, nil
}

// parseAllow parses PREFIX[:PROTO:FIRST[-LAST][+PROTO:FIRST[-LAST]...]], such as
// 203.0.113.10/32:tcp:443 or 10.100.0.53/32:udp:53+tcp:53.
func parseAllow(value string) (chaindrive.EgressRule, error) {
	var rule chaindrive.EgressRule

	prefixText, portsText, hasPorts := strings.Cut(value, ":")

	prefix, err := netip.ParsePrefix(prefixText)
	if err != nil {
		return rule, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
	}

	rule.Prefix = prefix

	if !hasPorts {
		return rule, nil
	}

	for _, ports := range strings.Split(portsText, "+") {
		protocol, rangeText, ok := strings.Cut(ports, ":")
		if !ok {
			return rule, fmt.Errorf("%w: allow=%s: want PROTO:FIRST[-LAST]", errInvalidEgress, value)
		}

		portRange := chaindrive.PortRange{}

		switch protocol {
		case "tcp":
			portRange.Protocol = chaindrive.ProtocolTCP
		case "udp":
			portRange.Protocol = chaindrive.ProtocolUDP
		default:
			return rule, fmt.Errorf("%w: allow=%s: protocol %q, want tcp or udp", errInvalidEgress, value, protocol)
		}

		firstText, lastText, isRange := strings.Cut(rangeText, "-")
		if !isRange {
			lastText = firstText
		}

		first, err1 := strconv.ParseUint(firstText, 10, 16)
		last, err2 := strconv.ParseUint(lastText, 10, 16)

		if err := errors.Join(err1, err2); err != nil {
			return rule, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
		}

		portRange.First, portRange.Last = uint16(first), uint16(last)
		rule.Ports = append(rule.Ports, portRange)
	}

	return rule, nil
}
