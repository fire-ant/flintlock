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
		if rule.FQDN != "" {
			text = rule.FQDN
		}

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

	// Rules by name are the DNS proxy's: the link gets the addresses that it learns.
	for _, value := range p.allow {
		isPrefix, _, err := parseAllow(value)
		if err != nil {
			return nil, err
		}

		if !isPrefix {
			continue
		}

		rule, err := parsePrefixRule(value)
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

// nameRule is an allow rule by name, which the DNS proxy of the network learns the addresses
// of: a name, or *.NAME for the names under NAME, and the ports of the rule.
type nameRule struct {
	name  string
	ports []chaindrive.PortRange
}

// matches reports whether the rule allows a name that a guest resolved.
func (r nameRule) matches(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))

	if suffix, ok := strings.CutPrefix(r.name, "*."); ok {
		return strings.HasSuffix(name, "."+suffix)
	}

	return name == r.name
}

// names returns the allow rules by name of the policy.
func (p egressPolicy) names() ([]nameRule, error) {
	var rules []nameRule

	for _, value := range p.allow {
		prefix, rule, err := parseAllow(value)
		if err != nil {
			return nil, err
		}

		if !prefix {
			rules = append(rules, rule)
		}
	}

	return rules, nil
}

// splitAllow splits an allow rule into its destination and its ports. The destination is
// PREFIX, whose length ends at the first colon after the slash, so an IPv6 prefix keeps its
// colons, or NAME, which has none.
func splitAllow(value string) (string, string, bool) {
	if slash := strings.Index(value, "/"); slash >= 0 {
		colon := strings.Index(value[slash:], ":")
		if colon < 0 {
			return value, "", false
		}

		return value[:slash+colon], value[slash+colon+1:], true
	}

	return strings.Cut(value, ":")
}

// parseAllow parses PREFIX[:PORTS] or NAME[:PORTS], where PORTS is
// PROTO:FIRST[-LAST][+PROTO:FIRST[-LAST]...], such as 203.0.113.10/32:tcp:443,
// 2001:db8::/32:udp:53+tcp:53 or api.example.com:tcp:443. It reports whether the rule is by
// prefix, and returns the rule by name otherwise.
func parseAllow(value string) (bool, nameRule, error) {
	destination, portsText, hasPorts := splitAllow(value)

	var ports []chaindrive.PortRange

	if hasPorts {
		var err error
		if ports, err = parsePorts(portsText); err != nil {
			return false, nameRule{}, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
		}
	}

	if strings.Contains(destination, "/") {
		if _, err := netip.ParsePrefix(destination); err != nil {
			return false, nameRule{}, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
		}

		return true, nameRule{}, nil
	}

	name := strings.ToLower(strings.TrimSuffix(destination, "."))
	if !models.ValidFQDN(name) {
		return false, nameRule{}, fmt.Errorf("%w: allow=%s: not a prefix or a name", errInvalidEgress, value)
	}

	return false, nameRule{name: name, ports: ports}, nil
}

// parsePrefixRule parses an allow rule by prefix.
func parsePrefixRule(value string) (chaindrive.EgressRule, error) {
	destination, portsText, hasPorts := splitAllow(value)

	prefix, err := netip.ParsePrefix(destination)
	if err != nil {
		return chaindrive.EgressRule{}, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
	}

	rule := chaindrive.EgressRule{Prefix: prefix}

	if hasPorts {
		if rule.Ports, err = parsePorts(portsText); err != nil {
			return rule, fmt.Errorf("%w: allow=%s: %w", errInvalidEgress, value, err)
		}
	}

	return rule, nil
}

// parsePorts parses PROTO:FIRST[-LAST][+PROTO:FIRST[-LAST]...].
func parsePorts(text string) ([]chaindrive.PortRange, error) {
	parts := strings.Split(text, "+")
	ranges := make([]chaindrive.PortRange, 0, len(parts))

	for _, ports := range parts {
		protocol, rangeText, ok := strings.Cut(ports, ":")
		if !ok {
			return nil, errors.New("want PROTO:FIRST[-LAST]")
		}

		portRange := chaindrive.PortRange{}

		switch protocol {
		case "tcp":
			portRange.Protocol = chaindrive.ProtocolTCP
		case "udp":
			portRange.Protocol = chaindrive.ProtocolUDP
		default:
			return nil, fmt.Errorf("protocol %q, want tcp or udp", protocol)
		}

		firstText, lastText, isRange := strings.Cut(rangeText, "-")
		if !isRange {
			lastText = firstText
		}

		first, err1 := strconv.ParseUint(firstText, 10, 16)
		last, err2 := strconv.ParseUint(lastText, 10, 16)

		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}

		portRange.First, portRange.Last = uint16(first), uint16(last)
		ranges = append(ranges, portRange)
	}

	return ranges, nil
}
