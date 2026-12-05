package chaindrive

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// EgressMode is the egress mode of a microVM (#1329).
type EgressMode uint8

const (
	// EgressNone drops everything that the guest sends.
	EgressNone EgressMode = iota + 1
	// EgressInternet passes traffic to public destinations, and drops
	// traffic to ranges that are not globally reachable, including other
	// microVMs and the host when their addresses are in those ranges.
	EgressInternet
	// EgressAllowList passes traffic only to the destinations of the allow
	// rules.
	EgressAllowList
)

// Protocols of a port range.
const (
	ProtocolTCP uint8 = 6
	ProtocolUDP uint8 = 17
)

// MaxPortRanges is the most port ranges a rule can have, after the port
// ranges of the allow rules that cover it are added.
const MaxPortRanges = 8

// MaxEgressRules is the most rules a policy can have, counting the rules
// that its mode adds.
const MaxEgressRules = 1024

var (
	errEgressMode        = errors.New("chaindrive: unknown egress mode")
	errInvalidPortRange  = errors.New("chaindrive: invalid port range")
	errTooManyPortRanges = errors.New("chaindrive: too many port ranges for a prefix")
	errTooManyRules      = errors.New("chaindrive: too many egress rules")
	errConflictingRules  = errors.New("chaindrive: prefix is both allowed and denied")
	errMetadataAllow     = errors.New("chaindrive: an allow of a metadata service must name its port ranges")
)

// PortRange is a range of TCP or UDP ports, First to Last inclusive.
type PortRange struct {
	Protocol uint8
	First    uint16
	Last     uint16
}

// EgressRule is a destination prefix and the port ranges that a rule
// applies to. A rule with no port ranges applies to all traffic to the
// prefix.
type EgressRule struct {
	Prefix netip.Prefix
	Ports  []PortRange
}

// EgressPolicy is the egress policy of a microVM.
//
// The most specific prefix decides, as in a routing table. An allow rule
// also passes the port ranges of the allow rules that cover it, unless a
// deny lies between them, or it replaces a deny or block of the mode, in
// which case it passes only its own port ranges.
//
// Replies to connections that a peer opened to the guest pass when the rule
// for their destination is a deny, but not when it is a block.
//
// An allow covering a metadata service does not open it. Only an allow of
// the exact prefix of the service does, and it must name its port ranges:
// for example 168.63.129.16/32 udp/53 for the DNS of an Azure host.
type EgressPolicy struct {
	Mode EgressMode
	// Allow are destinations that the guest can reach: the only ones in
	// EgressAllowList, exceptions to the denied ranges in EgressInternet.
	Allow []EgressRule
	// Deny are destinations that are blocked, also for replies.
	Deny []netip.Prefix
}

// NonPublicPrefixes returns the ranges that EgressInternet denies: the IANA
// special-purpose ranges that are not globally reachable.
func NonPublicPrefixes() []netip.Prefix {
	return mustParsePrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::1/128", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	)
}

// MetadataPrefixes returns the addresses of cloud provider services that
// trust the host they are reached from. Every mode but EgressNone blocks
// them, and replies do not pass to them. A policy opens one only with an
// allow of its exact prefix that names port ranges.
func MetadataPrefixes() []netip.Prefix {
	return mustParsePrefixes(
		"169.254.169.254/32", "169.254.170.2/32", "169.254.170.23/32", "168.63.129.16/32",
		"100.100.100.200/32", "192.0.0.192/32",
		"fd00:ec2::254/128", "fd00:ec2::23/128", "fd20:ce::254/128",
	)
}

func mustParsePrefixes(prefixes ...string) []netip.Prefix {
	parsed := make([]netip.Prefix, len(prefixes))
	for i, prefix := range prefixes {
		parsed[i] = netip.MustParsePrefix(prefix)
	}

	return parsed
}

// ruleAction matches enum action of the program.
type ruleAction uint8

const (
	actionDeny  ruleAction = 0
	actionAllow ruleAction = 1
	actionBlock ruleAction = 2
)

// compiledRule is one entry of the rule trie.
type compiledRule struct {
	prefix netip.Prefix
	action ruleAction
	all    bool // the rule applies to all traffic; ports is empty
	ports  []PortRange
	user   bool // a rule of the policy rather than of the mode
	// barrier is set on an allow of the policy that replaced a deny or block
	// of the mode. It does not inherit the port ranges of the rules above.
	barrier bool
}

// compileEgress turns a policy into trie entries. A nil policy allows every
// destination except the metadata services.
// Validate reports whether the policy compiles to rules.
func (p *EgressPolicy) Validate() error {
	_, err := compileEgress(p)

	return err
}

func compileEgress(p *EgressPolicy) ([]compiledRule, error) {
	rules := ruleSet{}

	mode := EgressInternet
	if p != nil {
		mode = p.Mode
	}

	switch {
	case p == nil:
		rules.add(netip.MustParsePrefix("0.0.0.0/0"), actionAllow)
		rules.add(netip.MustParsePrefix("::/0"), actionAllow)
	case mode == EgressNone:
		rules.add(netip.MustParsePrefix("0.0.0.0/0"), actionBlock)
		rules.add(netip.MustParsePrefix("::/0"), actionBlock)

		return rules.flatten()
	case mode == EgressInternet:
		rules.add(netip.MustParsePrefix("0.0.0.0/0"), actionAllow)
		rules.add(netip.MustParsePrefix("::/0"), actionAllow)

		for _, prefix := range NonPublicPrefixes() {
			rules.add(prefix, actionDeny)
		}
	case mode == EgressAllowList:
		rules.add(netip.MustParsePrefix("0.0.0.0/0"), actionDeny)
		rules.add(netip.MustParsePrefix("::/0"), actionDeny)
	default:
		return nil, fmt.Errorf("%w: %d", errEgressMode, mode)
	}

	for _, prefix := range MetadataPrefixes() {
		rules.add(prefix, actionBlock)
	}

	if p != nil {
		if len(rules)+len(p.Allow)+len(p.Deny) > MaxEgressRules {
			return nil, fmt.Errorf("%w: %d", errTooManyRules, len(rules)+len(p.Allow)+len(p.Deny))
		}

		for _, prefix := range p.Deny {
			if err := rules.addUser(prefix, actionBlock, nil); err != nil {
				return nil, err
			}
		}

		for _, rule := range p.Allow {
			if err := rules.addUser(rule.Prefix, actionAllow, rule.Ports); err != nil {
				return nil, err
			}
		}
	}

	return rules.flatten()
}

// ruleSet holds one rule for each prefix.
type ruleSet map[netip.Prefix]*compiledRule

// add sets a rule of the mode. Rules of a mode apply to all traffic.
func (s ruleSet) add(prefix netip.Prefix, action ruleAction) {
	s[prefix] = &compiledRule{prefix: prefix, action: action, all: true}
}

// addUser adds a rule of the policy. It replaces a rule of the mode for the
// same prefix, merges with an allow of the policy, and conflicts with a
// different action of the policy.
func (s ruleSet) addUser(prefix netip.Prefix, action ruleAction, ports []PortRange) error {
	if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
		return fmt.Errorf("%w: %s", errInvalidPrefix, prefix)
	}

	for _, port := range ports {
		if (port.Protocol != ProtocolTCP && port.Protocol != ProtocolUDP) || port.First > port.Last {
			return fmt.Errorf("%w: %+v", errInvalidPortRange, port)
		}
	}

	if action == actionAllow && len(ports) == 0 && slices.Contains(MetadataPrefixes(), prefix) {
		return fmt.Errorf("%w: %s", errMetadataAllow, prefix)
	}

	existing, ok := s[prefix]
	if !ok || !existing.user {
		replaced := ok && existing.action != actionAllow
		s[prefix] = &compiledRule{
			prefix:  prefix,
			action:  action,
			all:     len(ports) == 0,
			ports:   slices.Clone(ports),
			user:    true,
			barrier: replaced && action == actionAllow,
		}

		return nil
	}

	if existing.action != action {
		return fmt.Errorf("%w: %s", errConflictingRules, prefix)
	}

	if action == actionAllow {
		existing.merge(len(ports) == 0, ports)
	}

	return nil
}

func (r *compiledRule) merge(all bool, ports []PortRange) {
	if r.all || all {
		r.all = true
		r.ports = nil

		return
	}

	for _, port := range ports {
		if !slices.Contains(r.ports, port) {
			r.ports = append(r.ports, port)
		}
	}
}

// flatten returns the rules sorted from the least to the most specific
// prefix. Each allow gets the port ranges of the allows that cover it, back
// to the nearest deny, block or barrier, because the trie returns only the
// most specific prefix.
func (s ruleSet) flatten() ([]compiledRule, error) {
	prefixes := make([]netip.Prefix, 0, len(s))
	for prefix := range s {
		prefixes = append(prefixes, prefix)
	}

	slices.SortFunc(prefixes, comparePrefixes)

	rules := make([]compiledRule, 0, len(prefixes))

	for _, prefix := range prefixes {
		rule := *s[prefix]

		if rule.action == actionAllow {
			effective := compiledRule{}

			for _, cover := range prefixes {
				if cover.Bits() > prefix.Bits() || !cover.Contains(prefix.Addr()) ||
					cover.Addr().Is4() != prefix.Addr().Is4() {
					continue
				}

				coverRule := s[cover]
				if coverRule.action != actionAllow || coverRule.barrier {
					effective = compiledRule{}
				}

				if coverRule.action == actionAllow {
					effective.merge(coverRule.all, coverRule.ports)
				}
			}

			rule.all = effective.all
			rule.ports = effective.ports
		}

		if len(rule.ports) > MaxPortRanges {
			return nil, fmt.Errorf("%w: %s has %d", errTooManyPortRanges, prefix, len(rule.ports))
		}

		rules = append(rules, rule)
	}

	return rules, nil
}

func comparePrefixes(a, b netip.Prefix) int {
	if a.Bits() != b.Bits() {
		return a.Bits() - b.Bits()
	}

	return a.Addr().Compare(b.Addr())
}

// ruleChange is one write or delete of a rule trie, in the order that keeps
// every intermediate state at most as permissive as the old or the new
// policy.
type ruleChange struct {
	prefix netip.Prefix
	rule   *compiledRule // nil to delete
}

// planRuleChanges orders the changes from the old to the new rules so that
// every intermediate state is at most as permissive as the old or the new
// policy, for every destination and port:
//
//   - writes come first, in order of strictness: blocks, then denies (which
//     replies can pass), then allows. Within each, the most specific prefix
//     comes first, so a narrower rule is in place before a broader rule that
//     would otherwise decide for its prefix;
//   - removals come after all writes, the least specific prefix first,
//     whatever their action. The trie then holds every new rule, so a
//     destination whose most specific match is a new rule gets its new
//     verdict. One whose most specific match is an old rule gets its old
//     verdict, because every old rule more specific than that rule is
//     still in place.
//
// Removing the most specific rule first would be wrong: removing an allow
// of a port range under an allow of all traffic would pass all traffic to
// the prefix of the port range until the broader allow is removed.
func planRuleChanges(old, next []compiledRule) []ruleChange {
	oldByPrefix := make(map[netip.Prefix]compiledRule, len(old))
	for _, rule := range old {
		oldByPrefix[rule.prefix] = rule
	}

	nextByPrefix := make(map[netip.Prefix]bool, len(next))

	writes := make([]ruleChange, 0, len(next))
	removals := make([]ruleChange, 0, len(old))

	for i := range next {
		rule := next[i]
		nextByPrefix[rule.prefix] = true

		if previous, ok := oldByPrefix[rule.prefix]; ok && sameRule(previous, rule) {
			continue
		}

		writes = append(writes, ruleChange{prefix: rule.prefix, rule: &rule})
	}

	for i := range old {
		if !nextByPrefix[old[i].prefix] {
			removals = append(removals, ruleChange{prefix: old[i].prefix})
		}
	}

	slices.SortStableFunc(writes, func(a, b ruleChange) int {
		if rank := strictness(a.rule.action) - strictness(b.rule.action); rank != 0 {
			return rank
		}

		return b.prefix.Bits() - a.prefix.Bits()
	})

	slices.SortStableFunc(removals, func(a, b ruleChange) int {
		return comparePrefixes(a.prefix, b.prefix)
	})

	return slices.Concat(writes, removals)
}

// strictness orders actions from the strictest to the loosest.
func strictness(action ruleAction) int {
	switch action {
	case actionBlock:
		return 0
	case actionDeny:
		return 1
	case actionAllow:
		return 2
	}

	return 2
}

func sameRule(a, b compiledRule) bool {
	return a.action == b.action && a.all == b.all && slices.Equal(a.ports, b.ports)
}
