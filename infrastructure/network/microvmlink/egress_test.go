package microvmlink_test

import (
	"flag"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

func tcp(first, last uint16) microvmlink.PortRange {
	return microvmlink.PortRange{Protocol: microvmlink.ProtocolTCP, First: first, Last: last}
}

func udp(first, last uint16) microvmlink.PortRange {
	return microvmlink.PortRange{Protocol: microvmlink.ProtocolUDP, First: first, Last: last}
}

func prefix(value string) netip.Prefix { return netip.MustParsePrefix(value) }

func ruleFor(t *testing.T, rules []microvmlink.Rule, value string) microvmlink.Rule {
	t.Helper()

	for _, rule := range rules {
		if rule.Prefix == prefix(value) {
			return rule
		}
	}

	t.Fatalf("no rule for %s", value)

	return microvmlink.Rule{}
}

func TestCompileEgress_modes(t *testing.T) {
	tests := []struct {
		name   string
		policy *microvmlink.EgressPolicy
		want   map[string]string // prefix -> action
		absent []string
	}{
		{
			name:   "no policy allows all but the metadata services",
			policy: nil,
			want:   map[string]string{"0.0.0.0/0": "allow", "::/0": "allow", "169.254.169.254/32": "block", "fd00:ec2::254/128": "block"},
			absent: []string{"10.0.0.0/8"},
		},
		{
			name:   "none blocks everything",
			policy: &microvmlink.EgressPolicy{Mode: microvmlink.EgressNone},
			want:   map[string]string{"0.0.0.0/0": "block", "::/0": "block"},
			absent: []string{"169.254.169.254/32"},
		},
		{
			name:   "internet denies non-public ranges and blocks metadata",
			policy: &microvmlink.EgressPolicy{Mode: microvmlink.EgressInternet},
			want: map[string]string{
				"0.0.0.0/0": "allow", "10.0.0.0/8": "deny", "64:ff9b::/96": "deny", "fec0::/10": "deny",
				"168.63.129.16/32": "block", "100.100.100.200/32": "block",
			},
		},
		{
			name:   "allow list denies by default and blocks metadata",
			policy: &microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList},
			want:   map[string]string{"0.0.0.0/0": "deny", "::/0": "deny", "169.254.170.2/32": "block"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			rules, err := microvmlink.CompileEgress(tc.policy)
			gt.Expect(err).NotTo(g.HaveOccurred())

			for value, action := range tc.want {
				gt.Expect(ruleFor(t, rules, value).Action).To(g.Equal(action), value)
			}

			for _, value := range tc.absent {
				gt.Expect(slices.ContainsFunc(rules, func(r microvmlink.Rule) bool { return r.Prefix == prefix(value) })).
					To(g.BeFalse(), value)
			}
		})
	}
}

// A port-restricted allow on a prefix that the mode denies or blocks passes
// only its own ports. It must not inherit the allow-all of 0.0.0.0/0, which
// would open every port and protocol to the prefix.
func TestCompileEgress_allowReplacingModeRuleKeepsItsPorts(t *testing.T) {
	gt := g.NewWithT(t)

	rules, err := microvmlink.CompileEgress(&microvmlink.EgressPolicy{
		Mode: microvmlink.EgressInternet,
		Allow: []microvmlink.EgressRule{
			{Prefix: prefix("10.0.0.0/8"), Ports: []microvmlink.PortRange{tcp(443, 443)}},
			{Prefix: prefix("10.1.0.0/16"), Ports: []microvmlink.PortRange{tcp(80, 80)}},
			{Prefix: prefix("168.63.129.16/32"), Ports: []microvmlink.PortRange{udp(53, 53)}},
		},
	})
	gt.Expect(err).NotTo(g.HaveOccurred())

	private := ruleFor(t, rules, "10.0.0.0/8")
	gt.Expect(private.All).To(g.BeFalse())
	gt.Expect(private.Ports).To(g.ConsistOf(tcp(443, 443)))

	// A more specific allow inherits from the barrier, not from 0.0.0.0/0.
	nested := ruleFor(t, rules, "10.1.0.0/16")
	gt.Expect(nested.All).To(g.BeFalse())
	gt.Expect(nested.Ports).To(g.ConsistOf(tcp(80, 80), tcp(443, 443)))

	metadata := ruleFor(t, rules, "168.63.129.16/32")
	gt.Expect(metadata.Action).To(g.Equal("allow"))
	gt.Expect(metadata.All).To(g.BeFalse())
	gt.Expect(metadata.Ports).To(g.ConsistOf(udp(53, 53)))
}

// An allow that covers a metadata service does not open it.
func TestCompileEgress_coveringAllowKeepsMetadataBlocked(t *testing.T) {
	gt := g.NewWithT(t)

	rules, err := microvmlink.CompileEgress(&microvmlink.EgressPolicy{
		Mode:  microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{{Prefix: prefix("169.254.0.0/16")}, {Prefix: prefix("fd00::/8")}},
	})
	gt.Expect(err).NotTo(g.HaveOccurred())

	for _, metadata := range []string{"169.254.169.254/32", "fd00:ec2::254/128"} {
		gt.Expect(ruleFor(t, rules, metadata).Action).To(g.Equal("block"), metadata)
	}
}

func TestCompileEgress_allowListMergesCoveringPorts(t *testing.T) {
	gt := g.NewWithT(t)

	rules, err := microvmlink.CompileEgress(&microvmlink.EgressPolicy{
		Mode: microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{
			{Prefix: prefix("192.0.2.0/24"), Ports: []microvmlink.PortRange{tcp(443, 443)}},
			{Prefix: prefix("192.0.2.0/25"), Ports: []microvmlink.PortRange{tcp(80, 80)}},
			{Prefix: prefix("198.51.100.0/24")},
			{Prefix: prefix("198.51.100.0/26"), Ports: []microvmlink.PortRange{tcp(22, 22)}},
		},
		Deny: []netip.Prefix{prefix("192.0.2.128/26")},
	})
	gt.Expect(err).NotTo(g.HaveOccurred())

	gt.Expect(ruleFor(t, rules, "192.0.2.0/25").Ports).To(g.ConsistOf(tcp(80, 80), tcp(443, 443)))
	// Covered by an allow of all traffic, the nested rule allows all.
	gt.Expect(ruleFor(t, rules, "198.51.100.0/26").All).To(g.BeTrue())
	gt.Expect(ruleFor(t, rules, "192.0.2.128/26").Action).To(g.Equal("block"))
}

func TestCompileEgress_errors(t *testing.T) {
	manyPorts := make([]microvmlink.PortRange, microvmlink.MaxPortRanges+1)
	for i := range manyPorts {
		manyPorts[i] = tcp(uint16(i+1), uint16(i+1))
	}

	manyRules := make([]microvmlink.EgressRule, microvmlink.MaxEgressRules)
	for i := range manyRules {
		manyRules[i] = microvmlink.EgressRule{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 0}), 24)}
	}

	tests := map[string]struct {
		policy microvmlink.EgressPolicy
		err    error
	}{
		"unknown mode": {microvmlink.EgressPolicy{Mode: 9}, microvmlink.ErrEgressMode},
		"zero mode":    {microvmlink.EgressPolicy{}, microvmlink.ErrEgressMode},
		"allowed and denied": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24")}},
			Deny: []netip.Prefix{prefix("192.0.2.0/24")},
		}, microvmlink.ErrConflictingRules},
		"host bits": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.1/24")}},
		}, microvmlink.ErrInvalidPrefix},
		"IPv4-mapped": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{{Prefix: prefix("::ffff:192.0.2.0/120")}},
		}, microvmlink.ErrInvalidPrefix},
		"zero prefix": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Deny: []netip.Prefix{{}},
		}, microvmlink.ErrInvalidPrefix},
		"protocol": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList,
			Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24"),
				Ports: []microvmlink.PortRange{{Protocol: 1, First: 1, Last: 1}}}},
		}, microvmlink.ErrInvalidPortRange},
		"reversed ports": {microvmlink.EgressPolicy{
			Mode:  microvmlink.EgressAllowList,
			Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24"), Ports: []microvmlink.PortRange{tcp(80, 79)}}},
		}, microvmlink.ErrInvalidPortRange},
		"too many port ranges": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24"), Ports: manyPorts}},
		}, microvmlink.ErrTooManyPortRanges},
		"metadata service without ports": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressInternet, Allow: []microvmlink.EgressRule{{Prefix: prefix("169.254.169.254/32")}},
		}, microvmlink.ErrMetadataAllow},
		"metadata service with and without ports": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{
				{Prefix: prefix("fd00:ec2::254/128"), Ports: []microvmlink.PortRange{tcp(80, 80)}},
				{Prefix: prefix("fd00:ec2::254/128")},
			},
		}, microvmlink.ErrMetadataAllow},
		"too many rules": {microvmlink.EgressPolicy{
			Mode: microvmlink.EgressAllowList, Allow: manyRules,
		}, microvmlink.ErrTooManyRules},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := microvmlink.CompileEgress(&tc.policy)
			g.NewWithT(t).Expect(err).To(g.MatchError(tc.err))
		})
	}
}

// verdict evaluates rules as the program does: the most specific prefix
// decides. It returns 2 for pass, 1 for a deny that a reply can pass, and 0
// for a block or no rule.
func verdict(rules map[netip.Prefix]microvmlink.Rule, addr netip.Addr, protocol uint8, port uint16) int {
	var (
		best  microvmlink.Rule
		found bool
	)

	for p, rule := range rules {
		if p.Contains(addr) && (!found || p.Bits() > best.Prefix.Bits()) {
			best, found = rule, true
		}
	}

	switch {
	case !found || best.Action == "block":
		return 0
	case best.Action == "deny":
		return 1
	case best.All:
		return 2
	}

	for _, ports := range best.Ports {
		if ports.Protocol == protocol && port >= ports.First && port <= ports.Last {
			return 2
		}
	}

	return 1
}

// expectNoWindow applies the changes from one policy to another to a model
// of the trie, and checks that every intermediate state is at most as
// permissive, for every sample destination and port, as the more
// permissive of the old and the new policy. Otherwise an update could
// briefly open a destination that neither policy allows.
func expectNoWindow(t *testing.T, from, to *microvmlink.EgressPolicy, samples []netip.Addr, ports []uint16) {
	t.Helper()

	gt := g.NewWithT(t)

	oldRules, err := microvmlink.CompileEgress(from)
	gt.Expect(err).NotTo(g.HaveOccurred())
	newRules, err := microvmlink.CompileEgress(to)
	gt.Expect(err).NotTo(g.HaveOccurred())

	// The trie holds what the program reads: the barrier of a rule only
	// matters when the rules are compiled.
	byPrefix := func(rules []microvmlink.Rule) map[netip.Prefix]microvmlink.Rule {
		m := map[netip.Prefix]microvmlink.Rule{}
		for _, rule := range rules {
			rule.Barrier = false
			m[rule.Prefix] = rule
		}

		return m
	}

	oldState, newState := byPrefix(oldRules), byPrefix(newRules)
	state := byPrefix(oldRules)

	changes, err := microvmlink.PlanRuleChanges(from, to)
	gt.Expect(err).NotTo(g.HaveOccurred())

	for step, change := range changes {
		if change.Delete {
			delete(state, change.Prefix)
		} else {
			state[change.Prefix] = newState[change.Prefix]
		}

		for _, addr := range samples {
			for _, port := range ports {
				limit := max(verdict(oldState, addr, microvmlink.ProtocolTCP, port),
					verdict(newState, addr, microvmlink.ProtocolTCP, port))
				if got := verdict(state, addr, microvmlink.ProtocolTCP, port); got > limit {
					t.Fatalf("step %d (%+v) of %+v to %+v: %s tcp/%d has verdict %d, more than %d",
						step, change, from, to, addr, port, got, limit)
				}
			}
		}
	}

	gt.Expect(state).To(g.Equal(newState), "the update did not reach the new policy")
}

func TestPlanRuleChanges_neverOpensAWindow(t *testing.T) {
	policies := map[string]*microvmlink.EgressPolicy{
		"open":     nil,
		"none":     {Mode: microvmlink.EgressNone},
		"internet": {Mode: microvmlink.EgressInternet},
		"internet with exception": {Mode: microvmlink.EgressInternet,
			Allow: []microvmlink.EgressRule{{Prefix: prefix("10.0.0.0/8"), Ports: []microvmlink.PortRange{tcp(443, 443)}}},
			Deny:  []netip.Prefix{prefix("8.8.8.0/24")}},
		"allow list": {Mode: microvmlink.EgressAllowList,
			Allow: []microvmlink.EgressRule{{Prefix: prefix("8.0.0.0/8")}, {Prefix: prefix("10.1.0.0/16"), Ports: []microvmlink.PortRange{tcp(22, 22)}}},
			Deny:  []netip.Prefix{prefix("8.8.0.0/16")}},
		"metadata DNS": {Mode: microvmlink.EgressAllowList,
			Allow: []microvmlink.EgressRule{{Prefix: prefix("169.254.0.0/16")},
				{Prefix: prefix("169.254.169.254/32"), Ports: []microvmlink.PortRange{tcp(80, 80)}}}},
	}

	samples := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.9.9.9"), netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("fd00:ec2::254"),
	}
	ports := []uint16{22, 53, 80, 443, 8080}

	for fromName, from := range policies {
		for toName, to := range policies {
			t.Run(fromName+" to "+toName, func(t *testing.T) {
				expectNoWindow(t, from, to, samples, ports)
			})
		}
	}
}

// Removing an allow of a port range before the allow of all traffic that
// covers it would open all ports of the narrower prefix until the broader
// allow goes.
func TestPlanRuleChanges_nestedAllowIsRemovedLast(t *testing.T) {
	tests := map[string]struct {
		from, to *microvmlink.EgressPolicy
		addr     string
	}{
		"metadata exception to none": {
			from: &microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList, Allow: []microvmlink.EgressRule{
				{Prefix: prefix("169.254.0.0/16")},
				{Prefix: prefix("169.254.169.254/32"), Ports: []microvmlink.PortRange{tcp(80, 80)}},
			}},
			to:   &microvmlink.EgressPolicy{Mode: microvmlink.EgressNone},
			addr: "169.254.169.254",
		},
		"shared range exception to allow list": {
			from: &microvmlink.EgressPolicy{Mode: microvmlink.EgressInternet, Allow: []microvmlink.EgressRule{
				{Prefix: prefix("100.0.0.0/8")},
				{Prefix: prefix("100.64.0.0/10"), Ports: []microvmlink.PortRange{tcp(443, 443)}},
			}},
			to:   &microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList},
			addr: "100.64.0.1",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			expectNoWindow(t, tc.from, tc.to, []netip.Addr{netip.MustParseAddr(tc.addr)}, []uint16{22, 80, 443})
		})
	}
}

//nolint:gochecknoglobals // a flag of the test binary
var windowIterations = flag.Int("window-iterations", 150,
	"pairs of random policies that TestPlanRuleChanges_neverOpensAWindowForRandomPolicies checks")

// randomPolicy returns a policy of nested prefixes around a few bases, so
// that rules cover each other.
func randomPolicy(r *rand.Rand) *microvmlink.EgressPolicy {
	if r.IntN(8) == 0 {
		return nil
	}

	policy := &microvmlink.EgressPolicy{Mode: microvmlink.EgressMode(1 + r.IntN(3))}
	bases := []netip.Addr{
		netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("8.8.0.0"), netip.MustParseAddr("169.254.169.0"),
		netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("100.64.0.0"),
	}
	seen := map[netip.Prefix]bool{}

	pick := func() (netip.Prefix, bool) {
		raw := bases[r.IntN(len(bases))].As4()
		raw[2] = byte(r.IntN(2))
		raw[3] = byte(r.IntN(2) * 254)
		p := netip.PrefixFrom(netip.AddrFrom4(raw), []int{8, 16, 24, 32}[r.IntN(4)]).Masked()

		if seen[p] || slices.Contains(microvmlink.MetadataPrefixes(), p) {
			return p, false
		}

		seen[p] = true

		return p, true
	}

	for i := r.IntN(4); i > 0; i-- {
		if p, ok := pick(); ok {
			policy.Deny = append(policy.Deny, p)
		}
	}

	for i := r.IntN(5); i > 0; i-- {
		p, ok := pick()
		if !ok {
			continue
		}

		var ports []microvmlink.PortRange
		for j := r.IntN(3); j > 0; j-- {
			first := uint16(r.IntN(4) * 100)
			ports = append(ports, tcp(first, first+uint16(r.IntN(2)*50)))
		}

		policy.Allow = append(policy.Allow, microvmlink.EgressRule{Prefix: p, Ports: ports})
	}

	return policy
}

// A search over random pairs of policies with nested rules, from a fixed
// seed so that a failure reproduces.
func TestPlanRuleChanges_neverOpensAWindowForRandomPolicies(t *testing.T) {
	var samples []netip.Addr

	for _, base := range []string{"10.0.0.0", "8.8.0.0", "169.254.169.0", "192.0.2.0", "100.64.0.0", "1.1.0.0"} {
		raw := netip.MustParseAddr(base).As4()
		for _, third := range []byte{0, 1} {
			for _, fourth := range []byte{0, 1, 254, 255} {
				raw[2], raw[3] = third, fourth
				samples = append(samples, netip.AddrFrom4(raw))
			}
		}
	}

	ports := []uint16{0, 25, 100, 140, 200, 250, 300, 340}
	r := rand.New(rand.NewPCG(1, 2))

	for range *windowIterations {
		expectNoWindow(t, randomPolicy(r), randomPolicy(r), samples, ports)
	}
}
