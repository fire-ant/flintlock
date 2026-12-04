package microvmlink

import "net/netip"

// Exports for the tests of package microvmlink_test.

// Rule is a compiled egress rule, as the tests see it.
type Rule struct {
	Prefix  netip.Prefix
	Action  string
	All     bool
	Ports   []PortRange
	Barrier bool
}

func actionName(action ruleAction) string {
	switch action {
	case actionAllow:
		return "allow"
	case actionBlock:
		return "block"
	default:
		return "deny"
	}
}

func exportRules(rules []compiledRule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, Rule{
			Prefix: rule.prefix, Action: actionName(rule.action), All: rule.all, Ports: rule.ports, Barrier: rule.barrier,
		})
	}

	return out
}

// CompileEgress compiles a policy into the rules of the trie.
func CompileEgress(policy *EgressPolicy) ([]Rule, error) {
	rules, err := compileEgress(policy)

	return exportRules(rules), err
}

// Change is one step of a rule update: a write, or a delete when Delete is
// set. For a delete, Action is the action of the deleted rule.
type Change struct {
	Prefix netip.Prefix
	Action string
	Delete bool
}

// PlanRuleChanges returns the steps that turn the rules of one policy into
// those of another.
func PlanRuleChanges(from, to *EgressPolicy) ([]Change, error) {
	old, err := compileEgress(from)
	if err != nil {
		return nil, err
	}

	next, err := compileEgress(to)
	if err != nil {
		return nil, err
	}

	oldAction := map[netip.Prefix]ruleAction{}
	for _, rule := range old {
		oldAction[rule.prefix] = rule.action
	}

	var out []Change

	for _, change := range planRuleChanges(old, next) {
		if change.rule == nil {
			out = append(out, Change{Prefix: change.prefix, Action: actionName(oldAction[change.prefix]), Delete: true})
		} else {
			out = append(out, Change{Prefix: change.prefix, Action: actionName(change.rule.action)})
		}
	}

	return out, nil
}

// Validate validates a chain spec with its defaults set.
func (s ChainSpec) Validate() error {
	s.setDefaults()

	return s.validate()
}

// Validate validates a spec with its defaults set.
func (s Spec) Validate() error {
	s.setDefaults()

	return s.validate()
}

// Errors, for errors.Is.
var (
	ErrInvalidAddress    = errInvalidAddress
	ErrInvalidPrefix     = errInvalidPrefix
	ErrInvalidMark       = errInvalidMark
	ErrInvalidSpec       = errInvalidSpec
	ErrNoSource          = errNoSource
	ErrDuplicate         = errDuplicate
	ErrEgressMode        = errEgressMode
	ErrInvalidPortRange  = errInvalidPortRange
	ErrTooManyPortRanges = errTooManyPortRanges
	ErrTooManyRules      = errTooManyRules
	ErrConflictingRules  = errConflictingRules
	ErrMetadataAllow     = errMetadataAllow
	ErrUnsupportedDevice = errUnsupportedDevice
	ErrNoAddresses       = errNoAddresses
)
