package routed

import "github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"

// EgressText returns the egress policy of a network as the status of an interface records it.
func EgressText(network Network) string {
	return network.Egress.String()
}

// EgressPolicy returns the chaindrive policy of a network.
func EgressPolicy(network Network) (*chaindrive.EgressPolicy, error) {
	return network.Egress.policy()
}

// NameRuleMatches reports whether an allow rule by name allows a name.
func NameRuleMatches(pattern, name string) bool {
	return nameRule{name: pattern}.matches(name)
}
