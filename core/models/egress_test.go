package models_test

import (
	"fmt"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

func TestEgressPolicy_Validate(t *testing.T) {
	web := models.EgressRule{Prefix: "203.0.113.0/24", Ports: []models.PortRange{{Protocol: models.ProtocolTCP, First: 443, Last: 443}}}

	for _, tc := range []struct {
		name   string
		policy *models.EgressPolicy
		valid  bool
	}{
		{"the policy of the network", nil, true},
		{"none", &models.EgressPolicy{Mode: models.EgressNone}, true},
		{"internet with exceptions", &models.EgressPolicy{Mode: models.EgressInternet, Allow: []models.EgressRule{web},
			Deny: []string{"198.51.100.0/24"}}, true},
		{"an allow list", &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{web}}, true},
		{"an unknown mode", &models.EgressPolicy{Mode: "everything"}, false},
		{"rules with none", &models.EgressPolicy{Mode: models.EgressNone, Allow: []models.EgressRule{web}}, false},
		{"a prefix with host bits", &models.EgressPolicy{Mode: models.EgressAllow,
			Allow: []models.EgressRule{{Prefix: "203.0.113.1/24"}}}, false},
		{"an unknown protocol", &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{
			Prefix: "203.0.113.0/24", Ports: []models.PortRange{{Protocol: "icmp", First: 1, Last: 1}},
		}}}, false},
		{"a range backwards", &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{
			Prefix: "203.0.113.0/24", Ports: []models.PortRange{{Protocol: models.ProtocolUDP, First: 9, Last: 8}},
		}}}, false},
		{"a bad deny", &models.EgressPolicy{Mode: models.EgressInternet, Deny: []string{"nonsense"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			err := tc.policy.Validate()
			if tc.valid {
				g.Expect(err).NotTo(g.HaveOccurred())
			} else {
				g.Expect(err).To(g.MatchError(models.ErrInvalidEgress))
			}
		})
	}
}

func TestEgressPolicy_CloneAndEqual(t *testing.T) {
	g.RegisterTestingT(t)

	policy := &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{
		Prefix: "203.0.113.0/24", Ports: []models.PortRange{{Protocol: models.ProtocolTCP, First: 443, Last: 443}},
	}}, Deny: []string{"198.51.100.0/24"}}

	clone := policy.Clone()
	g.Expect(clone.Equal(policy)).To(g.BeTrue())

	clone.Allow[0].Ports[0].First = 80
	g.Expect(clone.Equal(policy)).To(g.BeFalse(), "a deep copy")
	g.Expect(policy.Allow[0].Ports[0].First).To(g.Equal(uint16(443)))

	var none *models.EgressPolicy
	g.Expect(none.Equal(nil)).To(g.BeTrue())
	g.Expect(none.Equal(policy)).To(g.BeFalse())
	g.Expect(policy.Equal(nil)).To(g.BeFalse())
	g.Expect(none.Clone()).To(g.BeNil())
}

func TestRateLimit(t *testing.T) {
	g.RegisterTestingT(t)

	g.Expect((*models.RateLimit)(nil).Validate()).To(g.Succeed())
	g.Expect((&models.RateLimit{EgressBitsPerSecond: models.MinBitsPerSecond}).Validate()).To(g.Succeed())
	g.Expect((&models.RateLimit{IngressBitsPerSecond: models.MinBitsPerSecond - 1}).Validate()).
		To(g.MatchError(models.ErrInvalidRateLimit))
	g.Expect((&models.RateLimit{EgressPacketsPerSecond: 1}).Validate()).To(g.Succeed(), "any packets a second")

	g.Expect((&models.RateLimit{}).IsZero()).To(g.BeTrue())
	g.Expect((&models.RateLimit{}).Clone()).To(g.BeNil(), "zeros are no limit")
	g.Expect((&models.RateLimit{}).Equal(nil)).To(g.BeTrue())

	limit := &models.RateLimit{NewConnectionsPerSecond: 5}
	g.Expect(limit.Equal(limit.Clone())).To(g.BeTrue())
	g.Expect(limit.Equal(&models.RateLimit{NewConnectionsPerSecond: 6})).To(g.BeFalse())
	g.Expect(limit.Equal(nil)).To(g.BeFalse())
}

func TestValidatePortForwards(t *testing.T) {
	g.RegisterTestingT(t)

	web := models.PortForward{Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 8000}
	g.Expect(models.ValidatePortForwards([]models.PortForward{web, {Protocol: models.ProtocolUDP, Port: 30080, GuestPort: 53}})).
		To(g.Succeed(), "one port of each protocol")

	for _, forwards := range [][]models.PortForward{
		{{Protocol: "sctp", Port: 1, GuestPort: 1}},
		{{Protocol: models.ProtocolTCP, Port: 0, GuestPort: 80}},
		{{Protocol: models.ProtocolTCP, Port: 80, GuestPort: 0}},
		{web, {Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 9000}},
	} {
		g.Expect(models.ValidatePortForwards(forwards)).To(g.MatchError(models.ErrInvalidPortForward), "%v", forwards)
	}
}

func TestEgressPolicySummary(t *testing.T) {
	g.RegisterTestingT(t)

	var none *models.EgressPolicy
	g.Expect(none.Summary()).To(g.Equal("the policy of the network"))

	policy := &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{
		{Prefix: "10.0.0.0/8"},
		{FQDN: "api.example.com", Ports: []models.PortRange{{Protocol: models.ProtocolTCP, First: 443, Last: 443}}},
	}, Deny: []string{"10.9.0.0/16"}}
	g.Expect(policy.Summary()).To(g.Equal("mode=allow allow=[10.0.0.0/8 api.example.com:tcp:443-443] deny=[10.9.0.0/16]"))

	many := &models.EgressPolicy{Mode: models.EgressInternet}
	for i := range 20 {
		many.Deny = append(many.Deny, fmt.Sprintf("10.%d.0.0/16", i))
	}

	g.Expect(many.Summary()).To(g.HaveSuffix(" +4 more]"), "a long list is cut short")
}

func TestRateLimitSummary(t *testing.T) {
	g.RegisterTestingT(t)

	var none *models.RateLimit
	g.Expect(none.Summary()).To(g.Equal("none"))
	g.Expect((&models.RateLimit{}).Summary()).To(g.Equal("none"))
	g.Expect((&models.RateLimit{IngressBitsPerSecond: 16 << 20, NewConnectionsPerSecond: 50}).Summary()).
		To(g.Equal("ingress=16777216bit/s new_connections=50/s"))
}
