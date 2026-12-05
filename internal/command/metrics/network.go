package metrics

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/links"
)

// networkHandler serves the metrics of the traffic of the links of interfaces on a network and of
// the masquerades of their networks. They are read from the pins of the links, so they do
// not need flintlockd, and keep coming while it is stopped.
func networkHandler(repo ports.MicroVMRepository, pinRoot string) http.Handler {
	registry := prometheus.NewRegistry()
	registry.MustRegister(&networkCollector{repo: repo, pinRoot: pinRoot})

	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
}

//nolint:gochecknoglobals // the descriptions of the metrics
var (
	linkLabels = []string{"uid", "namespace", "name", "interface", "network"}

	packetsDesc = prometheus.NewDesc("flintlock_network_packets_total",
		"Packets and frames that the link of an interface handled, by counter, such as out_pass or out_drop_denied.",
		append(linkLabels, "counter"), nil)
	bytesDesc = prometheus.NewDesc("flintlock_network_bytes_total",
		"Bytes that the guest sent (out) and got (in) through the link of an interface.",
		append(linkLabels, "direction"), nil)
	eventsDesc = prometheus.NewDesc("flintlock_network_events_missed_total",
		"Drop events of the link of an interface that its budget of a second left out (skipped) "+
			"or a full ring buffer lost (lost).",
		append(linkLabels, "outcome"), nil)
	flowsDesc = prometheus.NewDesc("flintlock_network_flows",
		"Connections that peers opened to the guest, which the link of an interface tracks.", linkLabels, nil)
	flowCapacityDesc = prometheus.NewDesc("flintlock_network_flows_capacity",
		"How many connections the link of an interface tracks before the oldest go.", linkLabels, nil)

	masqueradePacketsDesc = prometheus.NewDesc("flintlock_masquerade_packets_total",
		"Replies that the masquerade of a network sent back to guests (nat_in), and packets for its "+
			"address that no connection matched (nat_in_miss).",
		[]string{"network", "counter"}, nil)
	masqueradeEntriesDesc = prometheus.NewDesc("flintlock_masquerade_connections",
		"Connections of guests that the masquerade of a network maps.", []string{"network"}, nil)
	masqueradeCapacityDesc = prometheus.NewDesc("flintlock_masquerade_connections_capacity",
		"How many connections the masquerade of a network maps before the oldest go.", []string{"network"}, nil)

	filterPacketsDesc = prometheus.NewDesc("flintlock_uplink_filter_packets_total",
		"Packets that the filter of an uplink passed (pass), passed without parsing them (pass_unparsed), "+
			"or dropped because their source is blocked (drop_blocked) or over a SYN rate of a source "+
			"(drop_syn_source) or of a destination (drop_syn_destination).",
		[]string{"uplink", "counter"}, nil)
)

type networkCollector struct {
	repo    ports.MicroVMRepository
	pinRoot string
}

func (c *networkCollector) Describe(ch chan<- *prometheus.Desc) {
	prometheus.DescribeByCollect(c, ch)
}

func (c *networkCollector) Collect(ch chan<- prometheus.Metric) {
	vms, err := c.repo.GetAll(context.Background(), models.ListMicroVMQuery{})
	if err != nil {
		logrus.Errorf("listing microvms for their network metrics: %s", err)

		return
	}

	for _, vm := range vms {
		for i := range vm.Spec.NetworkInterfaces {
			iface := &vm.Spec.NetworkInterfaces[i]

			network, onNetwork := iface.LinkNetwork()
			status := vm.Status.NetworkInterfaces[iface.GuestDeviceName]

			if !onNetwork || status == nil || status.HostDeviceName == "" {
				continue
			}

			labels := []string{vm.ID.UID(), vm.ID.Namespace(), vm.ID.Name(), iface.GuestDeviceName, network}
			c.collectLink(ch, filepath.Join(c.pinRoot, vm.ID.UID()), labels)
		}
	}

	c.collectMasquerades(ch)
	c.collectFilters(ch)
}

func (c *networkCollector) collectFilters(ch chan<- prometheus.Metric) {
	pinned, err := chaindrive.ListPinned(c.pinRoot)
	if err != nil {
		return
	}

	for _, name := range pinned {
		uplink, ok := strings.CutPrefix(name, links.FilterPinPrefix)
		if !ok {
			continue
		}

		counters, err := chaindrive.ReadPinnedFilter(filepath.Join(c.pinRoot, name))
		if err != nil {
			logrus.Errorf("reading the filter of uplink %s: %s", uplink, err)

			continue
		}

		for counter, value := range map[string]uint64{
			"pass": counters.Pass, "pass_unparsed": counters.PassUnparsed, "drop_blocked": counters.DropBlocked,
			"drop_syn_source": counters.DropSYNSource, "drop_syn_destination": counters.DropSYNDestination,
		} {
			ch <- prometheus.MustNewConstMetric(filterPacketsDesc, prometheus.CounterValue, float64(value), uplink, counter)
		}
	}
}

func (c *networkCollector) collectLink(ch chan<- prometheus.Metric, pinDir string, labels []string) {
	state, err := chaindrive.ReadPinnedLink(pinDir)
	if err != nil {
		logrus.Errorf("reading the link in %s: %s", pinDir, err)

		return
	}

	for name, value := range state.Counters.ByName() {
		switch name {
		case "out_bytes", "in_bytes":
			ch <- prometheus.MustNewConstMetric(bytesDesc, prometheus.CounterValue, float64(value),
				append(labels, strings.TrimSuffix(name, "_bytes"))...)
		case "event_skipped", "event_lost":
			ch <- prometheus.MustNewConstMetric(eventsDesc, prometheus.CounterValue, float64(value),
				append(labels, strings.TrimPrefix(name, "event_"))...)
		case "nat_in", "nat_in_miss":
			// The counters of the uplink, which the masquerade has.
		default:
			ch <- prometheus.MustNewConstMetric(packetsDesc, prometheus.CounterValue, float64(value),
				append(labels, name)...)
		}
	}

	ch <- prometheus.MustNewConstMetric(flowsDesc, prometheus.GaugeValue, float64(len(state.Flows)), labels...)
	ch <- prometheus.MustNewConstMetric(flowCapacityDesc, prometheus.GaugeValue, float64(state.FlowCapacity), labels...)
}

func (c *networkCollector) collectMasquerades(ch chan<- prometheus.Metric) {
	pinned, err := chaindrive.ListPinned(c.pinRoot)
	if err != nil {
		logrus.Errorf("listing the pins of %s: %s", c.pinRoot, err)

		return
	}

	for _, name := range pinned {
		network, ok := strings.CutPrefix(name, links.MasqueradePinPrefix)
		if !ok {
			continue
		}

		state, err := chaindrive.ReadPinnedMasquerade(filepath.Join(c.pinRoot, name), 0)
		if err != nil {
			logrus.Errorf("reading the masquerade of network %s: %s", network, err)

			continue
		}

		ch <- prometheus.MustNewConstMetric(masqueradePacketsDesc, prometheus.CounterValue,
			float64(state.Counters.NATIn), network, "nat_in")
		ch <- prometheus.MustNewConstMetric(masqueradePacketsDesc, prometheus.CounterValue,
			float64(state.Counters.NATInMiss), network, "nat_in_miss")
		ch <- prometheus.MustNewConstMetric(masqueradeEntriesDesc, prometheus.GaugeValue,
			float64(len(state.Entries)), network)
		ch <- prometheus.MustNewConstMetric(masqueradeCapacityDesc, prometheus.GaugeValue,
			float64(state.Capacity), network)
	}
}
