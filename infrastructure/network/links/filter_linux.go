package links

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// FilterPinPrefix is the prefix of the pin directories of the filters of the uplinks, under the
// pin root, beside the links and the masquerades.
const FilterPinPrefix = "_filter-"

var errInvalidFilter = errors.New("invalid uplink filter")

// UplinkFilter is the filter of an uplink of the host: an XDP program, in front of the stack
// and the masquerade, that drops what comes from blocked sources, and TCP SYNs over the rate of
// a source or of a destination.
type UplinkFilter struct {
	Uplink string
	Mode   chaindrive.FilterMode
	// Blocked are the source prefixes whose packets are dropped.
	Blocked []netip.Prefix
	// SYNPerSource and SYNPerDestination are the TCP SYNs a second of a source, an IPv4
	// address or an IPv6 /64, and to an address and port of the host; zero is no limit.
	SYNPerSource, SYNPerDestination uint32
}

// ParseUplinkFilter parses the filter of an uplink from UPLINK and options, separated by
// commas: mode=native|generic, block=PREFIX (repeated), syn-source=RATE and
// syn-destination=RATE. For example: eth0,block=198.51.100.0/24,syn-destination=2000.
func ParseUplinkFilter(value string) (UplinkFilter, error) {
	fields := strings.Split(value, ",")

	filter := UplinkFilter{Uplink: fields[0], Mode: chaindrive.FilterNative}
	if filter.Uplink == "" || strings.Contains(filter.Uplink, "=") {
		return UplinkFilter{}, fmt.Errorf("%w %q: want UPLINK[,OPTION=VALUE...]", errInvalidFilter, value)
	}

	for _, field := range fields[1:] {
		key, val, _ := strings.Cut(field, "=")

		var err error

		switch key {
		case "mode":
			filter.Mode = chaindrive.FilterMode(val)
			if filter.Mode != chaindrive.FilterNative && filter.Mode != chaindrive.FilterGeneric {
				err = errors.New("want native or generic")
			}
		case "block":
			var prefix netip.Prefix
			if prefix, err = netip.ParsePrefix(val); err == nil && prefix != prefix.Masked() {
				err = errors.New("the prefix has host bits")
			}

			filter.Blocked = append(filter.Blocked, prefix)
		case "syn-source":
			filter.SYNPerSource, err = parseRate(val)
		case "syn-destination":
			filter.SYNPerDestination, err = parseRate(val)
		default:
			err = errors.New("unknown option")
		}

		if err != nil {
			return UplinkFilter{}, fmt.Errorf("%w %q: %s: %w", errInvalidFilter, value, field, err)
		}
	}

	return filter, nil
}

func parseRate(value string) (uint32, error) {
	rate, err := strconv.ParseUint(value, 10, 32)
	if err != nil || rate == 0 {
		return 0, errors.New("want a positive number a second")
	}

	return uint32(rate), nil
}

// ParseUplinkFilters parses the filters of uplinks. An uplink has one filter at most.
func ParseUplinkFilters(values []string) ([]UplinkFilter, error) {
	filters := make([]UplinkFilter, 0, len(values))
	seen := map[string]bool{}

	for _, value := range values {
		filter, err := ParseUplinkFilter(value)
		if err != nil {
			return nil, err
		}

		if seen[filter.Uplink] {
			return nil, fmt.Errorf("%w %q: uplink %s has a filter already", errInvalidFilter, value, filter.Uplink)
		}

		seen[filter.Uplink] = true
		filters = append(filters, filter)
	}

	return filters, nil
}

// ReconcileFilters puts the filters on their uplinks, or takes over those pinned in pinRoot and
// puts their blocklists and limits in place, and takes the pinned filters of uplinks that have
// none any more off them. A filter is pinned, so it keeps filtering while flintlockd is stopped;
// starting flintlockd without it removes it.
func ReconcileFilters(pinRoot string, filters []UplinkFilter) error {
	if pinRoot == "" {
		pinRoot = DefaultPinRoot
	}

	configured := map[string]bool{}

	for _, filter := range filters {
		configured[FilterPinPrefix+filter.Uplink] = true

		built, err := chaindrive.NewFilter(chaindrive.FilterSpec{
			Uplink: filter.Uplink, Mode: filter.Mode, PinDir: filepath.Join(pinRoot, FilterPinPrefix+filter.Uplink),
			Blocked: filter.Blocked, SYNPerSource: filter.SYNPerSource, SYNPerDestination: filter.SYNPerDestination,
		})
		if err != nil {
			return fmt.Errorf("the filter of uplink %s: %w", filter.Uplink, err)
		}

		logrus.WithField("service", "network_link").Infof(
			"filtering uplink %s in %s mode: %d blocked prefixes, %d SYNs a second of a source, %d of a destination",
			filter.Uplink, filter.Mode, len(filter.Blocked), filter.SYNPerSource, filter.SYNPerDestination)

		_ = built.Close()
	}

	pinned, err := chaindrive.ListPinned(pinRoot)
	if err != nil {
		return err
	}

	for _, name := range pinned {
		uplink, ok := strings.CutPrefix(name, FilterPinPrefix)
		if !ok || configured[name] {
			continue
		}

		logrus.WithField("service", "network_link").Infof("removing the filter of uplink %s, which has none any more", uplink)

		if err := chaindrive.DeletePinnedFilter(filepath.Join(pinRoot, name)); err != nil {
			return fmt.Errorf("removing the filter of uplink %s: %w", uplink, err)
		}
	}

	return nil
}
