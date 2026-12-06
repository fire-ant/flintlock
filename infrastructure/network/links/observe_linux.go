package links

import (
	"context"
	"errors"
	"os"
	"strconv"
	"sync"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// Networks returns the networks of the host, which interfaces may name.
func (s *service) Networks() []models.HostNetwork {
	networks := make([]Network, 0, len(s.networks))
	for _, network := range s.networks {
		networks = append(networks, network)
	}

	return Describe(networks)
}

// State reads what the link of an interface keeps of its traffic, and what the masquerade
// of its network keeps of its connections, from their pins.
func (s *service) State(_ context.Context, input ports.LinkInput) (*ports.LinkState, error) {
	link, err := chaindrive.ReadPinnedLink(s.pinDir(input.VMID.UID()))
	if err != nil {
		return nil, err
	}

	state := &ports.LinkState{Counters: link.Counters.ByName(), FlowCapacity: link.FlowCapacity}

	for _, addr := range link.LearnedSources {
		state.LearnedSources = append(state.LearnedSources, addr.String())
	}

	for _, flow := range link.Flows {
		state.Connections = append(state.Connections, ports.LinkConnection{
			Protocol: protocolName(flow.Protocol), Guest: flow.Guest.String(), Peer: flow.Peer.String(), Idle: flow.Idle,
		})
	}

	network, ok := s.networks[input.Network]
	if !ok || network.Masquerade == nil {
		return state, nil
	}

	dir := s.masqueradePinDir(network)
	if _, err := os.Stat(dir); err != nil {
		return state, nil //nolint:nilerr // a masquerade that no guest used has nothing to show
	}

	masquerade, err := chaindrive.ReadPinnedMasquerade(dir, 0)
	if err != nil {
		return nil, err
	}

	state.NATEntries, state.NATCapacity = len(masquerade.Entries), masquerade.Capacity

	for _, entry := range masquerade.Entries {
		if entry.PrimaryIndex != input.Index {
			continue
		}

		state.Connections = append(state.Connections, ports.LinkConnection{
			Masquerade: true, Protocol: protocolName(entry.Protocol), Guest: entry.Guest.String(),
			Peer: entry.Remote.String(), NATPort: entry.Port, Idle: entry.Idle,
		})
	}

	return state, nil
}

// WatchEvents sends the drops of the link of an interface until ctx is done or send fails.
func (s *service) WatchEvents(
	ctx context.Context, input ports.LinkInput, send func(ports.LinkEvent) error,
) error {
	events, unsubscribe, err := s.subscribe(input.VMID.UID())
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-events:
			if !ok {
				return errEventsEnded
			}

			if err := send(event); err != nil {
				return err
			}
		}
	}
}

// eventHub hands the events of a link to its watchers. A ring buffer hands each event to one
// reader, so the watchers of a link share one.
type eventHub struct {
	reader   *chaindrive.EventReader
	watchers map[int]chan ports.LinkEvent
	next     int
}

// watcherBuffer is how many events a watcher may be behind before it misses events.
const watcherBuffer = 256

func (s *service) subscribe(uid string) (<-chan ports.LinkEvent, func(), error) {
	s.eventsMu.Lock()
	defer s.eventsMu.Unlock()

	hub, ok := s.hubs[uid]
	if !ok {
		reader, err := chaindrive.WatchPinnedEvents(s.pinDir(uid))
		if err != nil {
			return nil, nil, err
		}

		hub = &eventHub{reader: reader, watchers: map[int]chan ports.LinkEvent{}}
		s.hubs[uid] = hub

		go s.dispatch(uid, hub)
	}

	id := hub.next
	hub.next++

	events := make(chan ports.LinkEvent, watcherBuffer)
	hub.watchers[id] = events

	unsubscribe := func() {
		s.eventsMu.Lock()
		defer s.eventsMu.Unlock()

		if _, ok := hub.watchers[id]; !ok {
			return
		}

		delete(hub.watchers, id)
		close(events)

		if len(hub.watchers) == 0 {
			delete(s.hubs, uid)
			_ = hub.reader.Close()
		}
	}

	return events, unsubscribe, nil
}

// dispatch reads the events of a link and hands them to its watchers, until the reader is
// closed.
func (s *service) dispatch(uid string, hub *eventHub) {
	for {
		event, err := hub.reader.Read()
		if err != nil {
			s.eventsMu.Lock()
			defer s.eventsMu.Unlock()

			// The last watcher closed the reader; any other error ends the watch of all.
			if s.hubs[uid] == hub {
				delete(s.hubs, uid)
				_ = hub.reader.Close()

				for id, events := range hub.watchers {
					delete(hub.watchers, id)
					close(events)
				}
			}

			return
		}

		sent := ports.LinkEvent{
			Time: event.Time, Reason: event.Reason, Direction: event.Direction,
		}

		if event.Source.IsValid() {
			sent.Protocol = protocolName(event.Protocol)
			sent.Source, sent.Destination = event.Source.String(), event.Destination.String()
		}

		s.eventsMu.Lock()
		for _, events := range hub.watchers {
			select {
			case events <- sent:
			default: // a watcher that does not keep up misses events
			}
		}
		s.eventsMu.Unlock()
	}
}

var errEventsEnded = errors.New("the events of the link ended")

func protocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "ipv6-icmp"
	}

	return strconv.Itoa(int(protocol))
}

// eventsState is the state of the watchers of the service.
type eventsState struct {
	eventsMu sync.Mutex
	hubs     map[string]*eventHub
}
