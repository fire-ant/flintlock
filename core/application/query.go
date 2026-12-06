package application

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/pkg/log"
)

func (a *app) GetMicroVM(ctx context.Context, uid string) (*models.MicroVM, error) {
	logger := log.GetLogger(ctx).WithField("component", "app")
	logger.Tracef("querying microvm: %s", uid)

	if uid == "" {
		return nil, errUIDRequired
	}

	getOptions := ports.RepositoryGetOptions{
		UID: uid,
	}

	foundMvm, err := a.ports.Repo.Get(ctx, getOptions)
	if err != nil {
		return nil, fmt.Errorf("error attempting to locate microvm with uid: %s: %w", uid, err)
	}

	if foundMvm == nil {
		return nil, specNotFoundError{
			uid: uid,
		}
	}

	return foundMvm, nil
}

func (a *app) GetAllMicroVM(ctx context.Context, query models.ListMicroVMQuery) ([]*models.MicroVM, error) {
	logger := log.GetLogger(ctx).WithField("component", "app")
	logger.Tracef("querying all microvms: %v", query)

	foundMvms, err := a.ports.Repo.GetAll(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("error attempting to list microvms: %v: %w", query, err)
	}

	if foundMvms == nil {
		logger.Tracef("no microvms were found: %v", query)

		return []*models.MicroVM{}, nil
	}

	return foundMvms, nil
}

// linkedInterfaces returns the links of the interfaces of a microvm on networks that
// are attached.
func (a *app) linkedInterfaces(
	ctx context.Context, uid string,
) ([]ports.InterfaceNetworkState, []ports.LinkInput, error) {
	if uid == "" {
		return nil, nil, errUIDRequired
	}

	if a.ports.LinkService == nil {
		return nil, nil, errNoLinkService
	}

	found, err := a.ports.Repo.Get(ctx, ports.RepositoryGetOptions{UID: uid})
	if err != nil {
		return nil, nil, fmt.Errorf("getting microvm %s: %w", uid, err)
	}

	if found == nil {
		return nil, nil, specNotFoundError{uid: uid}
	}

	states := make([]ports.InterfaceNetworkState, 0, len(found.Spec.NetworkInterfaces))
	links := make([]ports.LinkInput, 0, len(found.Spec.NetworkInterfaces))

	for i := range found.Spec.NetworkInterfaces {
		iface := &found.Spec.NetworkInterfaces[i]

		network, linked := iface.LinkNetwork()
		status := found.Status.NetworkInterfaces[iface.GuestDeviceName]

		if !linked || status == nil || status.HostDeviceName == "" {
			continue
		}

		states = append(states, ports.InterfaceNetworkState{DeviceID: iface.GuestDeviceName, Network: network})
		links = append(links, ports.LinkInput{
			VMID: found.ID, Network: network, HostDeviceName: status.HostDeviceName, Index: status.Index,
		})
	}

	return states, links, nil
}

// HostNetworks returns the networks of the host, or none without a link service.
func (a *app) HostNetworks(_ context.Context) []models.HostNetwork {
	if a.ports.LinkService == nil {
		return nil
	}

	return a.ports.LinkService.Networks()
}

// GetNetworkState reads what the links of the interfaces of a microvm on networks keep of
// their traffic.
func (a *app) GetNetworkState(ctx context.Context, uid string) ([]ports.InterfaceNetworkState, error) {
	states, links, err := a.linkedInterfaces(ctx, uid)
	if err != nil {
		return nil, err
	}

	for i := range links {
		state, err := a.ports.LinkService.State(ctx, links[i])
		if err != nil {
			return nil, fmt.Errorf("reading the network state of interface %s: %w", states[i].DeviceID, err)
		}

		states[i].State = *state
	}

	return states, nil
}

// WatchNetworkEvents follows the drops of the links of the interfaces of a microvm on
// networks until ctx is done or send fails.
func (a *app) WatchNetworkEvents(ctx context.Context, uid string, send func(ports.InterfaceNetworkEvent) error) error {
	states, links, err := a.linkedInterfaces(ctx, uid)
	if err != nil {
		return err
	}

	if len(links) == 0 {
		return fmt.Errorf("%w: %s", errNoLinkedInterface, uid)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg     sync.WaitGroup
		sendMu sync.Mutex
		errs   = make([]error, len(links))
	)

	for i := range links {
		deviceID := states[i].DeviceID

		wg.Add(1)

		go func() {
			defer wg.Done()

			errs[i] = a.ports.LinkService.WatchEvents(ctx, links[i], func(event ports.LinkEvent) error {
				sendMu.Lock()
				defer sendMu.Unlock()

				return send(ports.InterfaceNetworkEvent{DeviceID: deviceID, Event: event})
			})

			// The end of one watch ends them all.
			cancel()
		}()
	}

	wg.Wait()

	return errors.Join(errs...)
}
