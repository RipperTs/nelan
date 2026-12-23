package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"nelan/internal/network"
	"nelan/internal/platform"
	"nelan/internal/routing"
)

const (
	namesCheckInterval = 10 * time.Second
	namesApplyTimeout  = 20 * time.Second
)

// NameManager directs the system to a loopback DNS server for internal zones.
// Apply may be called again to change the zones or repair the system settings.
type NameManager interface {
	Apply(ctx context.Context, zones []string, port int) error
	Remove(ctx context.Context) error
}

// NameSource resolves the names of internal zones. *Service implements it.
type NameSource interface {
	InternalZones() []string
	Connecting() bool
	LookupInternal(ctx context.Context, host string) ([]netip.Addr, error)
	Subscribe() (<-chan struct{}, func())
}

// tunNames makes internal names usable while TUN runs, which only carries
// connections to addresses.
type tunNames struct {
	manager NameManager
	source  NameSource
	routes  []netip.Prefix
	logs    *LogStore
	server  *network.DNSServer
	cancel  context.CancelFunc
	done    chan struct{}

	// Used by start, then only by watch, then only by stop.
	applied []string
	problem string
}

// startTunNames returns a running tunNames even when the system could not be
// set up; it keeps trying until stop.
func startTunNames(ctx context.Context, manager NameManager, source NameSource, routes []netip.Prefix, logs *LogStore) (*tunNames, error) {
	n := &tunNames{manager: manager, source: source, routes: routes, logs: logs, done: make(chan struct{})}
	server, err := network.ListenDNS(n.lookup)
	if err != nil {
		return nil, fmt.Errorf("启动内网 DNS 失败：%w", err)
	}
	n.server = server
	err = n.sync(ctx)
	watch, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	go n.watch(watch)
	return n, err
}

func (n *tunNames) watch(ctx context.Context) {
	defer close(n.done)
	changes, unsubscribe := n.source.Subscribe()
	defer unsubscribe()
	ticker := time.NewTicker(namesCheckInterval)
	defer ticker.Stop()
	for {
		// The zones may have changed before Subscribe.
		if !slices.Equal(n.wanted(), n.applied) {
			_ = n.sync(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-changes:
		case <-ticker.C:
			_ = n.sync(ctx)
		}
	}
}

// wanted returns the zones to hand to nelan now. They stay while a dropped
// session logs in again, so names do not flip to their public answers.
func (n *tunNames) wanted() []string {
	zones := n.source.InternalZones()
	if len(zones) == 0 && n.source.Connecting() {
		return n.applied
	}
	return zones[:min(len(zones), platform.MaxNameZones)]
}

func (n *tunNames) sync(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, namesApplyTimeout)
	defer cancel()
	zones := n.wanted()
	var err error
	if len(zones) > 0 {
		err = n.manager.Apply(ctx, zones, n.server.Port())
	} else if len(n.applied) > 0 {
		err = n.manager.Remove(ctx)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		if n.problem != err.Error() {
			n.problem = err.Error()
			n.logs.Addf(LogError, "内网域名接管失败：%v", err)
		}
		return err
	}
	if n.problem != "" || !slices.Equal(zones, n.applied) {
		if len(zones) > 0 {
			n.logs.Addf(LogInfo, "内网域名已由 nelan 解析：%s", strings.Join(zones, "、"))
			if total := len(n.source.InternalZones()); total > len(zones) {
				n.logs.Addf(LogWarn, "内网域名共 %d 个，超出上限，仅接管前 %d 个", total, len(zones))
			}
		} else {
			n.logs.Add(LogInfo, "已还原内网域名解析")
		}
	}
	n.problem, n.applied = "", slices.Clone(zones)
	return nil
}

// stop undoes everything. The DNS server goes last, after the system no longer
// asks it.
func (n *tunNames) stop(ctx context.Context) error {
	n.cancel()
	<-n.done
	err := n.manager.Remove(ctx)
	if err != nil {
		err = fmt.Errorf("还原内网域名设置失败：%w", err)
	}
	return errors.Join(err, n.server.Close())
}

// lookup prefers addresses the tunnel carries. The gateway's DNS often knows
// public names as well, which keep their usual answers.
func (n *tunNames) lookup(ctx context.Context, host string) (network.DNSAnswer, error) {
	addresses, err := n.source.LookupInternal(ctx, host)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		err = nil
	}
	if err != nil {
		return network.DNSAnswer{}, err
	}
	if len(addresses) == 0 {
		zones := n.source.InternalZones()
		if routing.ParentZone(host, func(zone string) bool { return slices.Contains(zones, zone) }) == "" {
			return network.DNSAnswer{}, routing.ErrOffline
		}
		return network.DNSAnswer{}, nil
	}
	var routed []netip.Addr
	for _, address := range addresses {
		if slices.ContainsFunc(n.routes, func(route netip.Prefix) bool { return route.Contains(address) }) {
			routed = append(routed, address)
		}
	}
	if len(routed) > 0 {
		return network.DNSAnswer{Addresses: routed, Preferred: true}, nil
	}
	return network.DNSAnswer{Addresses: addresses}, nil
}
