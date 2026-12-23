package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"nelan/internal/network"
	"nelan/internal/platform"
	"nelan/internal/routing"
)

const (
	namesCheckInterval = 10 * time.Second
	namesApplyTimeout  = 20 * time.Second
	namesMaxBypass     = 1024

	probeTimeout  = 5 * time.Second
	probeInterval = time.Minute
	probeMaxHosts = 8
)

// NameManager directs the system to a loopback DNS server for internal zones
// and keeps internal names away from the system proxy. Apply may be called
// again to change the settings or repair the system's.
type NameManager interface {
	Apply(ctx context.Context, settings platform.NameSettings) error
	Remove(ctx context.Context) error
}

// NameSource resolves the names of internal zones. *Service implements it.
type NameSource interface {
	InternalZones() []InternalZone
	LookupInternal(ctx context.Context, host string) ([]netip.Addr, error)
	Reachable(host string, addresses []netip.Addr) (reachable []netip.Addr, preferred bool)
	IPv4Routes() []netip.Prefix
	Generation() uint64
	Subscribe() (<-chan struct{}, func())
}

// tunNames makes internal names usable while TUN runs, which only carries
// connections to addresses. It also routes what gateways publish later.
type tunNames struct {
	manager NameManager
	source  NameSource
	router  *tunRouter
	logs    *LogStore
	server  *network.DNSServer
	cancel  context.CancelFunc
	done    chan struct{}

	// Used by start, then only by watch, then only by stop.
	applied  platform.NameSettings
	problem  string
	conflict string
	probes   map[string]zoneProbe
}

// zoneProbe is what the addresses of a zone's hosts said about it.
type zoneProbe struct {
	hosts   string // the hosts asked for
	owned   bool
	decided bool
	next    time.Time
}

// startTunNames returns a running tunNames even when the system could not be
// set up; it keeps trying until stop.
func startTunNames(ctx context.Context, manager NameManager, source NameSource, router *tunRouter, logs *LogStore) (*tunNames, error) {
	n := &tunNames{manager: manager, source: source, router: router, logs: logs, done: make(chan struct{}), probes: make(map[string]zoneProbe)}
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
	refresh := func() uint64 {
		generation := n.source.Generation()
		n.router.add(ctx, n.source.IPv4Routes())
		if n.probe(ctx) || !n.wanted().Equal(n.applied) {
			_ = n.sync(ctx)
		}
		return generation
	}
	// The zones may have changed before Subscribe.
	seen := refresh()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			// Most changes are only about traffic.
			if n.source.Generation() != seen {
				seen = refresh()
			}
		case <-ticker.C:
			seen = refresh()
			_ = n.sync(ctx) // Repairs what other software changed.
		}
	}
}

// probe finds out which zones belong to the organization, as described at
// InternalZone: some host in them has a private address. It reports whether
// that changed anything.
func (n *tunNames) probe(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	type result struct {
		zone  string
		probe zoneProbe
	}
	zones := n.source.InternalZones()
	results := make(chan result, len(zones))
	current := make(map[string]zoneProbe, len(zones))
	var workers sync.WaitGroup
	for _, zone := range zones {
		hosts := slices.DeleteFunc(slices.Clone(zone.Hosts), func(host string) bool { return strings.HasPrefix(host, "*.") })
		hosts = hosts[:min(len(hosts), probeMaxHosts)]
		asked := strings.Join(hosts, " ")
		last := n.probes[zone.Name]
		if last.hosts != asked {
			last = zoneProbe{hosts: asked, owned: last.owned, decided: last.owned}
		}
		current[zone.Name] = last
		if zone.Owned || last.decided || len(hosts) == 0 || time.Now().Before(last.next) {
			continue
		}
		workers.Go(func() {
			probe := zoneProbe{hosts: asked, decided: true, next: time.Now().Add(probeInterval)}
			for _, host := range hosts {
				addresses, err := n.source.LookupInternal(ctx, host)
				if slices.ContainsFunc(addresses, isPrivateAddress) {
					probe.owned, probe.decided = true, true
					break
				}
				if err != nil {
					probe.decided = false
				}
			}
			results <- result{zone.Name, probe}
		})
	}
	workers.Wait()
	close(results)
	changed := false
	for result := range results {
		current[result.zone] = result.probe
		changed = changed || result.probe.owned
	}
	n.probes = current
	return changed
}

// wanted returns the system settings for the current zones.
func (n *tunNames) wanted() platform.NameSettings {
	settings := platform.NameSettings{Port: n.server.Port()}
	zones := n.source.InternalZones()
	for _, zone := range zones[:min(len(zones), platform.MaxNameZones)] {
		settings.Zones = append(settings.Zones, zone.Name)
		if zone.Owned || n.probes[zone.Name].owned {
			settings.Bypass = append(settings.Bypass, zone.Name, "*."+zone.Name)
		} else {
			// Other names in it may need the proxy.
			settings.Bypass = append(settings.Bypass, zone.Hosts...)
		}
	}
	settings.Bypass = settings.Bypass[:min(len(settings.Bypass), namesMaxBypass)]
	return settings
}

func (n *tunNames) sync(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, namesApplyTimeout)
	defer cancel()
	wanted := n.wanted()
	var err error
	if len(wanted.Zones) > 0 {
		err = n.manager.Apply(ctx, wanted)
	} else if len(n.applied.Zones) > 0 {
		err = n.manager.Remove(ctx)
	}
	conflict := ""
	if skipped := (*platform.ZoneConflictError)(nil); errors.As(err, &skipped) {
		// The other zones work.
		conflict, err = skipped.Error(), nil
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
	if n.problem != "" || !slices.Equal(wanted.Zones, n.applied.Zones) {
		if len(wanted.Zones) > 0 {
			n.logs.Addf(LogInfo, "内网域名已由 nelan 解析：%s", strings.Join(wanted.Zones, "、"))
			if total := len(n.source.InternalZones()); total > len(wanted.Zones) {
				n.logs.Addf(LogWarn, "内网域名共 %d 个，超出上限，仅接管前 %d 个", total, len(wanted.Zones))
			}
		} else {
			n.logs.Add(LogInfo, "已还原内网域名解析")
		}
	}
	if conflict != "" && conflict != n.conflict {
		n.logs.Add(LogWarn, conflict)
	}
	n.problem, n.conflict, n.applied = "", conflict, wanted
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
	if err != nil && !isUnknownName(err) {
		return network.DNSAnswer{}, err
	}
	if len(addresses) == 0 {
		zones := n.source.InternalZones()
		if routing.ParentZone(host, func(name string) bool {
			return slices.ContainsFunc(zones, func(zone InternalZone) bool { return zone.Name == name })
		}) == "" {
			return network.DNSAnswer{}, routing.ErrOffline
		}
		return network.DNSAnswer{}, nil
	}
	reachable, preferred := n.source.Reachable(host, addresses)
	if routed := n.router.addAddresses(ctx, reachable); len(routed) > 0 {
		return network.DNSAnswer{Addresses: routed, Preferred: preferred}, nil
	}
	return network.DNSAnswer{Addresses: addresses}, nil
}
