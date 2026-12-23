package app

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"nelan/internal/platform"
	"nelan/internal/tun"
)

const (
	tunRouteRetryInterval = time.Minute
	tunRoutesMaxAdded     = 4096
)

// routeAdder and routeAccepter are what adding routes to a running TUN takes.
// Devices and route managers without them keep the routes they started with.
type routeAdder interface {
	Add(ctx context.Context, interfaceName string, prefixes []netip.Prefix) (added []netip.Prefix, err error)
}

type routeAccepter interface {
	AddRoutes(prefixes []netip.Prefix) error
}

var (
	_ routeAdder    = (*platform.Routes)(nil)
	_ routeAccepter = (*tun.Tunnel)(nil)
)

// tunRouter knows which addresses reach the running TUN device and adds more.
// Routes stay until TUN stops: traffic to an app that was disabled meanwhile
// must be refused by nelan instead of silently taking another way.
type tunRouter struct {
	device  TunDevice
	manager RouteManager
	logs    *LogStore

	adding  sync.Mutex // one add at a time; guards the fields below
	refused map[netip.Prefix]time.Time
	added   int

	mu     sync.Mutex
	routes []netip.Prefix
}

func newTunRouter(device TunDevice, manager RouteManager, routes []netip.Prefix, logs *LogStore) *tunRouter {
	return &tunRouter{device: device, manager: manager, routes: slices.Clone(routes), logs: logs, refused: make(map[netip.Prefix]time.Time)}
}

func (r *tunRouter) covers(prefix netip.Prefix) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.routes, func(route netip.Prefix) bool {
		return route.Bits() <= prefix.Bits() && route.Contains(prefix.Addr())
	})
}

// missing drops prefixes that are routed already or were refused lately.
func (r *tunRouter) missing(prefixes []netip.Prefix) []netip.Prefix {
	var missing []netip.Prefix
	for _, prefix := range prefixes {
		if !r.covers(prefix) && time.Now().After(r.refused[prefix]) {
			missing = append(missing, prefix)
		}
	}
	return missing[:min(len(missing), tunRoutesMaxAdded-r.added)]
}

// add routes prefixes to TUN as far as possible and logs what is not.
func (r *tunRouter) add(ctx context.Context, prefixes []netip.Prefix) {
	manager, ok := r.manager.(routeAdder)
	device, accepts := r.device.(routeAccepter)
	if !ok || !accepts || !slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return !r.covers(prefix) }) {
		return
	}
	r.adding.Lock()
	defer r.adding.Unlock()
	missing := r.missing(prefixes)
	if len(missing) == 0 || ctx.Err() != nil {
		return
	}
	err := device.AddRoutes(missing)
	var added []netip.Prefix
	if err == nil {
		added, err = manager.Add(ctx, r.device.InterfaceName(), missing)
	}
	r.mu.Lock()
	r.routes = append(r.routes, added...)
	r.mu.Unlock()
	r.added += len(added)
	if len(added) > 0 {
		r.logs.Addf(LogInfo, "TUN 新增 %d 条路由", len(added))
	}
	if err == nil || ctx.Err() != nil {
		return
	}
	for _, prefix := range missing {
		if !slices.Contains(added, prefix) {
			r.refused[prefix] = time.Now().Add(tunRouteRetryInterval)
		}
	}
	r.logs.Addf(LogWarn, "部分内网地址无法加入 TUN 路由：%v", err)
}

// addAddresses returns those of addresses that reach TUN afterwards.
func (r *tunRouter) addAddresses(ctx context.Context, addresses []netip.Addr) []netip.Addr {
	prefixes := make([]netip.Prefix, len(addresses))
	for i, address := range addresses {
		prefixes[i] = netip.PrefixFrom(address, address.BitLen())
	}
	r.add(ctx, prefixes)
	var routed []netip.Addr
	for i, address := range addresses {
		if r.covers(prefixes[i]) {
			routed = append(routed, address)
		}
	}
	return routed
}
