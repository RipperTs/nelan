package app_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"nelan/internal/app"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/tun"
	"nelan/internal/vpn"
)

// growingTunnel and growingRoutes accept routes while TUN runs.
type growingTunnel struct{ fakeTunnel }

func (*growingTunnel) AddRoutes([]netip.Prefix) error { return nil }

type growingRoutes struct {
	mu        sync.Mutex
	installed []netip.Prefix
	refuse    netip.Prefix
	removeErr error
}

func (r *growingRoutes) Install(_ context.Context, _ string, prefixes []netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.installed = slices.Clone(prefixes)
	return nil
}

func (r *growingRoutes) Add(_ context.Context, _ string, prefixes []netip.Prefix) ([]netip.Prefix, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var added []netip.Prefix
	var err error
	for _, prefix := range prefixes {
		if prefix == r.refuse {
			err = errors.New("已有路由")
			continue
		}
		added = append(added, prefix)
	}
	r.installed = append(r.installed, added...)
	return added, err
}

func (r *growingRoutes) Remove(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removeErr
}

func (r *growingRoutes) has(prefix string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.installed, netip.MustParsePrefix(prefix))
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func ip4(address string) netip.Addr { return netip.MustParseAddr(address) }

func domainResource(host string, port uint16) routing.Resource {
	return routing.Resource{AppID: host, Domain: host, FirstPort: port, LastPort: port, Protocol: "tcp"}
}

func rangeResource(first, last string, port uint16) routing.Resource {
	return routing.Resource{AppID: first, First: ip4(first), Last: ip4(last), FirstPort: port, LastPort: port, Protocol: "tcp"}
}

func newDNSGateway(hosts map[string][]netip.Addr, resources ...routing.Resource) dnsGateway {
	return dnsGateway{echoGateway: echoGateway{resources: resources}, hosts: hosts, lookups: new(atomic.Int64), dialed: make(chan string, 8)}
}

// openGateways has one profile per gateway, named by its key and offline.
func openGateways(t *testing.T, gateways map[string]app.Session) *app.Service {
	t.Helper()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateways[settings.Username], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	for id := range gateways {
		if err := service.SaveProfile(store.Profile{ID: id, Name: id, Gateway: "vpn-" + strings.ToLower(id) + ".example.org", Username: id}); err != nil {
			t.Fatal(err)
		}
	}
	return service
}

func connect(t *testing.T, service *app.Service, id string) {
	t.Helper()
	if err := service.Connect(id, ""); err != nil {
		t.Fatal(err)
	}
	waitForProfileOnline(t, service, id)
}

func growingMode(t *testing.T, service *app.Service, names *fakeNames) (*app.TunMode, *growingRoutes) {
	t.Helper()
	device, routes := &growingTunnel{fakeTunnel{name: "utun9"}}, &growingRoutes{}
	mode := app.NewTunMode(service.IPv4Routes, service.DialTUNContext,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return device, nil })
	mode.WithLogger(service.Logs())
	mode.WithRoutes(routes)
	mode.WithNames(names, service)
	t.Cleanup(func() { _ = mode.Close(context.Background()) })
	if err := mode.Set(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	return mode, routes
}

func resolveWith(t *testing.T, names *fakeNames, host string) []netip.Addr {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	addresses, err := names.resolver().LookupNetIP(ctx, "ip4", host+".")
	if err != nil {
		t.Fatalf("lookup %s: %v", host, err)
	}
	for i := range addresses {
		addresses[i] = addresses[i].Unmap()
	}
	return addresses
}

func TestTunReachesHostsPublishedOnlyByName(t *testing.T) {
	gateway := newDNSGateway(map[string][]netip.Addr{"oa.example.com": {ip4("10.1.0.5")}},
		domainResource("oa.example.com", 443), rangeResource("10.9.0.0", "10.9.0.255", 443))
	service := openGateways(t, map[string]app.Session{"A": gateway})
	connect(t, service, "A")
	names := newFakeNames()
	_, routes := growingMode(t, service, names)

	if got := resolveWith(t, names, "oa.example.com"); !slices.Equal(got, []netip.Addr{ip4("10.1.0.5")}) {
		t.Fatalf("oa = %v", got)
	}
	if !routes.has("10.1.0.5/32") {
		t.Fatalf("no route to the resolved address: %v", routes.installed)
	}
	conn, err := service.DialTUNContext(t.Context(), "tcp", "10.1.0.5:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := <-gateway.dialed; got != "oa.example.com:443" {
		t.Fatalf("dialed %s", got)
	}
	// The name does not open other ports.
	if _, err := service.DialTUNContext(t.Context(), "tcp", "10.1.0.5:22"); !errors.Is(err, routing.ErrUnmatched) {
		t.Fatalf("err = %v, want ErrUnmatched", err)
	}
}

func TestTunRoutesGatewaysConnectedLater(t *testing.T) {
	service := openGateways(t, map[string]app.Session{
		"A": newDNSGateway(nil, domainResource("oa.example.com", 443), rangeResource("10.1.0.0", "10.1.0.255", 443)),
		"B": newDNSGateway(map[string][]netip.Addr{"git.example.net": {ip4("10.2.0.7")}}, domainResource("git.example.net", 80), rangeResource("10.2.0.0", "10.2.0.255", 443)),
	})
	connect(t, service, "A")
	names := newFakeNames()
	_, routes := growingMode(t, service, names)
	connect(t, service, "B")
	names.wait(t, "example.com", "example.net", "example.org")
	eventually(t, "routes of B", func() bool { return routes.has("10.2.0.0/24") })
}

func TestTunKeepsPublicAnswerForUnusableAddresses(t *testing.T) {
	gateway := newDNSGateway(nil, domainResource("oa.example.com", 80),
		rangeResource("10.1.0.0", "10.1.0.255", 22), rangeResource("10.2.0.0", "10.2.0.255", 443))
	service := openGateways(t, map[string]app.Session{"A": gateway})
	connect(t, service, "A")
	for _, test := range []struct {
		host, address string
		reachable     bool
		preferred     bool
	}{
		{"www.example.com", "10.1.0.6", true, false}, // SSH only
		{"jump.example.com", "10.2.0.6", true, true},
		{"far.example.com", "10.3.0.6", false, false},
		{"oa.example.com", "10.3.0.7", true, true}, // published by name
	} {
		reachable, preferred := service.Reachable(test.host, []netip.Addr{ip4(test.address)})
		if (len(reachable) == 1) != test.reachable || preferred != test.preferred {
			t.Errorf("%s: %v, %v", test.host, reachable, preferred)
		}
	}
}

func TestBypassCoversOnlyZonesOfTheOrganization(t *testing.T) {
	gateway := newDNSGateway(map[string][]netip.Addr{
		"scholar.google.com": {ip4("142.250.0.1")},
		"oa.example.com":     {ip4("10.1.0.5")},
	}, domainResource("scholar.google.com", 443), domainResource("oa.example.com", 80), domainResource("*.lab.example.net", 443),
		rangeResource("10.1.0.0", "10.1.0.255", 443))
	service := openGateways(t, map[string]app.Session{"A": gateway})
	connect(t, service, "A")
	names := newFakeNames()
	growingMode(t, service, names)
	want := []string{"example.com", "*.example.com", "*.lab.example.net", "example.org", "*.example.org", "scholar.google.com"}
	eventually(t, "the whole internal zone", func() bool { return slices.Equal(names.bypassed(), want) })
}

func TestPublishedHostsOfDisabledAppsAreLeftAlone(t *testing.T) {
	gateway := newDNSGateway(nil, domainResource("oa.example.com", 80), rangeResource("10.2.0.0", "10.2.0.255", 443))
	gateway.published = map[string][]netip.Addr{"oa.example.com": {ip4("10.1.0.5")}, "git.example.net": {ip4("10.2.0.7")}}
	service := openGateways(t, map[string]app.Session{"A": gateway})
	connect(t, service, "A")
	if got := zoneNames(service); !slices.Equal(got, []string{"example.com", "example.net", "example.org"}) {
		t.Fatalf("zones = %v", got)
	}
	for _, step := range []struct {
		disable string
		want    []string
	}{{"oa.example.com", []string{"example.net", "example.org"}}, {"10.2.0.0", []string{"example.org"}}} {
		if err := service.SetEnabled("A", step.disable, false); err != nil {
			t.Fatal(err)
		}
		if got := zoneNames(service); !slices.Equal(got, step.want) {
			t.Fatalf("zones without %s = %v, want %v", step.disable, got, step.want)
		}
	}
}

func TestGatewayWithoutDNSOffersOnlyPublishedHosts(t *testing.T) {
	gateway := newDNSGateway(nil, domainResource("oa.example.com", 80), domainResource("git.example.net", 80))
	gateway.noDNS = true
	gateway.published = map[string][]netip.Addr{"git.example.net": {ip4("10.2.0.7")}}
	service := openGateways(t, map[string]app.Session{"A": gateway})
	connect(t, service, "A")
	if got := zoneNames(service); !slices.Equal(got, []string{"example.net"}) {
		t.Fatalf("zones = %v", got)
	}
}

// renewingGateway reports an expired session when asked for a name.
type renewingGateway struct {
	dnsGateway
	expired *atomic.Bool
}

func (g renewingGateway) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	if g.expired.Load() {
		return nil, vpn.ErrSessionExpired
	}
	return g.dnsGateway.LookupInternal(ctx, host)
}

func TestZonesStayWhileOneGatewayLogsInAgain(t *testing.T) {
	a := renewingGateway{newDNSGateway(map[string][]netip.Addr{"oa.example.com": {ip4("10.1.0.5")}}, domainResource("oa.example.com", 80)), new(atomic.Bool)}
	b := newDNSGateway(nil, domainResource("git.example.net", 80))
	logins := make(chan struct{})
	var asked atomic.Int64
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if settings.Username == "B" {
			return b, nil
		}
		if asked.Add(1) > 1 {
			select {
			case <-logins:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return a, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	for _, id := range []string{"A", "B"} {
		if err := service.SaveProfile(store.Profile{ID: id, Name: id, Gateway: "vpn.example.org", Username: id, Remember: true}); err != nil {
			t.Fatal(err)
		}
		if err := service.Connect(id, "secret"); err != nil {
			t.Fatal(err)
		}
		waitForProfileOnline(t, service, id)
	}
	a.expired.Store(true)
	if _, err := service.LookupInternal(t.Context(), "jump.example.com"); !errors.Is(err, vpn.ErrSessionExpired) {
		t.Fatalf("err = %v", err)
	}
	eventually(t, "the new login", func() bool { return asked.Load() == 2 })
	if got := zoneNames(service); !slices.Equal(got, []string{"example.com", "example.net", "example.org"}) {
		t.Fatalf("zones while A logs in again = %v", got)
	}
	// Unknown for now, not nonexistent.
	if _, err := service.LookupInternal(t.Context(), "oa.example.com"); !errors.Is(err, routing.ErrOffline) {
		t.Fatalf("err = %v, want ErrOffline", err)
	}
	a.expired.Store(false)
	close(logins)
	waitForProfileOnline(t, service, "A")
	if got, err := service.LookupInternal(t.Context(), "oa.example.com"); err != nil || len(got) != 1 {
		t.Fatalf("after the login: %v, %v", got, err)
	}
	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}
	if got := zoneNames(service); !slices.Equal(got, []string{"example.net", "example.org"}) {
		t.Fatalf("zones after disconnecting A = %v", got)
	}
}

func TestFailedLookupsAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gateway := newDNSGateway(nil, domainResource("oa.example.com", 80))
		gateway.err = errors.New("no answer")
		service := openGateways(t, map[string]app.Session{"A": gateway})
		connect(t, service, "A")
		since := lastLogID(service)
		var lookups sync.WaitGroup
		for range 8 {
			lookups.Go(func() {
				if _, err := service.LookupInternal(t.Context(), "www.example.com"); !errors.Is(err, gateway.err) {
					t.Errorf("err = %v", err)
				}
			})
		}
		lookups.Wait()
		if got, logs := gateway.lookups.Load(), routingLogsAfter(service, since); got != 1 || len(logs) != 1 {
			t.Fatalf("%d lookups and %d log lines for one silent gateway", got, len(logs))
		}
		time.Sleep(time.Minute)
		_, _ = service.LookupInternal(t.Context(), "www.example.com")
		if got := gateway.lookups.Load(); got != 2 {
			t.Fatalf("lookups = %d, want another one later", got)
		}
	})
}

func TestTunStopFailures(t *testing.T) {
	service := openGateways(t, map[string]app.Session{"A": newDNSGateway(nil, domainResource("oa.example.com", 80), rangeResource("10.1.0.0", "10.1.0.255", 443))})
	connect(t, service, "A")
	names := newFakeNames()
	mode, routes := growingMode(t, service, names)

	// TUN goes on, so names must keep working.
	routes.removeErr = errors.New("busy")
	if err := mode.Set(t.Context(), false); !errors.Is(err, routes.removeErr) || !mode.Active() {
		t.Fatalf("stop: %v", err)
	}
	if zones, port := names.state(); !slices.Equal(zones, []string{"example.com", "example.org"}) || port == 0 {
		t.Fatalf("zones = %v, port %d after TUN stayed on", zones, port)
	}

	// TUN is off, so leftover name settings are no failure to stop it, and an
	// expired context must not leave routes behind.
	routes.removeErr = nil
	names.fail(errors.New("networksetup failed"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := mode.Set(ctx, false); err != nil || mode.Active() {
		t.Fatalf("stop: %v", err)
	}
}
