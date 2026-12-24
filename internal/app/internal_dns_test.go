package app_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"nelan/internal/app"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

// dnsGateway is a gateway with a DNS server of its own.
type dnsGateway struct {
	echoGateway
	hosts   map[string][]netip.Addr
	lookups *atomic.Int64
	dialed  chan string
	err     error
	// published are the hosts the gateway lists with addresses.
	published map[string][]netip.Addr
	noDNS     bool
}

func (g dnsGateway) PublishedHosts() map[string][]netip.Addr { return g.published }
func (g dnsGateway) HasDNS() bool                            { return !g.noDNS }

func (g dnsGateway) LookupInternal(_ context.Context, host string) ([]netip.Addr, error) {
	g.lookups.Add(1)
	if g.err != nil {
		return nil, g.err
	}
	if addresses := g.hosts[host]; addresses != nil {
		return addresses, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (g dnsGateway) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	g.dialed <- address
	return g.echoGateway.DialContext(ctx, network, address)
}

func openDNSGateway(t *testing.T, gateway dnsGateway) *app.Service {
	t.Helper()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	if err := service.SaveProfile(store.Profile{ID: "A", Name: "办公网", Gateway: "vpn.example.org", Username: "A"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForProfileOnline(t, service, "A")
	return service
}

func officeGateway() dnsGateway {
	return dnsGateway{
		echoGateway: echoGateway{resources: []routing.Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.corp.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "net", AppName: "内网", First: netip.MustParseAddr("10.1.0.0"), Last: netip.MustParseAddr("10.1.0.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		}},
		hosts: map[string][]netip.Addr{
			"oa.corp.example.com": {netip.MustParseAddr("10.1.0.5")},
			"jump.example.com":    {netip.MustParseAddr("172.16.0.1"), netip.MustParseAddr("10.1.0.6")},
			"far.example.com":     {netip.MustParseAddr("172.16.0.2")},
		},
		lookups: new(atomic.Int64),
		dialed:  make(chan string, 8),
	}
}

func zoneNames(service *app.Service) []string {
	var names []string
	for _, zone := range service.InternalZones() {
		names = append(names, zone.Name)
	}
	return names
}

func TestUnmatchedNamesUseGatewayDNS(t *testing.T) {
	gateway := officeGateway()
	service := openDNSGateway(t, gateway)
	ctx := t.Context()

	if got := zoneNames(service); !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Fatalf("InternalZones = %v", got)
	}
	dial := func(address, want string) {
		t.Helper()
		conn, err := service.DialSOCKSContext(ctx, "tcp", address)
		if err != nil {
			t.Fatalf("dial %s: %v", address, err)
		}
		conn.Close()
		if got := <-gateway.dialed; got != want {
			t.Fatalf("dial %s reached %s, want %s", address, got, want)
		}
	}
	dial("oa.corp.example.com:80", "oa.corp.example.com:80")
	if got := gateway.lookups.Load(); got != 0 {
		t.Fatalf("a matched name was looked up %d times", got)
	}
	dial("oa.corp.example.com:443", "10.1.0.5:443")
	// The first address is outside the resources, the second is inside.
	dial("jump.example.com:443", "10.1.0.6:443")
	dial("JUMP.example.com.:443", "10.1.0.6:443")
	if got := gateway.lookups.Load(); got != 2 {
		t.Fatalf("lookups = %d, want 2 with the repeated name cached", got)
	}

	since := lastLogID(service)
	if _, err := service.DialSOCKSContext(ctx, "tcp", "far.example.com:443"); !errors.Is(err, routing.ErrUnmatched) {
		t.Fatalf("err = %v, want ErrUnmatched", err)
	}
	if logs := routingLogsAfter(service, since); len(logs) != 1 || !strings.Contains(logs[0].Message, "172.16.0.2") {
		t.Fatalf("logs = %+v, want the internal address", logs)
	}

	before := gateway.lookups.Load()
	if _, err := service.DialSOCKSContext(ctx, "tcp", "www.example.net:443"); !errors.Is(err, routing.ErrUnmatched) {
		t.Fatalf("err = %v, want ErrUnmatched", err)
	}
	if got := gateway.lookups.Load(); got != before {
		t.Fatal("a name outside the internal zones reached the gateway DNS")
	}
}

func TestDisabledDomainIsNotAnInternalZone(t *testing.T) {
	service := openDNSGateway(t, officeGateway())
	if err := service.SetEnabled("A", "oa", false); err != nil {
		t.Fatal(err)
	}
	// Only the zone of the gateway itself stays.
	if got := zoneNames(service); !slices.Equal(got, []string{"example.org"}) {
		t.Fatalf("InternalZones = %v, want only the gateway's", got)
	}
}

func TestResolveRouteExplainsInternalAddress(t *testing.T) {
	service := openDNSGateway(t, officeGateway())
	for input, want := range map[string]struct {
		verdict app.RouteVerdict
		text    string
	}{
		"https://jump.example.com": {app.RouteMatched, "内网解析为 10.1.0.6"},
		"https://far.example.com":  {app.RouteUnmatched, "172.16.0.2"},
		"https://none.example.com": {app.RouteUnmatched, "未匹配"},
	} {
		got := service.ResolveRoute(t.Context(), service.TestRoute(input))
		if got.Verdict != want.verdict || !strings.Contains(got.Message, want.text) {
			t.Errorf("%s: %s %q, want %s %q", input, got.Verdict, got.Message, want.verdict, want.text)
		}
	}
}

func TestExpiredSessionDuringLookup(t *testing.T) {
	gateway := officeGateway()
	gateway.err = vpn.ErrSessionExpired
	service := openDNSGateway(t, gateway)
	if _, err := service.LookupInternal(t.Context(), "jump.example.com"); !errors.Is(err, vpn.ErrSessionExpired) {
		t.Fatalf("err = %v, want ErrSessionExpired", err)
	}
}
