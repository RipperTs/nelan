package app_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/platform"
	"nelan/internal/store"
	"nelan/internal/tun"
)

type fakeNames struct {
	mu        sync.Mutex
	zones     []string
	port      int
	bypass    []string
	err       error
	removeErr error
	notify    chan struct{}
}

func (f *fakeNames) Apply(_ context.Context, settings platform.NameSettings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.zones, f.port, f.bypass = slices.Clone(settings.Zones), settings.Port, slices.Clone(settings.Bypass)
	f.signal()
	return nil
}

func (f *fakeNames) Remove(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	f.zones, f.port, f.bypass = nil, 0, nil
	f.signal()
	return nil
}

func (f *fakeNames) signal() {
	select {
	case f.notify <- struct{}{}:
	default:
	}
}

func (f *fakeNames) state() ([]string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zones, f.port
}

func newFakeNames() *fakeNames { return &fakeNames{notify: make(chan struct{}, 1)} }

func (f *fakeNames) fail(removeErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeErr = removeErr
}

func (f *fakeNames) bypassed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bypass
}

// resolver asks the DNS server the system was pointed to.
func (f *fakeNames) resolver() *net.Resolver {
	_, port := f.state()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}}
}

func (f *fakeNames) wait(t *testing.T, want ...string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if zones, _ := f.state(); slices.Equal(zones, want) {
			return
		}
		select {
		case <-f.notify:
		case <-deadline:
			zones, _ := f.state()
			t.Fatalf("zones = %v, want %v", zones, want)
		}
	}
}

func namesMode(service *app.Service, names *fakeNames) (*app.TunMode, *fakeTunnel) {
	device := &fakeTunnel{name: "utun9"}
	mode := app.NewTunMode(service.IPv4Routes, service.DialTUNContext,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return device, nil })
	mode.WithLogger(service.Logs())
	mode.WithNames(names, service)
	return mode, device
}

func TestTunModeResolvesInternalNames(t *testing.T) {
	service := openDNSGateway(t, officeGateway())
	names := &fakeNames{notify: make(chan struct{}, 1)}
	mode, device := namesMode(service, names)
	if err := mode.Set(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	zones, port := names.state()
	if !slices.Equal(zones, []string{"example.com", "example.org"}) || port == 0 {
		t.Fatalf("applied %v on port %d", zones, port)
	}
	resolver := names.resolver()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// Only the address inside the TUN routes is useful.
	got, err := resolver.LookupNetIP(ctx, "ip4", "jump.example.com.")
	if err != nil || len(got) != 1 || got[0].Unmap() != netip.MustParseAddr("10.1.0.6") {
		t.Fatalf("lookup = %v, %v", got, err)
	}

	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}
	names.wait(t)
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	names.wait(t, "example.com", "example.org")

	if err := mode.Set(t.Context(), false); err != nil || mode.Active() || !device.closed {
		t.Fatalf("stop: %v", err)
	}
	if zones, _ := names.state(); len(zones) != 0 {
		t.Fatalf("zones %v remain after TUN stopped", zones)
	}
	if conn, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
		conn.Close()
		t.Fatal("the DNS server still runs after TUN stopped")
	}
}

func TestTunModeKeepsRunningWithoutNames(t *testing.T) {
	service := openDNSGateway(t, officeGateway())
	blocked := errors.New("已有其他软件的解析配置")
	names := &fakeNames{notify: make(chan struct{}, 1), err: blocked}
	mode, device := namesMode(service, names)
	if err := mode.Set(t.Context(), true); !errors.Is(err, blocked) || !strings.Contains(err.Error(), "TUN 已启用") {
		t.Fatalf("err = %v, want the reason names do not work", err)
	}
	if !mode.Active() || device.closed {
		t.Fatal("TUN should keep serving addresses")
	}
	if err := mode.Close(t.Context()); err != nil || mode.Active() {
		t.Fatalf("close: %v", err)
	}
}

func TestGatewayIsNotResolvedInternally(t *testing.T) {
	gateway := officeGateway()
	gateway.hosts["vpn.example.com"] = []netip.Addr{netip.MustParseAddr("10.1.0.9")}
	service := openDNSGateway(t, gateway)
	if err := service.SaveProfile(store.Profile{ID: "B", Name: "同域网关", Gateway: "https://VPN.example.com:4430", Username: "B"}); err != nil {
		t.Fatal(err)
	}
	if got, err := service.LookupInternal(t.Context(), "vpn.example.com"); err != nil || len(got) != 0 {
		t.Fatalf("gateway resolved to %v, %v", got, err)
	}
	if got, err := service.LookupInternal(t.Context(), "jump.example.com"); err != nil || len(got) != 2 {
		t.Fatalf("jump = %v, %v", got, err)
	}
}
