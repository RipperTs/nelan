package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestLookupInternal(t *testing.T) {
	s := &Session{hosts: map[string][]net.IP{
		"oa.example.com": {net.ParseIP("10.0.0.5"), net.ParseIP("fd00::1")},
		"v6.example.com": {net.ParseIP("fd00::1")},
	}}
	got, err := s.LookupInternal(t.Context(), "oa.example.com")
	if err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.5")}) {
		t.Fatalf("published host = %v, %v", got, err)
	}
	if _, err := s.LookupInternal(t.Context(), "v6.example.com"); err == nil {
		t.Fatal("expected an error for a host without IPv4 addresses")
	}
	if _, err := s.LookupInternal(t.Context(), "jump.example.com"); err == nil {
		t.Fatal("expected an error without a DNS server")
	}
}

func TestLookupInternalReportsExpiry(t *testing.T) {
	ec := &easyConnectClient{}
	s := &Session{ec: ec, resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		markDNSExpired(ctx)
		return nil, ErrSessionExpired
	}}}
	if _, err := s.LookupInternal(t.Context(), "jump.example.com"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("err = %v, want ErrSessionExpired", err)
	}
	if !ec.expired.Load() {
		t.Fatal("the EasyConnect session was not marked expired")
	}
}
