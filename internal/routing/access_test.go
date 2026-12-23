package routing

import (
	"net/netip"
	"testing"
)

func TestAccess(t *testing.T) {
	address := netip.MustParseAddr
	s := NewSnapshot([]Profile{
		{ID: "A", Online: true, Disabled: map[string]bool{"off": true}, Resources: []Resource{
			{AppID: "oa", Domain: "OA.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "off", Domain: "*.off.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			{AppID: "dns", Domain: "udp.example.com", FirstPort: 53, LastPort: 53, Protocol: "udp"},
			{AppID: "all", Domain: "*", FirstPort: 1, LastPort: 65535, Protocol: "tcp"},
			{AppID: "ssh", First: address("10.1.0.0"), Last: address("10.1.0.255"), FirstPort: 22, LastPort: 22, Protocol: "tcp"},
			{AppID: "web", First: address("10.1.0.9"), Last: address("10.1.0.9"), FirstPort: 443, LastPort: 443, Protocol: "all"},
			{AppID: "off", First: address("10.2.0.0"), Last: address("10.2.0.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		}},
		{ID: "B", Resources: []Resource{{AppID: "b", Domain: "b.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"}}},
	}, nil)
	for _, test := range []struct {
		profile, host string
		want          Access
	}{
		{"", "oa.example.com", AccessEnabled},
		{"B", "oa.example.com", AccessNone},
		{"", "x.off.example.com", AccessDisabled},
		{"", "off.example.com", AccessNone},
		{"", "udp.example.com", AccessNone},
		{"", "b.example.com", AccessNone}, // offline
		{"B", "b.example.com", AccessEnabled},
	} {
		if got := s.HostAccess(test.profile, test.host); got != test.want {
			t.Errorf("HostAccess(%q, %q) = %d, want %d", test.profile, test.host, got, test.want)
		}
	}
	for _, test := range []struct {
		address string
		ports   []uint16
		want    Access
	}{
		{"10.1.0.7", nil, AccessEnabled},
		{"10.1.0.7", []uint16{80, 443}, AccessNone},
		{"10.1.0.9", []uint16{80, 443}, AccessEnabled},
		{"10.2.0.7", nil, AccessDisabled},
		{"10.3.0.7", nil, AccessNone},
		{"fd00::1", nil, AccessNone},
	} {
		if got := s.AddressAccess("", address(test.address), test.ports...); got != test.want {
			t.Errorf("AddressAccess(%s, %v) = %d, want %d", test.address, test.ports, got, test.want)
		}
	}
}
