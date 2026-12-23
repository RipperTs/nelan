package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
)

// InternalHosts returns the host names the gateway published addresses for.
func (s *Session) InternalHosts() []string {
	hosts := make([]string, 0, len(s.hosts))
	for host := range s.hosts {
		hosts = append(hosts, host)
	}
	return hosts
}

// LookupInternal returns the IPv4 addresses host has inside the gateway's
// network: the published ones, or those its DNS servers answer with.
func (s *Session) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses := s.hosts[host]
	if len(addresses) == 0 {
		if s.resolver == nil {
			return nil, errors.New("接入点未提供可用的 DNS 服务器")
		}
		if s.ec != nil && s.ec.isExpired() {
			return nil, ErrSessionExpired
		}
		var expired atomic.Bool
		var err error
		addresses, err = s.resolver.LookupIP(context.WithValue(ctx, dnsExpiredKey{}, &expired), "ip4", host+".")
		if expired.Load() {
			if s.ec != nil {
				s.ec.expired.Store(true)
			}
			return nil, ErrSessionExpired
		}
		if err != nil {
			return nil, err
		}
	}
	var found []netip.Addr
	for _, address := range addresses {
		if ip, ok := netip.AddrFromSlice(address); ok && ip.Unmap().Is4() {
			found = append(found, ip.Unmap())
		}
	}
	if len(found) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return found, nil
}
