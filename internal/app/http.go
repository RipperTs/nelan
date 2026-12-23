package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"nelan/internal/routing"
)

// DialHTTPContext forwards matched enabled apps through the tunnel (never
// silently falling back for disabled/offline apps) and dials unmatched traffic
// directly.
func (s *Service) DialHTTPContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOrDirect(ctx, "系统代理", network, address)
}

// DialSOCKSContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched.
func (s *Service) DialSOCKSContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOnly(ctx, "SOCKS5", network, address)
}

// DialTUNContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched. An address no app
// publishes is matched again by the names it was resolved from.
func (s *Service) DialTUNContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.dialTunnel(ctx, "TUN", "", network, address)
	if !errors.Is(err, routing.ErrUnmatched) {
		return conn, err
	}
	target, parseErr := routing.ParseTarget(network, address)
	if parseErr != nil {
		return nil, parseErr
	}
	if ip, parseErr := netip.ParseAddr(target.Host); parseErr == nil {
		for _, host := range s.tunHostsOf(ip) {
			named := target
			named.Host = host
			conn, err := s.dialTunnel(ctx, "TUN", "", network, named.Address())
			if !errors.Is(err, routing.ErrUnmatched) {
				return conn, err
			}
		}
	}
	s.logs.Addf(LogWarn, "[分流] TUN -> 未匹配已拒绝 %s", target.Address())
	return nil, err
}

// dialTunnelResolved matches the target as given first. Gateways often publish
// a host only for some ports, or only the network it is in, so an unmatched
// name is matched again by the addresses the gateway's own DNS has for it.
// Those addresses are returned with routing.ErrUnmatched.
func (s *Service) dialTunnelResolved(ctx context.Context, source, network, address string) (net.Conn, []netip.Addr, error) {
	conn, err := s.dialTunnel(ctx, source, "", network, address)
	if !errors.Is(err, routing.ErrUnmatched) {
		return conn, nil, err
	}
	target, parseErr := routing.ParseTarget(network, address)
	if parseErr != nil {
		return nil, nil, parseErr
	}
	addresses, _ := s.LookupInternal(ctx, target.Host) // Logs failures.
	for _, ip := range addresses {
		literal := target
		literal.Host = ip.String()
		conn, err := s.dialTunnel(ctx, source, target.Address(), network, literal.Address())
		if !errors.Is(err, routing.ErrUnmatched) {
			return conn, nil, err
		}
	}
	return nil, addresses, routing.ErrUnmatched
}

func (s *Service) dialTunnelOnly(ctx context.Context, source, network, address string) (net.Conn, error) {
	conn, addresses, err := s.dialTunnelResolved(ctx, source, network, address)
	if errors.Is(err, routing.ErrUnmatched) {
		dest := address
		if target, err := routing.ParseTarget(network, address); err == nil {
			dest = target.Address()
		}
		if len(addresses) > 0 {
			s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s（内网地址 %s 不在接入点的资源范围内）", source, dest, formatAddresses(addresses))
		} else {
			s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, dest)
		}
	}
	return conn, err
}

func formatAddresses(addresses []netip.Addr) string {
	texts := make([]string, len(addresses))
	for i, address := range addresses {
		texts[i] = address.String()
	}
	return strings.Join(texts, "、")
}

func (s *Service) dialTunnelOrDirect(ctx context.Context, source, network, address string) (net.Conn, error) {
	conn, _, err := s.dialTunnelResolved(ctx, source, network, address)
	if !errors.Is(err, routing.ErrUnmatched) {
		return conn, err
	}
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
	}
	var direct net.Dialer
	if _, err := netip.ParseAddr(target.Host); err == nil {
		conn, err := direct.DialContext(ctx, network, target.Address())
		if err != nil {
			s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), err)
			return nil, err
		}
		s.logs.Addf(LogInfo, "[分流] %s -> 直连 %s", source, target.Address())
		return conn, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), err)
		return nil, err
	}
	var unmatched []string
	for _, ip := range addresses {
		literal := target
		literal.Host = ip.Unmap().String()
		conn, err := s.dialTunnel(ctx, source, target.Address(), network, literal.Address())
		if !errors.Is(err, routing.ErrUnmatched) {
			return conn, err
		}
		unmatched = append(unmatched, literal.Address())
	}
	var dialError error
	for _, addr := range unmatched {
		conn, dialError = direct.DialContext(ctx, network, addr)
		if dialError == nil {
			s.logs.Addf(LogInfo, "[分流] %s -> 直连 %s", source, target.Address())
			return conn, nil
		}
	}
	if dialError == nil {
		dialError = routing.ErrUnmatched
	}
	s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), dialError)
	return nil, dialError
}
