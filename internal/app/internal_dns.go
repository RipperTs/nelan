package app

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

const (
	internalLookupTimeout = 4 * time.Second
	internalCacheTTL      = 30 * time.Second
	internalUnknownTTL    = 5 * time.Second
	internalFailureTTL    = 10 * time.Second
	internalCacheSize     = 1024

	tunHostsMaxAddresses = 4096
	tunHostsMaxPerIP     = 16
)

// internalResolver is implemented by sessions whose gateway can resolve names
// of its own network.
type internalResolver interface {
	PublishedHosts() map[string][]netip.Addr
	HasDNS() bool
	LookupInternal(ctx context.Context, host string) ([]netip.Addr, error)
}

// InternalZone is a registrable domain whose names online gateways resolve.
type InternalZone struct {
	Name string
	// Hosts are the names in it that enabled apps publish, sorted; wildcards
	// start with "*.".
	Hosts []string
	// Owned reports that the zone belongs to the organization behind the
	// gateway, so all of its names are likely internal. A gateway may also
	// publish a single host of a public site.
	Owned bool
}

type profileZone struct {
	hosts map[string]struct{}
	owned bool
}

// internalNames says which profiles resolve which zones. rebuildLocked replaces
// it as a whole, which also forgets the cached addresses.
type internalNames struct {
	zones    []InternalZone      // sorted by name
	profiles map[string][]string // zone -> profile IDs in configuration order

	mu      sync.Mutex
	cache   map[string]internalAnswer
	pending map[string]chan struct{} // closed when the lookup is done
}

type internalAnswer struct {
	addresses []netip.Addr
	err       error
	expires   time.Time
}

// buildInternalNamesLocked needs the current s.routes. The zones of a profile
// stay while its dropped session logs in again, so names do not flip to their
// public answers in between.
func (s *Service) buildInternalNamesLocked() *internalNames {
	names := &internalNames{
		profiles: make(map[string][]string),
		cache:    make(map[string]internalAnswer),
		pending:  make(map[string]chan struct{}),
	}
	merged := make(map[string]*profileZone)
	for _, profile := range s.config.Profiles {
		current := s.connections[profile.ID]
		if current == nil || current.status == Offline {
			continue
		}
		if current.status == Online {
			current.zones = s.profileZonesLocked(profile, current)
		}
		for name, zone := range current.zones {
			names.profiles[name] = append(names.profiles[name], profile.ID)
			all := merged[name]
			if all == nil {
				all = &profileZone{hosts: make(map[string]struct{})}
				merged[name] = all
			}
			maps.Copy(all.hosts, zone.hosts)
			all.owned = all.owned || zone.owned
		}
	}
	for _, name := range slices.Sorted(maps.Keys(merged)) {
		names.zones = append(names.zones, InternalZone{
			Name: name, Hosts: slices.Sorted(maps.Keys(merged[name].hosts)), Owned: merged[name].owned,
		})
	}
	return names
}

func (s *Service) profileZonesLocked(profile store.Profile, current *connection) map[string]*profileZone {
	resolver, ok := current.session.(internalResolver)
	if !ok {
		return nil
	}
	zones := make(map[string]*profileZone)
	add := func(domain string) *profileZone {
		name := routing.InternalZone(domain)
		if name == "" {
			return nil
		}
		zone := zones[name]
		if zone == nil {
			zone = &profileZone{hosts: make(map[string]struct{})}
			zones[name] = zone
		}
		return zone
	}
	published := resolver.PublishedHosts()
	hasDNS := resolver.HasDNS()
	seen := ""
	for _, resource := range current.resources {
		// Consecutive resources often repeat a domain for several ports.
		if resource.Domain == "" || resource.Domain == seen || profile.Disabled[resource.AppID] {
			continue
		}
		if resource.Protocol != "tcp" && resource.Protocol != "all" {
			continue
		}
		seen = resource.Domain
		host := normalizeHost(resource.Domain)
		if !hasDNS && len(published[host]) == 0 {
			continue // Nobody could tell its address.
		}
		if zone := add(host); zone != nil {
			zone.hosts[host] = struct{}{}
		}
	}
	for host, addresses := range published {
		access := s.routes.HostAccess(profile.ID, host)
		for _, address := range addresses {
			access = max(access, s.routes.AddressAccess(profile.ID, address))
		}
		if access == routing.AccessDisabled {
			continue
		}
		zone := add(host)
		if zone == nil {
			continue
		}
		if access == routing.AccessEnabled {
			zone.hosts[normalizeHost(host)] = struct{}{}
		}
		zone.owned = zone.owned || slices.ContainsFunc(addresses, isPrivateAddress)
	}
	if hasDNS {
		// The gateway's DNS may know names of its own domain that no resource
		// publishes.
		add(gatewayHost(profile))
	}
	if zone := zones[routing.InternalZone(gatewayHost(profile))]; zone != nil {
		zone.owned = true
	}
	return zones
}

// isPrivateAddress also counts the shared range that carriers and VPNs use.
func isPrivateAddress(address netip.Addr) bool {
	return address.IsPrivate() || sharedAddresses.Contains(address)
}

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

func normalizeHost(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

func gatewayHost(profile store.Profile) string {
	gateway, err := url.Parse(profile.Gateway)
	if err != nil {
		return ""
	}
	return normalizeHost(gateway.Hostname())
}

// begin returns a cached answer, or a channel to wait for when another lookup of
// host is running, or neither: then the caller must do the lookup and finish it.
func (n *internalNames) begin(host string) (*internalAnswer, <-chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if answer, ok := n.cache[host]; ok && time.Now().Before(answer.expires) {
		return &answer, nil
	}
	if done := n.pending[host]; done != nil {
		return nil, done
	}
	n.pending[host] = make(chan struct{})
	return nil, nil
}

// finish publishes the result of a lookup; a ttl of zero keeps it out of the cache.
func (n *internalNames) finish(host string, addresses []netip.Addr, err error, ttl time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ttl > 0 {
		if len(n.cache) >= internalCacheSize {
			clear(n.cache)
		}
		n.cache[host] = internalAnswer{addresses: addresses, err: err, expires: time.Now().Add(ttl)}
	}
	close(n.pending[host])
	delete(n.pending, host)
}

// InternalZones returns the zones whose names the gateways resolve, sorted.
func (s *Service) InternalZones() []InternalZone {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.internal.zones)
}

// Generation changes whenever routes or internal zones may have changed.
func (s *Service) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

// LookupInternal resolves host with the gateways responsible for its zone. It
// returns no addresses for names outside every internal zone, nor for the
// gateways themselves, which must stay reachable without a tunnel. The error is
// routing.ErrOffline when a gateway that might know host is logging in again.
func (s *Service) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	host = normalizeHost(host)
	s.mu.Lock()
	if slices.ContainsFunc(s.config.Profiles, func(profile store.Profile) bool { return gatewayHost(profile) == host }) {
		s.mu.Unlock()
		return nil, nil
	}
	names := s.internal
	zone := routing.ParentZone(host, func(zone string) bool { return len(names.profiles[zone]) > 0 })
	var candidates []internalCandidate
	offline := false
	for _, id := range names.profiles[zone] {
		current := s.connections[id]
		if current == nil || current.status != Online {
			offline = true
			continue
		}
		if session, ok := current.session.(internalResolver); ok {
			candidates = append(candidates, internalCandidate{id, current, session})
		}
	}
	s.mu.Unlock()
	if len(candidates) == 0 {
		if offline {
			return nil, routing.ErrOffline
		}
		return nil, nil
	}
	addresses, err := s.lookupCached(ctx, names, host, candidates)
	if len(addresses) == 0 && offline {
		return nil, routing.ErrOffline
	}
	return addresses, err
}

type internalCandidate struct {
	id      string
	current *connection
	session internalResolver
}

// lookupCached remembers failures for a while too: every connection to a public
// site in an internal zone would otherwise wait for a gateway that is silent.
func (s *Service) lookupCached(ctx context.Context, names *internalNames, host string, candidates []internalCandidate) ([]netip.Addr, error) {
	for {
		answer, wait := names.begin(host)
		if answer != nil {
			return answer.addresses, answer.err
		}
		if wait == nil {
			break
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	addresses, err := s.askGateways(ctx, host, candidates)
	var ttl time.Duration
	switch {
	case len(addresses) > 0:
		ttl = internalCacheTTL
	case isUnknownName(err):
		ttl = internalUnknownTTL
	case ctx.Err() != nil || errors.Is(err, vpn.ErrSessionExpired):
		// Says nothing about the next lookup.
	default:
		ttl = internalFailureTTL
		s.logs.Addf(LogWarn, "[分流] 内网解析失败 %s：%v", host, err)
	}
	names.finish(host, addresses, err, ttl)
	return addresses, err
}

func (s *Service) askGateways(ctx context.Context, host string, candidates []internalCandidate) ([]netip.Addr, error) {
	var found []netip.Addr
	var failed error
	for _, candidate := range candidates {
		lookup, cancel := context.WithTimeout(ctx, internalLookupTimeout)
		addresses, err := candidate.session.LookupInternal(lookup, host)
		cancel()
		if errors.Is(err, vpn.ErrSessionExpired) {
			s.handleSessionExpired(candidate.id, candidate.current)
		}
		if err != nil {
			failed = err
			continue
		}
		for _, address := range addresses {
			if !slices.Contains(found, address) {
				found = append(found, address)
			}
		}
	}
	if len(found) > 0 {
		return found, nil
	}
	return nil, failed
}

func isUnknownName(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// Reachable returns those addresses of host that connections through TUN can
// use. preferred reports that they should win over public ones: the gateway
// publishes host itself, or lets the usual web ports of the addresses through.
//
// TUN only sees addresses, so for a host published by name this remembers the
// name for DialTUNContext.
func (s *Service) Reachable(host string, addresses []netip.Addr) (reachable []netip.Addr, preferred bool) {
	host = normalizeHost(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.routes.HostAccess("", host) == routing.AccessEnabled {
		for _, address := range addresses {
			s.rememberTUNHostLocked(address, host)
		}
		return slices.Clone(addresses), true
	}
	var other []netip.Addr
	for _, address := range addresses {
		switch {
		case s.routes.AddressAccess("", address, 80, 443) == routing.AccessEnabled:
			reachable = append(reachable, address)
		case s.routes.AddressAccess("", address) == routing.AccessEnabled:
			other = append(other, address)
		}
	}
	if len(reachable) > 0 {
		return reachable, true
	}
	return other, false
}

func (s *Service) rememberTUNHostLocked(address netip.Addr, host string) {
	hosts := s.tunHosts[address]
	if len(hosts) > 0 && hosts[0] == host {
		return
	}
	if s.tunHosts == nil || len(hosts) == 0 && len(s.tunHosts) >= tunHostsMaxAddresses {
		s.tunHosts = make(map[netip.Addr][]string)
	}
	// The latest name first; several sites often share an address.
	next := append([]string{host}, slices.DeleteFunc(slices.Clone(hosts), func(other string) bool { return other == host })...)
	s.tunHosts[address] = next[:min(len(next), tunHostsMaxPerIP)]
}

func (s *Service) tunHostsOf(address netip.Addr) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunHosts[address]
}
