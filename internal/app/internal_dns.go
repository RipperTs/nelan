package app

import (
	"context"
	"errors"
	"maps"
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
	internalCacheSize     = 1024
)

// internalResolver is implemented by sessions whose gateway can resolve names
// of its own network.
type internalResolver interface {
	InternalHosts() []string
	LookupInternal(ctx context.Context, host string) ([]netip.Addr, error)
}

// internalNames says which online profiles resolve which zones. rebuildLocked
// replaces it as a whole, which also forgets the cached addresses.
type internalNames struct {
	zones map[string][]string // zone -> profile IDs in configuration order

	mu    sync.Mutex
	cache map[string]internalAnswer
}

type internalAnswer struct {
	addresses []netip.Addr
	expires   time.Time
}

func (s *Service) buildInternalNamesLocked() *internalNames {
	names := &internalNames{zones: make(map[string][]string), cache: make(map[string]internalAnswer)}
	for _, profile := range s.config.Profiles {
		current := s.connections[profile.ID]
		if current == nil || current.status != Online {
			continue
		}
		resolver, ok := current.session.(internalResolver)
		if !ok {
			continue
		}
		zones := make(map[string]struct{})
		add := func(domain string) {
			if zone := routing.InternalZone(domain); zone != "" {
				zones[zone] = struct{}{}
			}
		}
		seen := ""
		for _, resource := range current.resources {
			// Consecutive resources often repeat a domain for several ports.
			if resource.Domain == "" || resource.Domain == seen || profile.Disabled[resource.AppID] {
				continue
			}
			seen = resource.Domain
			add(resource.Domain)
		}
		for _, host := range resolver.InternalHosts() {
			add(host)
		}
		for zone := range zones {
			names.zones[zone] = append(names.zones[zone], profile.ID)
		}
	}
	return names
}

func (n *internalNames) cached(host string) []netip.Addr {
	n.mu.Lock()
	defer n.mu.Unlock()
	answer, ok := n.cache[host]
	if !ok || time.Now().After(answer.expires) {
		return nil
	}
	return answer.addresses
}

func (n *internalNames) store(host string, addresses []netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.cache) >= internalCacheSize {
		clear(n.cache)
	}
	n.cache[host] = internalAnswer{addresses: addresses, expires: time.Now().Add(internalCacheTTL)}
}

// InternalZones returns the domains whose names the online gateways resolve,
// sorted.
func (s *Service) InternalZones() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.internal.zones))
}

// Connecting reports whether a profile is logging in, for the first time or again.
func (s *Service) Connecting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, current := range s.connections {
		if current.status == Connecting {
			return true
		}
	}
	return false
}

// LookupInternal resolves host with the online gateways responsible for its
// zone. It returns no addresses for names outside every internal zone, nor for
// the gateways themselves, which must stay reachable without a tunnel.
func (s *Service) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	s.mu.Lock()
	if s.isGatewayLocked(host) {
		s.mu.Unlock()
		return nil, nil
	}
	names := s.internal
	zone := routing.ParentZone(host, func(zone string) bool { return len(names.zones[zone]) > 0 })
	type candidate struct {
		id      string
		current *connection
		session internalResolver
	}
	var candidates []candidate
	for _, id := range names.zones[zone] {
		if current := s.connections[id]; current != nil {
			if session, ok := current.session.(internalResolver); ok {
				candidates = append(candidates, candidate{id, current, session})
			}
		}
	}
	s.mu.Unlock()
	if len(candidates) == 0 {
		return nil, nil
	}
	if addresses := names.cached(host); addresses != nil {
		return addresses, nil
	}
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
		names.store(host, found)
		return found, nil
	}
	return nil, failed
}

func (s *Service) isGatewayLocked(host string) bool {
	return slices.ContainsFunc(s.config.Profiles, func(profile store.Profile) bool {
		gateway, err := url.Parse(profile.Gateway)
		return err == nil && strings.EqualFold(strings.TrimSuffix(gateway.Hostname(), "."), host)
	})
}
