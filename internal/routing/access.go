package routing

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
)

// Access says what the TCP resources of a snapshot allow for a host or address.
type Access uint8

const (
	AccessNone     Access = iota // no resource mentions it
	AccessDisabled               // only disabled apps do
	AccessEnabled
)

// HostAccess reports whether host is published by name, on any port. A resource
// for all names publishes none in particular. An empty profileID means every
// online profile.
func (s *Snapshot) HostAccess(profileID, host string) Access {
	host = normalize(host)
	access := s.access(profileID, s.exactDomains[host], nil)
	for rest := host; ; {
		_, parent, found := strings.Cut(rest, ".")
		if !found {
			return access
		}
		access = max(access, s.access(profileID, s.wildcardSuffixes[parent], nil))
		rest = parent
	}
}

// AddressAccess is HostAccess for an IPv4 address, limited to ports if given.
func (s *Snapshot) AddressAccess(profileID string, address netip.Addr, ports ...uint16) Access {
	if address = address.Unmap(); !address.Is4() {
		return AccessNone
	}
	bytes := address.As4()
	value := binary.BigEndian.Uint32(bytes[:])
	access := s.access(profileID, s.exactIPv4[value], ports)
	// Ranges are sorted by their first address.
	for i := range s.rangeIPv4 {
		if s.rangeIPv4[i].first > value {
			break
		}
		if s.rangeIPv4[i].last >= value {
			access = max(access, s.access(profileID, []compiledRule{s.rangeIPv4[i].rule}, ports))
		}
	}
	return access
}

func (s *Snapshot) access(profileID string, rules []compiledRule, ports []uint16) Access {
	access := AccessNone
	for _, rule := range rules {
		profile := &s.profiles[rule.profileIdx]
		if rule.protoMask&protoTCP == 0 || profileID == "" && !profile.Online || profileID != "" && profile.ID != profileID {
			continue
		}
		if len(ports) > 0 && !slices.ContainsFunc(ports, func(port uint16) bool { return port >= rule.firstPort && port <= rule.lastPort }) {
			continue
		}
		if !rule.disabled {
			return AccessEnabled
		}
		access = AccessDisabled
	}
	return access
}
