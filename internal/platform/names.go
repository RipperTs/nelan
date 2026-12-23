package platform

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// MaxNameZones is how many zones Names.Apply accepts.
const MaxNameZones = 64

// Names directs the system to nelan for the names of internal zones while TUN
// runs, and undoes that afterwards.
type Names struct {
	namesState
}

// OpenNames builds the controller and undoes what an abnormal exit left behind.
// Platforms where NamesSupported is false return an error.
func OpenNames(journalPath string) (*Names, error) { return openNames(journalPath) }

// NameSettings says which names nelan handles.
type NameSettings struct {
	Zones  []string // resolved by the DNS server on Port of the loopback address
	Port   int
	Bypass []string // hosts and "*." wildcards that skip the system proxy
}

// Equal reports whether both ask for the same.
func (s NameSettings) Equal(other NameSettings) bool {
	return s.Port == other.Port && slices.Equal(s.Zones, other.Zones) && slices.Equal(s.Bypass, other.Bypass)
}

// ZoneConflictError reports zones that Apply left to other software. The rest
// of the settings is in effect.
type ZoneConflictError struct{ Zones []string }

func (e *ZoneConflictError) Error() string {
	return fmt.Sprintf("%s 已有其他软件的解析配置，nelan 不会覆盖，这些域名未接管", strings.Join(e.Zones, "、"))
}

// Apply puts settings into effect. Calling it again repairs what other software
// changed and replaces the settings of the earlier call.
func (n *Names) Apply(ctx context.Context, settings NameSettings) error {
	return n.apply(ctx, settings)
}

// Remove undoes Apply. It is safe to call when nothing was applied.
func (n *Names) Remove(ctx context.Context) error { return n.remove(ctx) }
