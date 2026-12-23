package platform

import "context"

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

// Apply makes the system resolve zones with the DNS server on the given
// loopback port. Calling it again repairs what other software changed and
// replaces the zones of the earlier call.
func (n *Names) Apply(ctx context.Context, zones []string, port int) error {
	return n.apply(ctx, zones, port)
}

// Remove undoes Apply. It is safe to call when nothing was applied.
func (n *Names) Remove(ctx context.Context) error { return n.remove(ctx) }
