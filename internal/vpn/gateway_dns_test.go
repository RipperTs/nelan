package vpn

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsResponder answers every A query with 10.0.0.5 after dropping some.
func dnsResponder(t *testing.T, drop int64) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var asked atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			n, client, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if asked.Add(1) <= drop {
				continue
			}
			var message dnsmessage.Message
			if message.Unpack(buf[:n]) != nil {
				continue
			}
			message.Response, message.Additionals = true, nil
			message.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 0, 0, 5}},
			}}
			if reply, err := message.Pack(); err == nil {
				_, _ = conn.WriteTo(reply, client)
			}
		}
	}()
	return conn.LocalAddr().String(), &asked
}

func TestGatewayResolverSurvivesLossAndDeadServers(t *testing.T) {
	const budget = 4 * time.Second // As internal/app allows for one lookup.
	var dialer net.Dialer
	lookup := func(resolver *net.Resolver) error {
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		addresses, err := resolver.LookupIP(ctx, "ip4", "oa.example.com.")
		if err == nil && (len(addresses) != 1 || addresses[0].String() != "10.0.0.5") {
			t.Fatalf("addresses = %v", addresses)
		}
		return err
	}
	t.Run("lost packet", func(t *testing.T) {
		t.Parallel()
		server, _ := dnsResponder(t, 1)
		if err := lookup(newGatewayResolver([]string{server}, dialer.DialContext)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("dead server", func(t *testing.T) {
		t.Parallel()
		dead, asked := dnsResponder(t, 1<<40)
		alive, _ := dnsResponder(t, 0)
		resolver := newGatewayResolver([]string{dead, alive}, dialer.DialContext)
		for range 3 {
			if err := lookup(resolver); err != nil {
				t.Fatal(err)
			}
		}
		if got := asked.Load(); got != 1 {
			t.Fatalf("the dead server was asked %d times, want once", got)
		}
	})
	t.Run("dial hangs", func(t *testing.T) {
		t.Parallel()
		alive, _ := dnsResponder(t, 0)
		resolver := newGatewayResolver([]string{"dead", alive}, func(ctx context.Context, network, server string) (net.Conn, error) {
			if server == "dead" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return dialer.DialContext(ctx, network, server)
		})
		if err := lookup(resolver); err != nil {
			t.Fatal(err)
		}
	})
}
