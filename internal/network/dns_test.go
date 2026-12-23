package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var internalAddress = netip.MustParseAddr("10.1.0.5")

// startDNS runs a server whose upstream knows only public.example.com.
func startDNS(t *testing.T) (address string) {
	t.Helper()
	upstream, err := listenDNS(func(_ context.Context, host string) (DNSAnswer, error) {
		if host == "public.example.com" || host == "both.example.com" {
			return DNSAnswer{Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.9")}, Preferred: true}, nil
		}
		return DNSAnswer{}, nil
	}, func() []string { return nil })
	if err != nil {
		t.Fatal(err)
	}
	// Without upstreams of its own the fake replies "server failure"; a second
	// layer that turns this into "no such name" is a plain UDP responder.
	nx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, client, err := nx.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := upstream.answer(slices.Clone(buf[:n]), "udp")
			if !dnsHasAnswers(reply) && dnsmessage.RCode(reply[3]&0x0f) != dnsmessage.RCodeSuccess {
				reply[3] = reply[3]&0xf0 | byte(dnsmessage.RCodeNameError)
			}
			_, _ = nx.WriteTo(reply, client)
		}
	}()
	server, err := listenDNS(func(_ context.Context, host string) (DNSAnswer, error) {
		switch host {
		case "oa.example.com":
			return DNSAnswer{Addresses: []netip.Addr{internalAddress}, Preferred: true}, nil
		case "both.example.com", "far.example.com":
			return DNSAnswer{Addresses: []netip.Addr{internalAddress}}, nil
		case "offline.example.com", "public.example.com":
			return DNSAnswer{}, errors.New("offline")
		}
		return DNSAnswer{}, nil
	}, func() []string { return []string{nx.LocalAddr().String()} })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close(); nx.Close(); upstream.Close() })
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(server.Port()))
}

func queryDNS(t *testing.T, network, server, host string, kind dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host + "."), Type: kind, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reply, err := exchangeDNS(ctx, network, server, packed, 77)
	if err != nil {
		t.Fatalf("%s %s: %v", host, kind, err)
	}
	var message dnsmessage.Message
	if err := message.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestDNSServer(t *testing.T) {
	server := startDNS(t)
	for _, test := range []struct {
		network, host string
		kind          dnsmessage.Type
		code          dnsmessage.RCode
		want          string
	}{
		{"udp", "oa.example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.1.0.5"},
		{"tcp", "OA.Example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.1.0.5"},
		{"udp", "oa.example.com", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, ""},
		{"udp", "oa.example.com", dnsmessage.TypeHTTPS, dnsmessage.RCodeSuccess, ""},
		{"udp", "both.example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "203.0.113.9"},
		{"udp", "far.example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.1.0.5"},
		{"udp", "missing.example.com", dnsmessage.TypeA, dnsmessage.RCodeNameError, ""},
		{"udp", "offline.example.com", dnsmessage.TypeA, dnsmessage.RCodeServerFailure, ""},
		{"udp", "public.example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "203.0.113.9"},
		{"udp", "public.example.com", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, ""},
		{"udp", "offline.example.com", dnsmessage.TypeAAAA, dnsmessage.RCodeServerFailure, ""},
		{"udp", "missing.example.com", dnsmessage.TypeTXT, dnsmessage.RCodeNameError, ""},
	} {
		reply := queryDNS(t, test.network, server, test.host, test.kind)
		got := ""
		for _, answer := range reply.Answers {
			if a, ok := answer.Body.(*dnsmessage.AResource); ok {
				got = netip.AddrFrom4(a.A).String()
			}
		}
		if reply.RCode != test.code || got != test.want {
			t.Errorf("%s %s %s = %v %q, want %v %q", test.network, test.host, test.kind, reply.RCode, got, test.code, test.want)
		}
	}
}

func TestDNSServerIgnoresGarbageAndCloses(t *testing.T) {
	server, err := listenDNS(func(ctx context.Context, _ string) (DNSAnswer, error) {
		<-ctx.Done() // Close must not wait for the query timeout.
		return DNSAnswer{}, ctx.Err()
	}, func() []string { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if server.answer([]byte("x"), "udp") != nil {
		t.Fatal("replied to garbage")
	}
	conn, err := net.Dial("udp4", server.udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	packed, _ := query.Pack()
	if _, err := conn.Write(packed); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { server.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel the running query")
	}
}

func TestDNSReplyFitsPlainUDP(t *testing.T) {
	addresses := make([]netip.Addr, 200)
	for i := range addresses {
		addresses[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
	}
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("oa.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	reply := addressReply(dnsmessage.Header{ID: 1}, question, addresses)
	if len(reply) == 0 || len(reply) > dnsMaxUDPAnswer || !dnsHasAnswers(reply) {
		t.Fatalf("reply has %d bytes", len(reply))
	}
}

func TestParseDNSServers(t *testing.T) {
	got := parseDNSServers("# comment\nsearch example.com\nnameserver 192.0.2.1\nnameserver fe80::1%en0\nnameserver bad\n")
	if want := []string{"192.0.2.1:53", "[fe80::1%en0]:53"}; !slices.Equal(got, want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
}
