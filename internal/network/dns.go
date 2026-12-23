package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsAnswerTTL     = 30 // seconds; addresses change when a gateway reconnects
	dnsMaxMessage    = 65535
	dnsMaxUDPAnswer  = 512
	dnsMaxConcurrent = 128
	dnsQueryTimeout  = 10 * time.Second
	dnsServerTimeout = 3 * time.Second
	dnsMaxServers    = 3
)

// DNSAnswer is what a DNSLookup knows about a name.
type DNSAnswer struct {
	Addresses []netip.Addr
	// Preferred answers win over the public DNS. Others are used only for names
	// the public DNS does not know.
	Preferred bool
}

// DNSLookup resolves an internal name. An error means the answer is unknown for
// now, so the name must not be reported as nonexistent.
type DNSLookup func(ctx context.Context, host string) (DNSAnswer, error)

// DNSServer answers queries for internal names on a loopback port and forwards
// the rest to the DNS servers the system uses by default.
type DNSServer struct {
	udp       net.PacketConn
	tcp       net.Listener
	lookup    DNSLookup
	upstreams func() []string
	ctx       context.Context
	cancel    context.CancelFunc
	slots     chan struct{}
	workers   sync.WaitGroup
}

// ListenDNS serves UDP and TCP on the same free port of 127.0.0.1.
func ListenDNS(lookup DNSLookup) (*DNSServer, error) { return listenDNS(lookup, systemDNSServers) }

func listenDNS(lookup DNSLookup, upstreams func() []string) (*DNSServer, error) {
	var udp net.PacketConn
	var tcp net.Listener
	var err error
	// The port the system picks for UDP may be taken for TCP.
	for range 10 {
		if udp, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			return nil, err
		}
		if tcp, err = net.Listen("tcp4", udp.LocalAddr().String()); err == nil {
			break
		}
		udp.Close()
	}
	if err != nil {
		return nil, err
	}
	s := &DNSServer{udp: udp, tcp: tcp, lookup: lookup, upstreams: upstreams, slots: make(chan struct{}, dnsMaxConcurrent)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.workers.Go(s.serveUDP)
	s.workers.Go(s.serveTCP)
	return s, nil
}

// Port is the loopback port the server listens on.
func (s *DNSServer) Port() int { return s.udp.LocalAddr().(*net.UDPAddr).Port }

// Close stops the server and waits for the queries being answered.
func (s *DNSServer) Close() error {
	s.cancel()
	err := errors.Join(s.udp.Close(), s.tcp.Close())
	s.workers.Wait()
	return err
}

func (s *DNSServer) serveUDP() {
	buf := make([]byte, dnsMaxMessage)
	for {
		n, client, err := s.udp.ReadFrom(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		select {
		case s.slots <- struct{}{}:
		default:
			continue // Clients ask again.
		}
		s.workers.Go(func() {
			defer func() { <-s.slots }()
			if answer := s.answer(query, "udp"); answer != nil {
				_, _ = s.udp.WriteTo(answer, client)
			}
		})
	}
}

func (s *DNSServer) serveTCP() {
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case s.slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		s.workers.Go(func() {
			defer func() { <-s.slots }()
			defer conn.Close()
			stop := context.AfterFunc(s.ctx, func() { conn.Close() })
			defer stop()
			reader := bufio.NewReader(conn)
			for {
				_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout + dnsServerTimeout))
				query, err := readDNSMessage(reader)
				if err != nil {
					return
				}
				answer := s.answer(query, "tcp")
				if answer == nil || writeDNSMessage(conn, answer) != nil {
					return
				}
			}
		})
	}
}

// answer returns the reply to one query, or nil for something that is none.
func (s *DNSServer) answer(query []byte, network string) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return dnsReply(header, nil, dnsmessage.RCodeFormatError, nil)
	}
	if header.OpCode != 0 {
		return dnsReply(header, &question, dnsmessage.RCodeNotImplemented, nil)
	}
	ctx, cancel := context.WithTimeout(s.ctx, dnsQueryTimeout)
	defer cancel()

	var known DNSAnswer
	var lookupErr error
	addressQuery := false
	switch question.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB:
		if question.Class == dnsmessage.ClassINET {
			addressQuery = true
			host := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
			known, lookupErr = s.lookup(ctx, host)
		}
	}
	if len(known.Addresses) > 0 && known.Preferred {
		return addressReply(header, question, known.Addresses)
	}
	reply, forwardErr := s.forward(ctx, network, query, header.ID)
	if forwardErr == nil && (!addressQuery || dnsHasAnswers(reply)) {
		return reply
	}
	if len(known.Addresses) > 0 {
		return addressReply(header, question, known.Addresses)
	}
	if forwardErr != nil || lookupErr != nil && dnsNameUnknown(reply) {
		// "No such name" would be remembered after the gateway is back. A name
		// the public DNS knows without records of this type is a usual answer.
		return dnsReply(header, &question, dnsmessage.RCodeServerFailure, nil)
	}
	return reply
}

// addressReply answers A queries with addresses and says that the name has no
// records of the other types, which might bypass the tunnel.
func addressReply(header dnsmessage.Header, question dnsmessage.Question, addresses []netip.Addr) []byte {
	if question.Type != dnsmessage.TypeA {
		addresses = nil
	}
	return dnsReply(header, &question, dnsmessage.RCodeSuccess, addresses)
}

func dnsReply(query dnsmessage.Header, question *dnsmessage.Question, code dnsmessage.RCode, addresses []netip.Addr) []byte {
	header := dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode, RCode: code,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.EnableCompression()
	if question != nil {
		if builder.StartQuestions() != nil || builder.Question(*question) != nil {
			return nil
		}
		if builder.StartAnswers() != nil {
			return nil
		}
		// A compressed A record takes 16 bytes; stay within a plain UDP answer.
		addresses = addresses[:min(len(addresses), (dnsMaxUDPAnswer-300)/16)]
		for _, address := range addresses {
			if !address.Is4() {
				continue
			}
			record := dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: dnsAnswerTTL}
			if builder.AResource(record, dnsmessage.AResource{A: address.As4()}) != nil {
				return nil
			}
		}
	}
	reply, err := builder.Finish()
	if err != nil {
		return nil
	}
	return reply
}

func dnsHasAnswers(reply []byte) bool {
	return len(reply) >= 12 && reply[3]&0x0f == 0 && binary.BigEndian.Uint16(reply[6:]) > 0
}

func dnsNameUnknown(reply []byte) bool {
	return len(reply) >= 12 && dnsmessage.RCode(reply[3]&0x0f) == dnsmessage.RCodeNameError
}

// forward returns the reply of the first upstream server that gives one.
func (s *DNSServer) forward(ctx context.Context, network string, query []byte, id uint16) ([]byte, error) {
	err := errors.New("系统没有可用的 DNS 服务器")
	servers := s.upstreams()
	for _, server := range servers[:min(len(servers), dnsMaxServers)] {
		var reply []byte
		if reply, err = exchangeDNS(ctx, network, server, query, id); err == nil {
			return reply, nil
		}
	}
	return nil, err
}

func exchangeDNS(ctx context.Context, network, server string, query []byte, id uint16) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsServerTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if network == "tcp" {
		if err := writeDNSMessage(conn, query); err != nil {
			return nil, err
		}
		reply, err := readDNSMessage(conn)
		if err == nil && !isDNSReply(reply, id) {
			err = errors.New("DNS 应答无效")
		}
		return reply, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, dnsMaxMessage)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if isDNSReply(buf[:n], id) {
			return buf[:n], nil
		}
	}
}

func isDNSReply(message []byte, id uint16) bool {
	return len(message) >= 12 && binary.BigEndian.Uint16(message) == id && message[2]&0x80 != 0
}

func readDNSMessage(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, message)
	return message, err
}

func writeDNSMessage(w io.Writer, message []byte) error {
	if len(message) > dnsMaxMessage {
		return errors.New("DNS 消息过长")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...))
	return err
}

// systemDNSServers reads the default servers. macOS keeps them in this file
// too, without the servers for single domains, so it never leads back here.
func systemDNSServers() []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return parseDNSServers(string(data))
}

func parseDNSServers(config string) []string {
	var servers []string
	for line := range strings.Lines(config) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if address, err := netip.ParseAddr(fields[1]); err == nil {
			servers = append(servers, netip.AddrPortFrom(address, 53).String())
		}
	}
	return servers
}
