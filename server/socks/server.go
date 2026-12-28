// Package socks is a SOCKS5 proxy (RFC 1928) that leads only to a service of this
// server, whatever address a client asks for.
package socks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	version         = 5
	passwordVersion = 1 // RFC 1929

	methodNone     = 0x00
	methodPassword = 0x02
	methodRefused  = 0xFF

	commandConnect   = 1
	commandAssociate = 3

	addressIPv4 = 1
	addressName = 3
	addressIPv6 = 4

	replyOK                 = 0
	replyFailure            = 1
	replyNotAllowed         = 2
	replyCommandUnsupported = 7
	replyAddressUnsupported = 8
)

const (
	handshakeTimeout = 30 * time.Second // also for the first datagram
	// associationIdle is how long an association without datagrams stays open. It
	// is longer than the interval of the keepalives of all clients.
	associationIdle = 10 * time.Minute
	// maxClientConns is the number of connections from one address. Several users
	// can share an address.
	maxClientConns = 64
	maxDatagram    = 8192
)

var errRefused = errors.New("request refused")

// Service receives the datagrams and connections of the clients. A client is known
// by the address from which it reaches the proxy.
type Service interface {
	// Attach makes the service answer a client with reply. It returns false when
	// the address is in use.
	Attach(client netip.AddrPort, reply func(packet []byte) error) bool
	// Receive processes a packet of an attached client.
	Receive(client netip.AddrPort, packet []byte)
	// Detach is called when an attached client is gone.
	Detach(client netip.AddrPort)
	// Connect returns the function that serves a connection of a client to the
	// target, or nil when the client may not connect to it.
	Connect(target netip.AddrPort) func(conn net.Conn)
}

// Config has the settings of the proxy.
type Config struct {
	Listener     string     // HOST:PORT for the connections of the clients
	AdvertisedIP netip.Addr // IPv4 address to which the clients send datagrams
	FirstPort    uint16     // first UDP port for datagrams
	LastPort     uint16
}

// Server is the proxy.
type Server struct {
	cfg     Config
	service Service
	logger  *slog.Logger

	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]netip.Addr
	next     uint16
	closed   bool
	wg       sync.WaitGroup
}

// NewServer creates a proxy for a service.
func NewServer(cfg Config, service Service, logger *slog.Logger) *Server {
	return &Server{cfg: cfg, service: service, logger: logger, conns: make(map[net.Conn]netip.Addr), next: cfg.FirstPort}
}

// ListenAndServe accepts clients until Shutdown is called.
func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp4", s.cfg.Listener)
	if err != nil {
		return fmt.Errorf("unable to start the SOCKS server: %w", err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return listener.Close()
	}
	s.listener = listener
	s.mu.Unlock()
	s.logger.Info("starting server", "listen_host", s.cfg.Listener)
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			s.logger.Error("error accepting connection", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.track(conn) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer s.untrack(conn)
			if err := s.serve(conn); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logger.Debug("SOCKS connection ended", "remote", conn.RemoteAddr(), "err", err)
			}
		}()
	}
}

// Shutdown closes all connections and waits for them to end.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.listener != nil {
		_ = s.listener.Close()
	}
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) track(conn net.Conn) bool {
	address := remoteAddr(conn)
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, other := range s.conns {
		if other == address {
			count++
		}
	}
	if s.closed || count >= maxClientConns {
		return false
	}
	s.conns[conn] = address
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(conn net.Conn) {
	_ = conn.Close()
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	s.wg.Done()
}

func remoteAddr(conn net.Conn) netip.Addr {
	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	return remote.Addr().Unmap()
}

func (s *Server) serve(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	if err := greet(conn); err != nil {
		return err
	}
	command, target, err := readRequest(conn)
	if err != nil {
		return err
	}
	switch command {
	case commandAssociate:
		return s.associate(conn)
	case commandConnect:
		return s.connect(conn, target)
	default:
		return refuse(conn, replyCommandUnsupported)
	}
}

func (s *Server) connect(conn net.Conn, target netip.AddrPort) error {
	serve := s.service.Connect(target)
	if serve == nil {
		return errors.Join(fmt.Errorf("connection to %s", target), refuse(conn, replyNotAllowed))
	}
	if _, err := conn.Write(reply(replyOK, target)); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	serve(conn)
	return nil
}

// greet agrees on the method of authentication. The proxy leads only to a service
// with a login of its own, so every user name and password is accepted.
func greet(conn net.Conn) error {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head[0] != version {
		return fmt.Errorf("SOCKS version %d is not supported", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	switch {
	case slices.Contains(methods, methodNone):
		_, err := conn.Write([]byte{version, methodNone})
		return err
	case !slices.Contains(methods, methodPassword):
		_, _ = conn.Write([]byte{version, methodRefused})
		return errRefused
	}
	if _, err := conn.Write([]byte{version, methodPassword}); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, head[:1]); err != nil {
		return err
	}
	if head[0] != passwordVersion {
		return fmt.Errorf("authentication version %d is not supported", head[0])
	}
	for range 2 { // user name and password
		if _, err := readText(conn); err != nil {
			return err
		}
	}
	_, err := conn.Write([]byte{passwordVersion, 0})
	return err
}

// readRequest returns the command and the target of a request. The target is not
// valid when it is not an IPv4 address.
func readRequest(conn net.Conn) (byte, netip.AddrPort, error) {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	if head[0] != version {
		return 0, netip.AddrPort{}, fmt.Errorf("SOCKS version %d is not supported", head[0])
	}
	var address []byte
	var err error
	switch head[3] {
	case addressIPv4:
		address = make([]byte, 4)
		_, err = io.ReadFull(conn, address)
	case addressIPv6:
		_, err = io.CopyN(io.Discard, conn, 16)
	case addressName:
		_, err = readText(conn)
	default:
		return 0, netip.AddrPort{}, errors.Join(fmt.Errorf("address type %d", head[3]), refuse(conn, replyAddressUnsupported))
	}
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	ip, _ := netip.AddrFromSlice(address)
	return head[1], netip.AddrPortFrom(ip, binary.BigEndian.Uint16(port[:])), nil
}

func readText(r io.Reader) ([]byte, error) {
	var length [1]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	text := make([]byte, length[0])
	_, err := io.ReadFull(r, text)
	return text, err
}

func refuse(conn net.Conn, code byte) error {
	if _, err := conn.Write(reply(code, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))); err != nil {
		return err
	}
	return errRefused
}

// reply returns the answer to a request with the address of the proxy.
func reply(code byte, address netip.AddrPort) []byte {
	return appendAddress([]byte{version, code, 0}, address)
}

func appendAddress(b []byte, address netip.AddrPort) []byte {
	ip := address.Addr().As4()
	b = append(append(b, addressIPv4), ip[:]...)
	return binary.BigEndian.AppendUint16(b, address.Port())
}

// associate carries the datagrams of a client as long as its connection lasts.
func (s *Server) associate(conn net.Conn) error {
	socket, err := s.openPort()
	if err != nil {
		return errors.Join(err, refuse(conn, replyFailure))
	}
	defer func() { _ = socket.Close() }()
	port := socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if _, err := conn.Write(reply(replyOK, netip.AddrPortFrom(s.cfg.AdvertisedIP, port))); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		_ = socket.Close()
	}()
	return s.receive(socket, remoteAddr(conn))
}

// openPort returns a socket at the next free port of the range.
func (s *Server) openPort() (*net.UDPConn, error) {
	host, _, err := net.SplitHostPort(s.cfg.Listener)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for range int(s.cfg.LastPort-s.cfg.FirstPort) + 1 {
		port := s.next
		if s.next++; s.next > s.cfg.LastPort || s.next < s.cfg.FirstPort {
			s.next = s.cfg.FirstPort
		}
		address, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			return nil, err
		}
		if socket, err := net.ListenUDP("udp4", address); err == nil {
			return socket, nil
		}
	}
	return nil, errors.New("no free UDP port")
}

// receive passes on the datagrams of one client, whose port is known from its
// first datagram.
func (s *Server) receive(socket *net.UDPConn, address netip.Addr) error {
	var client netip.AddrPort
	// The clients take the header off without reading it and expect 10 bytes.
	header := appendAddress([]byte{0, 0, 0}, netip.AddrPortFrom(s.cfg.AdvertisedIP, 0))
	buf := make([]byte, maxDatagram)
	if err := socket.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	for {
		n, from, err := socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from.Addr() != address || client.IsValid() && from != client {
			continue
		}
		packet, ok := payload(buf[:n])
		if !ok {
			continue
		}
		if !client.IsValid() {
			if !s.service.Attach(from, func(packet []byte) error {
				_, err := socket.WriteToUDPAddrPort(slices.Concat(header, packet), from)
				return err
			}) {
				continue
			}
			client = from
			defer s.service.Detach(client)
		}
		if err := socket.SetReadDeadline(time.Now().Add(associationIdle)); err != nil {
			return err
		}
		s.service.Receive(client, slices.Clone(packet))
	}
}

// payload returns the content of a datagram behind its SOCKS header. Fragments
// are not supported.
func payload(datagram []byte) ([]byte, bool) {
	if len(datagram) < 5 || datagram[2] != 0 {
		return nil, false
	}
	size := 0
	switch datagram[3] {
	case addressIPv4:
		size = 4
	case addressName:
		size = 1 + int(datagram[4])
	case addressIPv6:
		size = 16
	default:
		return nil, false
	}
	if size += 4 + 2; len(datagram) <= size {
		return nil, false
	}
	return datagram[size:], true
}
