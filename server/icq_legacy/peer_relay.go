package icq_legacy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/config"
)

const (
	peerDialTimeout      = 5 * time.Second
	peerCallbackTimeout  = 30 * time.Second // for a client that was asked to connect to the relay
	peerHandshakeTimeout = 30 * time.Second
	peerWriteTimeout     = 2 * time.Minute
	peerInvitation       = 2 * time.Minute // for a connection that the owner of a port asked for
	// peerPortIdle is how long a port without a connection stays open. Members of
	// a chat may connect long after the chat has started.
	peerPortIdle       = 10 * time.Minute
	peerMaxPorts       = 64 // for one user
	peerMaxConnections = 64 // for one user as the owner of the ports
	peerMaxFrame       = 0x7FFF
)

var (
	errPeerFrame     = errors.New("invalid frame")
	errPeerUser      = errors.New("the user is not logged in at this address")
	errPeerForbidden = errors.New("the user may not connect to this user")
)

// PeerRelay carries the connections between legacy clients: messages, chat and
// file transfer. Every client gets the address of the relay in place of the
// addresses of other users.
//
// The relay connects only to the address from which a user has logged in, and
// accepts connections only from such addresses.
type PeerRelay struct {
	address    netip.Addr
	first      uint16
	last       uint16
	bind       string // host part of the listening addresses
	sessions   *LegacySessionManager
	dispatcher MessageDispatcher
	charset    encoding.Encoding
	logger     *slog.Logger

	mu       sync.Mutex
	next     uint16
	byPort   map[uint16]*relayPort
	byTarget map[relayTarget]*relayPort
	waiting  map[peerPair]chan *relayConn
	invited  map[peerPair]time.Time // users who were asked by the other user to connect
	guards   map[netip.Addr]*floodGuard
	conns    map[net.Conn]struct{}
	closed   bool
	wg       sync.WaitGroup
}

// relayTarget is a port of a client that the relay leads to.
type relayTarget struct {
	kind  peerPortKind
	owner uint32
	port  uint16 // 0 for the main port, which may change with a login
}

// peerPair is a connection that a client was asked to open to another user.
type peerPair struct{ from, to uint32 }

type relayPort struct {
	relayTarget
	number   uint16
	address  netip.Addr // address of the owner when the port was opened
	partner  uint32
	listener net.Listener
	active   int
	used     time.Time
}

// NewPeerRelay creates a relay with the settings of the legacy server.
func NewPeerRelay(cfg config.ICQLegacyConfig, sessions *LegacySessionManager, dispatcher MessageDispatcher, charset encoding.Encoding, logger *slog.Logger) (*PeerRelay, error) {
	address, first, last, err := cfg.ParseRelay()
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(cfg.UDPListener)
	if err != nil {
		return nil, fmt.Errorf("invalid ICQ_LEGACY_UDP_LISTENER: %w", err)
	}
	return &PeerRelay{
		address: address, first: first, last: last, next: first, bind: host,
		sessions: sessions, dispatcher: dispatcher, charset: charset, logger: logger,
		byPort: make(map[uint16]*relayPort), byTarget: make(map[relayTarget]*relayPort),
		waiting: make(map[peerPair]chan *relayConn), invited: make(map[peerPair]time.Time), guards: make(map[netip.Addr]*floodGuard),
		conns: make(map[net.Conn]struct{}),
	}, nil
}

// Run closes ports that are no longer used until the context ends, and then
// closes the relay.
func (r *PeerRelay) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.close()
			return nil
		case now := <-ticker.C:
			r.closeIdle(now)
		}
	}
}

func (r *PeerRelay) close() {
	r.mu.Lock()
	r.closed = true
	for _, port := range r.byPort {
		_ = port.listener.Close()
	}
	for conn := range r.conns {
		_ = conn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *PeerRelay) closeIdle(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for number, port := range r.byPort {
		if port.active > 0 || now.Sub(port.used) < peerPortIdle || port.kind == peerPortMain && r.sessions.GetSession(port.owner) != nil {
			continue
		}
		_ = port.listener.Close()
		delete(r.byPort, number)
		delete(r.byTarget, port.relayTarget)
	}
	for pair, at := range r.invited {
		if now.Sub(at) > peerInvitation {
			delete(r.invited, pair)
		}
	}
	for address, guard := range r.guards {
		guard.mu.Lock()
		if now.Sub(guard.last) > 24*time.Hour {
			delete(r.guards, address)
		}
		guard.mu.Unlock()
	}
}

// open implements peerPorts.
func (r *PeerRelay) open(kind peerPortKind, owner, partner uint32, port uint16) uint16 {
	if port == 0 {
		return 0
	}
	address, ok := r.addressOf(owner)
	if !ok {
		return 0
	}
	target := relayTarget{kind: kind, owner: owner, port: port}
	if kind == peerPortMain {
		target.port = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0
	}
	if known := r.byTarget[target]; known != nil {
		known.used, known.partner, known.address = time.Now(), partner, address
		return known.number
	}
	count := 0
	for known := range r.byTarget {
		if known.owner == owner {
			count++
		}
	}
	if count >= peerMaxPorts {
		r.logger.Info("too many relay ports for one user", "uin", owner)
		return 0
	}
	for range int(r.last-r.first) + 1 {
		number := r.next
		if r.next++; r.next > r.last || r.next < r.first {
			r.next = r.first
		}
		if r.byPort[number] != nil {
			continue
		}
		listener, err := net.Listen("tcp4", net.JoinHostPort(r.bind, strconv.Itoa(int(number))))
		if err != nil {
			continue
		}
		opened := &relayPort{
			relayTarget: target, number: number, address: address, partner: partner, listener: listener, used: time.Now(),
		}
		r.byPort[number], r.byTarget[target] = opened, opened
		r.wg.Go(func() { r.accept(opened) })
		return number
	}
	r.logger.Warn("no free port for the relay of legacy clients", "uin", owner)
	return 0
}

// invite allows a user to connect to another user who asked for it.
func (r *PeerRelay) invite(from, to uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.invited[peerPair{from: from, to: to}] = time.Now()
}

func (r *PeerRelay) isInvited(from, to uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	at, ok := r.invited[peerPair{from: from, to: to}]
	return ok && time.Since(at) <= peerInvitation
}

// sessionRequest returns the ports for a request about a chat or a file
// transfer: the port of the relay that leads to the requester, and the real port
// of the target. The first one is 0, which the target answers with a failure,
// when the request does not name a port that the relay has given out.
func (r *PeerRelay) sessionRequest(target uint32, request PeerRequest) (port, targetPort uint32) {
	r.mu.Lock()
	known := r.byPort[uint16(request.TargetPort)]
	r.mu.Unlock()
	if known == nil || known.owner != target || known.kind == peerPortMain {
		return 0, request.TargetPort
	}
	return uint32(r.open(known.kind, request.FromUIN, target, uint16(request.Port))), uint32(known.port)
}

// owned implements peerPorts.
func (r *PeerRelay) owned(port uint16) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byPort[port] != nil
}

// addressOf returns the address from which a user has logged in.
func (r *PeerRelay) addressOf(uin uint32) (netip.Addr, bool) {
	return sessionAddress(r.sessions.GetSession(uin))
}

func sessionAddress(session *LegacySession) (netip.Addr, bool) {
	if session == nil || session.Addr == nil {
		return netip.Addr{}, false
	}
	address, ok := netip.AddrFromSlice(session.Addr.IP)
	return address.Unmap(), ok
}

// user returns the client of a user who is logged in.
func (r *PeerRelay) user(uin uint32) (peerUser, *LegacySession, bool) {
	session := r.sessions.GetSession(uin)
	if session == nil {
		return peerUser{}, nil, false
	}
	user := peerUser{uin: uin, charset: session.textCharset(r.charset)}
	switch session.Version {
	case ICQLegacyVersionV2:
		user.mac = v2IsMac(session)
	case ICQLegacyVersionV5:
		family := session.v5Client().family
		user.mac = family == v5FamilyMac
		user.noRoomReply = family == v5Family99b || family == v5Family2000a
	}
	session.mu.RLock()
	defer session.mu.RUnlock()
	user.version, user.port, user.mode = session.DCVersion, uint16(session.TCPPort), session.DCType
	return user, session, user.version != 0 && !session.Groupware
}

func (r *PeerRelay) accept(port *relayPort) {
	for {
		conn, err := port.listener.Accept()
		if err != nil {
			return
		}
		if !r.track(conn, port) {
			_ = conn.Close()
			continue
		}
		r.wg.Go(func() { r.serveTracked(conn, port) })
	}
}

func (r *PeerRelay) serveTracked(conn net.Conn, port *relayPort) {
	defer r.untrack(conn, port)
	if err := r.serve(conn, port); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		r.logger.Debug("connection between legacy clients ended", "owner", port.owner, "remote", conn.RemoteAddr(), "err", err)
	}
}

// server returns the function that serves connections to a port of the relay
// which did not come through its listener, or nil when the port is not open.
func (r *PeerRelay) server(number uint16) func(conn net.Conn) {
	r.mu.Lock()
	port := r.byPort[number]
	r.mu.Unlock()
	if port == nil {
		return nil
	}
	return func(conn net.Conn) {
		if !r.track(conn, port) {
			_ = conn.Close()
			return
		}
		r.serveTracked(conn, port)
	}
}

func (r *PeerRelay) track(conn net.Conn, port *relayPort) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	active := 0
	for _, other := range r.byPort {
		if other.owner == port.owner {
			active += other.active
		}
	}
	if r.closed || active >= peerMaxConnections {
		return false
	}
	r.conns[conn] = struct{}{}
	port.active++
	return true
}

func (r *PeerRelay) untrack(conn net.Conn, port *relayPort) {
	_ = conn.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, conn)
	port.active--
	port.used = time.Now()
}

// relayConn is a connection of a client with the frame that was read from it
// before the relay knew the other side.
type relayConn struct {
	net.Conn
	first []byte
	user  peerUser
	// reverse means that the client connected on request and announced itself
	// without a hello.
	reverse bool
	paired  chan struct{} // closed when the relay no longer uses the connection
}

// readFrame returns the next frame without its length.
func (c *relayConn) readFrame() ([]byte, error) {
	if frame := c.first; frame != nil {
		c.first = nil
		return frame, nil
	}
	var length [2]byte
	if _, err := io.ReadFull(c.Conn, length[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint16(length[:])
	if n == 0 || n > peerMaxFrame {
		return nil, errPeerFrame
	}
	frame := make([]byte, n)
	_, err := io.ReadFull(c.Conn, frame)
	return frame, err
}

// write sends data in one piece. Version 1 clients lose the length of a chat
// frame that arrives in two pieces.
func (c *relayConn) write(data []byte) error {
	if err := c.SetWriteDeadline(time.Now().Add(peerWriteTimeout)); err != nil {
		return err
	}
	_, err := c.Write(data)
	return err
}

func (c *relayConn) writeFrame(frame []byte) error { return c.write(peerFrame(frame)) }

// serve carries a connection that a client has opened to a port of the relay.
func (r *PeerRelay) serve(conn net.Conn, port *relayPort) error {
	remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return err
	}
	if !r.sessions.hasSessionAt(remote.Addr().Unmap()) {
		return errPeerUser
	}
	if err := conn.SetReadDeadline(time.Now().Add(peerHandshakeTimeout)); err != nil {
		return err
	}
	client := &relayConn{Conn: conn, paired: make(chan struct{})}
	if client.first, err = client.readFrame(); err != nil {
		return err
	}
	r.mu.Lock()
	partner := port.partner
	r.mu.Unlock()
	uin, ok := firstFrameUIN(client.first, port.kind, partner)
	header, _ := parsePeerFrame(client.first)
	client.reverse = port.kind == peerPortMain && header.command == peerReverse
	address, loggedIn := r.addressOf(uin)
	if !ok || !loggedIn || address != remote.Addr().Unmap() {
		return errPeerUser
	}
	var known bool
	if client.user, _, known = r.user(uin); !known || uin == port.owner {
		return errPeerUser
	}
	if port.kind == peerPortMain && r.handOver(client, port.owner) {
		<-client.paired
		return nil
	}
	owner, session, known := r.user(port.owner)
	if !known {
		return errPeerUser
	}
	if port.kind == peerPortMain && !r.sessions.isVisibleTo(session, uin) && !r.isInvited(uin, port.owner) {
		return errPeerForbidden
	}
	other, err := r.connect(port, owner, client.user)
	if err != nil {
		return err
	}
	defer func() {
		_ = other.Close()
		if other.paired != nil {
			close(other.paired)
		}
	}()
	for _, end := range []net.Conn{conn, other} {
		if err := end.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
	}
	link := &relayLink{relay: r, kind: port.kind, ends: [2]*relayConn{client, other}, ready: make(chan struct{})}
	if other.paired != nil {
		link.greeted = &[2]chan struct{}{make(chan struct{}), make(chan struct{})}
	}
	return link.run()
}

// firstFrameUIN returns the user who opened a connection. A version 1 client
// that sends a file does not name itself, so the expected partner is taken.
func firstFrameUIN(frame []byte, kind peerPortKind, partner uint32) (uint32, bool) {
	if isPeerHello(frame) {
		return peerHelloUIN(frame), true
	}
	switch kind {
	case peerPortMain:
		header, ok := parsePeerFrame(frame)
		return header.uin, ok && (header.version == 1 || header.command == peerReverse)
	case peerPortChat:
		hello, ok := parseChatHello(frame)
		return hello.uin, ok
	}
	return partner, frame[0] == 0 && partner != 0
}

// connect opens the connection to the owner of a port. An owner behind a
// firewall is asked to connect to the relay, which is possible only for the main
// connection.
func (r *PeerRelay) connect(port *relayPort, owner, from peerUser) (*relayConn, error) {
	r.mu.Lock()
	address, number := port.address, port.port
	r.mu.Unlock()
	if port.kind == peerPortMain {
		var ok bool
		if address, ok = r.addressOf(owner.uin); !ok {
			return nil, errPeerUser
		}
		number = owner.port
		if owner.mode != peerDirectMode {
			if conn, err := r.callBack(owner, from); !errors.Is(err, errNoPeerRequests) {
				return conn, err
			}
		}
	}
	conn, err := net.DialTimeout("tcp4", netip.AddrPortFrom(address, number).String(), peerDialTimeout)
	if err == nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed {
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		r.conns[conn] = struct{}{}
		return &relayConn{Conn: &trackedConn{Conn: conn, relay: r}, user: owner}, nil
	}
	if port.kind != peerPortMain {
		return nil, err
	}
	return r.callBack(owner, from)
}

// trackedConn removes itself from the relay when it is closed.
type trackedConn struct {
	net.Conn
	relay *PeerRelay
}

func (c *trackedConn) Close() error {
	c.relay.mu.Lock()
	delete(c.relay.conns, c.Conn)
	c.relay.mu.Unlock()
	return c.Conn.Close()
}

// callBack asks a client to connect to the relay as if it was the other user,
// and waits for this connection.
func (r *PeerRelay) callBack(owner, from peerUser) (*relayConn, error) {
	session := r.sessions.GetSession(owner.uin)
	port := r.open(peerPortMain, from.uin, 0, from.port)
	if session == nil || port == 0 {
		return nil, errPeerUser
	}
	pair := peerPair{from: owner.uin, to: from.uin}
	arrived := make(chan *relayConn)
	r.mu.Lock()
	if r.waiting[pair] != nil {
		r.mu.Unlock()
		return nil, errPeerForbidden
	}
	r.waiting[pair] = arrived
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.waiting, pair)
		r.mu.Unlock()
	}()
	ip := r.address.As4()
	request := PeerRequest{
		FromUIN: from.uin, IP: binary.LittleEndian.Uint32(ip[:]), Port: uint32(port), Mode: peerDirectMode, Version: from.version,
	}
	if from.version >= 7 && owner.version >= 7 {
		// Version 7 names the main connection by its port, older versions by 0.
		request.TargetPort, request.OwnPort = uint32(owner.port), uint32(port)
		request.Extra = []byte{1, 0, 0, 0} // identifier of the connection
	}
	if err := r.dispatcher.SendPeerRequest(session, request); err != nil {
		return nil, err
	}
	timer := time.NewTimer(peerCallbackTimeout)
	defer timer.Stop()
	select {
	case conn := <-arrived:
		return conn, nil
	case <-timer.C:
		return nil, errors.New("the client did not connect to the relay")
	}
}

// handOver gives a connection to the one that waits for it, if there is any.
func (r *PeerRelay) handOver(client *relayConn, to uint32) bool {
	r.mu.Lock()
	pair := peerPair{from: client.user.uin, to: to}
	arrived := r.waiting[pair]
	delete(r.waiting, pair)
	r.mu.Unlock()
	if arrived == nil {
		return false
	}
	select {
	case arrived <- client:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// guardFor returns the flood guard for a client, or nil when it needs none.
func (r *PeerRelay) guardFor(uin uint32) (*floodGuard, *LegacySession) {
	session := r.sessions.GetSession(uin)
	address, ok := sessionAddress(session)
	if !ok {
		return nil, nil
	}
	needed, strict := needsFloodGuard(session)
	if !needed {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	guard := r.guards[address]
	if guard == nil {
		guard = &floodGuard{strict: strict}
		r.guards[address] = guard
	}
	return guard, session
}

// relayLink joins the connections of two clients. The first one belongs to the
// user who connected.
type relayLink struct {
	relay *PeerRelay
	kind  peerPortKind
	ends  [2]*relayConn

	// greeted is set when both users have connected to the relay, so that both
	// expect the answers of the user who accepts. A channel is closed when the
	// hello of its side was answered.
	greeted *[2]chan struct{}

	mu       sync.Mutex
	version6 [2]bool // the client has sent a hello of version 6 or 7
	version7 bool    // both clients use version 7 on this connection
	service  uint32  // number of the version 7 service that the connection is for
	contacts [2]contactsAsText

	chat    peerChatHello
	version uint16        // version of the user who answers a chat hello
	ready   chan struct{} // closed when the chat handshake is complete
}

func (l *relayLink) run() error {
	errs := make(chan error, 2)
	for side := range l.ends {
		go func() { errs <- l.pump(side) }()
	}
	err := <-errs
	for _, end := range l.ends {
		_ = end.Close()
	}
	<-errs
	return err
}

// rewriter returns the rewriter for what a side sends.
func (l *relayLink) rewriter(side int) peerRewriter {
	return peerRewriter{address: l.relay.address.As4(), ports: l.relay, from: l.ends[side].user, to: l.ends[1-side].user}
}

func (l *relayLink) pump(side int) error {
	w := l.rewriter(side)
	first, err := l.greet(side, w)
	if err != nil {
		return err
	}
	switch l.kind {
	case peerPortMain:
		return l.pumpMain(side, w, first)
	case peerPortChat:
		if err := l.chatHandshake(side, w, first); err != nil {
			return err
		}
		return l.pumpStream(side, l.chatStream(side, w))
	}
	if err := l.ends[1-side].writeFrame(l.fileStart(w, first)); err != nil {
		return err
	}
	var stream streamConverter
	if w.from.charset != w.to.charset {
		stream = &fileConverter{from: w.from.charset, to: w.to.charset}
	}
	return l.pumpStream(side, stream)
}

// greet passes the hellos of a side on and returns the frame after them.
func (l *relayLink) greet(side int, w peerRewriter) ([]byte, error) {
	in, out := l.ends[side], l.ends[1-side]
	greeted, seen := l.greeted != nil, false
	for {
		frame, err := in.readFrame()
		if err != nil {
			return nil, err
		}
		switch {
		case isPeerHello(frame):
			if peerHelloUIN(frame) != w.from.uin {
				return nil, errPeerUser
			}
			if seen {
				return nil, errPeerFrame
			}
			greeted, seen = true, true
			l.mu.Lock()
			l.version6[side] = isLongPeerHello(frame)
			l.version7 = l.version7 || len(frame) == peerHelloLength7
			l.mu.Unlock()
			if l.greeted != nil {
				err = l.exchangeHello(side, w.hello(frame, l.kind))
			} else {
				err = out.writeFrame(w.hello(frame, l.kind))
			}
		case bytes.Equal(frame, peerAccepted):
			if l.greeted == nil && l.hasVersion6() {
				err = out.writeFrame(frame)
			}
		default:
			if side == 0 && !greeted && w.from.version == 1 && w.to.version >= 6 && !out.reverse {
				err = out.writeFrame(w.newHello(l.kind))
			}
			return frame, err
		}
		if err != nil {
			return nil, err
		}
	}
}

// exchangeHello answers the hello of a user when both have connected to the
// relay. Clients before version 6 expect no answer. Version 6 expects the number
// 1 and then the hello of the other user.
func (l *relayLink) exchangeHello(side int, hello []byte) error {
	if !isLongPeerHello(hello) {
		return nil
	}
	if len(hello) == peerHelloLength7 {
		clear(hello[peerHelloLength6:])
	}
	if err := l.ends[side].writeFrame(peerAccepted); err != nil {
		return err
	}
	close(l.greeted[side])
	select {
	case <-l.greeted[1-side]:
		return l.ends[1-side].writeFrame(hello)
	case <-time.After(peerHandshakeTimeout):
		return errPeerFrame
	}
}

func (l *relayLink) hasVersion6() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.version6[0] || l.version6[1]
}

// fileStart converts the first frame of a file transfer, which has a nick.
func (l *relayLink) fileStart(w peerRewriter, frame []byte) []byte {
	if w.from.charset == w.to.charset {
		return frame
	}
	return (&fileConverter{from: w.from.charset, to: w.to.charset}).convertFrame(frame)
}

func (l *relayLink) pumpMain(side int, w peerRewriter, frame []byte) error {
	in, out := l.ends[side], l.ends[1-side]
	l.mu.Lock()
	version6, version7 := l.version6[side], l.version7
	l.mu.Unlock()
	for {
		var answer []byte
		var err error
		if version7 {
			frame, answer, err = l.mainFrame7(w, frame)
		} else if version6 {
			frame, answer, err = l.mainFrame6(w, frame)
		} else {
			frame, answer, err = l.mainFrame(side, w, frame)
		}
		if err == nil && answer != nil {
			err = in.writeFrame(answer)
		}
		if err == nil && frame != nil {
			if guard, session := l.relay.guardFor(w.to.uin); guard != nil {
				time.Sleep(guard.reserve(time.Now(), session))
			}
			err = out.writeFrame(frame)
		}
		if err != nil {
			return err
		}
		if frame, err = in.readFrame(); err != nil {
			return err
		}
	}
}

// mainFrame returns the frame to pass on, or the answer to the sender when the
// relay answers itself. Both are nil for a frame that is not passed on.
func (l *relayLink) mainFrame(side int, w peerRewriter, frame []byte) (pass, answer []byte, err error) {
	if bytes.Equal(frame, peerAccepted) {
		return nil, nil, nil
	}
	plain, encrypted := peerCipher4.decrypt(frame)
	if encrypted && binary.LittleEndian.Uint16(frame[4:]) >= 4 {
		frame = append(plain[:peerCipher4.check:peerCipher4.check], plain[peerCipher4.clear:]...)
	} else {
		encrypted = false
	}
	header, ok := parsePeerFrame(frame)
	if !ok || header.uin != w.from.uin {
		return nil, nil, errPeerFrame
	}
	if header.command == peerReverse || header.command == peerKeepalive && header.version >= 4 {
		// A client of version 4 closes the connection at a keepalive, because it is
		// not encrypted.
		return nil, nil, nil
	}
	seal := func(frame []byte) []byte {
		if !encrypted || frame == nil {
			return frame
		}
		out := append(append([]byte{}, frame[:peerCipher4.check]...), 0, 0, 0, 0)
		return peerCipher4.encrypt(append(out, frame[peerCipher4.check:]...))
	}
	if len(frame) >= peerTextOffset {
		msgType := binary.LittleEndian.Uint16(frame[peerTypeOffset:]) &^ multiRecipientFlag
		if header.command == peerRequest && msgType == peerTypeRoom && w.to.noRoomReply {
			return nil, seal(w.roomReply(frame)), nil
		}
	}
	frame = w.frame(frame, header.version)
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case len(frame) < peerTextOffset+4:
	case header.command == peerRequest:
		frame = l.contacts[side].request(frame, w.to)
	case header.command == peerReply:
		frame = l.contacts[1-side].reply(frame, header.version)
	}
	return seal(frame), nil, nil
}

// mainFrame6 is mainFrame for a sender of version 6.
func (l *relayLink) mainFrame6(w peerRewriter, frame []byte) (pass, answer []byte, err error) {
	if bytes.Equal(frame, peerAccepted) {
		return frame, nil, nil
	}
	plain, ok := peerCipher6.decrypt(frame)
	if !ok {
		if len(frame) == 11 && binary.LittleEndian.Uint16(frame[6:]) == peerKeepalive {
			return nil, nil, nil // it has the form of an older version, which the receiver refuses
		}
		return nil, nil, errPeerFrame
	}
	if f, ok := parsePeerFrame6(plain); ok && f.command == peerRequest && f.msgType == peerTypeRoom && w.to.noRoomReply {
		return nil, peerCipher6.encrypt(roomReply6(plain, f)), nil
	}
	return peerCipher6.encrypt(w.frame6(plain)), nil, nil
}

// First bytes of a version 7 frame.
const (
	peerFrame7Data    = 2
	peerFrame7Service = 3 // DWORD length and DWORD number of the service follow
	peerFrame7Users   = 5 // list of users with their addresses
)

// peerMessageService is the number of the version 7 service for messages. The
// data of other services are the details of a user, which have no addresses.
const peerMessageService = 1

// mainFrame7 is mainFrame between two clients of version 7. Its data frames are
// those of version 6 after one byte.
func (l *relayLink) mainFrame7(w peerRewriter, frame []byte) (pass, answer []byte, err error) {
	l.mu.Lock()
	if frame[0] == peerFrame7Service && len(frame) >= 9 {
		l.service = binary.LittleEndian.Uint32(frame[5:])
	}
	service := l.service
	l.mu.Unlock()
	switch {
	case frame[0] == peerFrame7Users:
		return nil, nil, nil
	case frame[0] != peerFrame7Data || service != peerMessageService:
		return frame, nil, nil
	}
	pass, answer, err = l.mainFrame6(w, frame[1:])
	if pass != nil {
		pass = append([]byte{peerFrame7Data}, pass...)
	}
	if answer != nil {
		answer = append([]byte{peerFrame7Data}, answer...)
	}
	return pass, answer, err
}

// chatHandshake passes the handshake frames of one side on.
func (l *relayLink) chatHandshake(side int, w peerRewriter, frame []byte) error {
	in, out := l.ends[side], l.ends[1-side]
	if side == 1 {
		l.mu.Lock()
		hello := l.chat
		l.mu.Unlock()
		reply, version, ok := w.chatReply(frame, hello)
		if !ok {
			return errPeerFrame
		}
		l.version = version
		close(l.ready)
		return out.writeFrame(reply)
	}
	hello, ok := parseChatHello(frame)
	if !ok || hello.uin != w.from.uin {
		return errPeerFrame
	}
	l.mu.Lock()
	l.chat = hello
	l.mu.Unlock()
	rewritten, ok := w.chatHello(frame)
	if !ok {
		return errPeerFrame
	}
	if err := out.writeFrame(rewritten); err != nil {
		return err
	}
	if hello.short || w.to.version < 2 {
		return nil
	}
	extension, err := in.readFrame()
	if err != nil {
		return err
	}
	if _, ok := w.chatExtension(extension, 0); !ok {
		return errPeerFrame
	}
	return out.writeFrame(extension)
}

// chatStream returns the converter for the text of one side, or nil.
func (l *relayLink) chatStream(side int, w peerRewriter) streamConverter {
	if w.from.charset == w.to.charset {
		return nil
	}
	return &readyStream{link: l, create: func() streamConverter {
		sender, receiver := l.chat.version, l.version
		if side == 1 {
			sender, receiver = receiver, sender
		}
		return newChatConverter(w.from.charset, w.to.charset, sender, receiver)
	}}
}

// readyStream creates its converter when the versions of both users are known.
type readyStream struct {
	link   *relayLink
	create func() streamConverter
	stream streamConverter
}

func (s *readyStream) convert(data []byte) []byte {
	if s.stream == nil {
		select {
		case <-s.link.ready:
			s.stream = s.create()
		case <-time.After(peerHandshakeTimeout):
			return data
		}
	}
	return s.stream.convert(data)
}

// pumpStream copies the bytes after a handshake. Without a converter they pass
// unchanged.
func (l *relayLink) pumpStream(side int, stream streamConverter) error {
	in, out := l.ends[side], l.ends[1-side]
	buffer := make([]byte, 16*1024)
	for {
		n, err := in.Read(buffer)
		if n > 0 {
			data := buffer[:n]
			if stream != nil {
				data = stream.convert(data)
			}
			if len(data) > 0 {
				if err := out.write(data); err != nil {
					return err
				}
			}
		}
		if err != nil {
			return err
		}
	}
}
