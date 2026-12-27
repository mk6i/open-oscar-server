package oscar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const (
	// arsPort is the port Pidgin always dials the proxy on. CREATED carries
	// only an IP address.
	arsPort = "5190"
	// arsPINAttempts bounds the random draws for a free PIN.
	arsPINAttempts = 64
	// arsJoinTimeout bounds the creator's wait for its peer to join. The
	// peer's user may be looking at an accept prompt.
	arsJoinTimeout = 5 * time.Minute
	// arsMaxFrameLength is the largest Length an ARS client's frame may
	// carry. The longest CREATE and JOIN are under 300 bytes.
	arsMaxFrameLength = 512
	// arsCopyBufferLen is the most a splice reads from a connection at once.
	arsCopyBufferLen = 32 * 1024
)

var (
	errARSNoProposal    = errors.New("the creator never proposed the session to its peer")
	errARSJoinTimeout   = errors.New("the peer never joined")
	errARSIdle          = errors.New("the splice carried nothing for its idle timeout")
	errARSNotRendezvous = errors.New("a client sent something other than Direct IM or file transfer frames")
	errARSDailyLimit    = errors.New("a user has reached the daily limit")
)

// arsLimits bounds what the proxy does for its users.
type arsLimits struct {
	// requestTimeout bounds the wait for a client's first frame once its
	// first bytes have arrived.
	requestTimeout time.Duration
	// proposalTimeout bounds the wait for the creator's rendezvous proposal,
	// which its client sends as soon as it has the PIN.
	proposalTimeout time.Duration
	// maxPending and maxPendingPerIP cap the sessions waiting for their JOIN,
	// in all and per creator address.
	maxPending      int
	maxPendingPerIP int
	// maxSplicesPerUser caps the splices a user is part of at one time.
	maxSplicesPerUser int
	// fileIdleTimeout ends a splice that has carried nothing either way for
	// that long. directIMIdleTimeout is its counterpart for Direct IM, which
	// is quiet between messages.
	fileIdleTimeout     time.Duration
	directIMIdleTimeout time.Duration
	// bytesPerSecond caps a splice's throughput, both directions together.
	bytesPerSecond int
	// dailyBytesPerUser caps the bytes a user sends through splices in a UTC
	// day. 0 means no limit.
	dailyBytesPerUser int64
	// uncountedBytes is how many bytes each side of a splice sends before
	// its bytes count against dailyBytesPerUser. It covers the frames the
	// receiver of a file sends.
	uncountedBytes int64
}

var defaultARSLimits = arsLimits{
	requestTimeout:      30 * time.Second,
	proposalTimeout:     30 * time.Second,
	maxPending:          256,
	maxPendingPerIP:     4,
	maxSplicesPerUser:   3,
	fileIdleTimeout:     5 * time.Minute,
	directIMIdleTimeout: time.Hour,
	bytesPerSecond:      1024 * 1024, // 1 MiB/s
	uncountedBytes:      8 * 1024,    // 8 KiB
}

// handler serves a connection from one of the server's listeners.
type handler func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error

// ARSServer is the AOL proxy server (ARS). Only signed-on users get a
// session: the creator opens it from the address it is signed on at, names its
// peer in a rendezvous proposal sent through the OSCAR server, and that peer
// alone joins, from the address it is signed on at. limits bounds the
// sessions and the splices.
type ARSServer struct {
	logger *slog.Logger
	// enabled is whether the proxy serves connections and links recipients
	// to sessions.
	enabled bool
	// detectTimeout bounds the wait for a connection's first bytes.
	detectTimeout    time.Duration
	sessionRetriever SessionRetriever
	limits           arsLimits

	mu       sync.Mutex
	sessions map[uint16]*arsSession
	// splices counts the splices each user is part of.
	splices map[state.IdentScreenName]int
	usage   *arsUsage
	// portWarned holds the advertised hosts whose port has been warned about.
	portWarned sync.Map
}

// arsSession is a proxy session opened by CREATE and waiting for its JOIN.
type arsSession struct {
	cookie [8]byte
	// creator is the user who opened the session, from creatorIP.
	creator   state.IdentScreenName
	creatorIP netip.Addr
	// proxyIP is the proxy address CREATED gave the creator.
	proxyIP [4]byte
	// recipient is the user the creator proposed the session to. It is unset
	// until the proposal arrives. ARSServer.mu guards it.
	recipient state.IdentScreenName
	// noProposal fires if the creator's proposal doesn't arrive in time. The
	// proposal stops it.
	noProposal *time.Timer
	// joiner hands the joining connection, already sent READY, to the
	// creator.
	joiner chan bufferedConn
	// done closes when the splice ends, so the joiner's handler returns no
	// sooner.
	done chan struct{}
}

// NewARSServer returns the AOL proxy server (ARS). With enabled false it
// serves no connections and links no recipients. detectTimeout bounds the
// wait for a connection's first bytes. dailyBytesPerUser caps the bytes a user
// sends through the proxy in a UTC day; 0 means no limit.
func NewARSServer(logger *slog.Logger, enabled bool, detectTimeout time.Duration, dailyBytesPerUser int64, sessionRetriever SessionRetriever) *ARSServer {
	limits := defaultARSLimits
	limits.dailyBytesPerUser = dailyBytesPerUser
	return &ARSServer{
		logger:           logger,
		enabled:          enabled,
		detectTimeout:    detectTimeout,
		sessionRetriever: sessionRetriever,
		limits:           limits,
		sessions:         make(map[uint16]*arsSession),
		splices:          make(map[state.IdentScreenName]int),
		usage:            &arsUsage{now: time.Now, bytes: make(map[state.IdentScreenName]int64)},
	}
}

// handler returns a handler that serves ARS connections and hands any other
// to next. With the proxy disabled it returns next.
func (s *ARSServer) handler(next handler) handler {
	if !s.enabled {
		return next
	}
	return func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
		return s.routeConnection(ctx, conn, endpointCfg, next)
	}
}

// routeConnection serves an ARS connection itself and hands any other to
// next. An ARS client speaks first, with 04 4A in bytes 2-3; a connection
// silent for detectTimeout goes to next. A FLAP frame starts with 2A and can
// carry 04 4A as its sequence number; an ARS length never starts with 2A.
func (s *ARSServer) routeConnection(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint, next handler) error {
	_ = conn.SetReadDeadline(time.Now().Add(s.detectTimeout))
	b, err := conn.br.Peek(4)
	_ = conn.SetReadDeadline(time.Time{})

	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return next(ctx, conn, endpointCfg)
	case err != nil:
		return fmt.Errorf("peek at first bytes: %w", err)
	case b[0] != 0x2A && bytes.Equal(b[2:4], []byte{0x04, 0x4A}):
		s.serve(ctx, conn, endpointCfg)
		return nil
	}
	return next(ctx, conn, endpointCfg)
}

// serve reads an ARS client's first frame: CREATE opens a session, JOIN
// joins one.
func (s *ARSServer) serve(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) {
	logger := s.logger.With("remote", conn.RemoteAddr().String())

	_ = conn.SetReadDeadline(time.Now().Add(s.limits.requestTimeout))
	frame, payload, err := readARSFrame(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		logger.DebugContext(ctx, "ARS connection ended", "err", err.Error())
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if err := writeARSFrame(conn, wire.ARSError, wire.ARSEventError{Code: wire.ARSErrInitialRequestTimeout}); err != nil {
				logger.DebugContext(ctx, "failed to send ARS ERROR", "err", err.Error())
			}
		}
		return
	}

	switch frame.Type {
	case wire.ARSCreate:
		var event wire.ARSEventCreate
		if err := wire.UnmarshalBE(&event, bytes.NewReader(payload)); err != nil {
			s.reject(ctx, conn, logger, fmt.Errorf("unmarshal CREATE: %w", err))
			return
		}
		capability, err := arsCapability(event.Capability)
		if err != nil {
			s.reject(ctx, conn, logger, err)
			return
		}
		logger = logger.With("cookie", fmt.Sprintf("%x", event.Cookie))
		logger.DebugContext(ctx, "got ARS CREATE",
			"screen_name", event.ScreenName,
			"capability", capability.String())
		ip, ok := arsRemoteIP(conn)
		if !ok || !s.signedOnAt(state.NewIdentScreenName(event.ScreenName), ip) {
			s.reject(ctx, conn, logger, fmt.Errorf("%s isn't signed on from this address", event.ScreenName))
			return
		}
		s.serveCreator(ctx, conn, endpointCfg, event, ip, capability, logger)

	case wire.ARSJoin:
		var event wire.ARSEventJoin
		if err := wire.UnmarshalBE(&event, bytes.NewReader(payload)); err != nil {
			s.reject(ctx, conn, logger, fmt.Errorf("unmarshal JOIN: %w", err))
			return
		}
		capability, err := arsCapability(event.Capability)
		if err != nil {
			s.reject(ctx, conn, logger, err)
			return
		}
		logger = logger.With("cookie", fmt.Sprintf("%x", event.Cookie))
		logger.DebugContext(ctx, "got ARS JOIN",
			"screen_name", event.ScreenName,
			"pin", event.PIN,
			"capability", capability.String())
		s.serveJoiner(ctx, conn, event, logger)

	default:
		s.reject(ctx, conn, logger, fmt.Errorf("unexpected ARS frame type 0x%04x", frame.Type))
	}
}

// serveCreator answers CREATE with CREATED, waits for the creator's proposal
// and for the peer it names to join, then sends READY and splices the two
// connections.
func (s *ARSServer) serveCreator(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint, event wire.ARSEventCreate, creatorIP netip.Addr, capability uuid.UUID, logger *slog.Logger) {
	advertisedHost := endpointCfg.Group.BOSAdvertisedHostPlain
	if _, port, err := net.SplitHostPort(advertisedHost); err == nil && port != arsPort {
		if _, warned := s.portWarned.LoadOrStore(advertisedHost, true); !warned {
			logger.WarnContext(ctx, "ARS joiners dial port "+arsPort+", but OSCAR_ADVERTISED_LISTENERS_PLAIN names another port for this listener",
				"advertised_host", advertisedHost)
		}
	}

	sess := &arsSession{
		cookie:     event.Cookie,
		creator:    state.NewIdentScreenName(event.ScreenName),
		creatorIP:  creatorIP,
		proxyIP:    endpointCfg.Group.ARSAdvertisedIP.As4(),
		noProposal: time.NewTimer(s.limits.proposalTimeout),
		joiner:     make(chan bufferedConn, 1),
		done:       make(chan struct{}),
	}
	defer sess.noProposal.Stop()
	pin, err := s.register(sess)
	if err != nil {
		s.reject(ctx, conn, logger, err)
		return
	}
	defer close(sess.done)
	// a no-op once a joiner has claimed the session
	defer s.unregister(pin, sess)
	logger = logger.With("pin", pin)

	created := wire.ARSEventCreated{PIN: pin, IP: sess.proxyIP}
	if err := writeARSFrame(conn, wire.ARSCreated, created); err != nil {
		logger.DebugContext(ctx, "failed to send ARS CREATED", "err", err.Error())
		return
	}

	joiner, err := s.awaitJoiner(ctx, conn, sess, pin)
	s.mu.Lock()
	recipient := sess.recipient
	s.mu.Unlock()
	// sender and recipient are those of the creator's proposal
	logger = logger.With(
		"sender", sess.creator.String(),
		"recipient", recipient.String(),
		"service", arsService(capability))
	if err != nil {
		if recipient == (state.IdentScreenName{}) {
			// no one was offered the transfer
			logger.DebugContext(ctx, "ARS session ended before its proposal", "reason", err.Error())
		} else {
			logger.InfoContext(ctx, "ARS transfer failed", "reason", err.Error())
		}
		if errors.Is(err, errARSNoProposal) || errors.Is(err, errARSJoinTimeout) {
			if err := writeARSFrame(conn, wire.ARSError, wire.ARSEventError{Code: wire.ARSErrAcceptPeriodTimeout}); err != nil {
				logger.DebugContext(ctx, "failed to send ARS ERROR", "err", err.Error())
			}
		}
		return
	}

	if err := writeARSFrame(conn, wire.ARSReady, nil); err != nil {
		logger.InfoContext(ctx, "ARS transfer failed", "reason", fmt.Sprintf("send READY to the sender: %s", err))
		return
	}

	idleTimeout := s.limits.fileIdleTimeout
	if capability == wire.CapDirectICBM {
		idleTimeout = s.limits.directIMIdleTimeout
	}
	logger.DebugContext(ctx, "ARS splice open")
	started := time.Now()
	pipe := &arsPipe{
		idleTimeout: idleTimeout,
		limiter:     rate.NewLimiter(rate.Limit(s.limits.bytesPerSecond), arsCopyBufferLen),
		uncounted:   s.limits.uncountedBytes,
		chargeA:     func(n int) error { return s.charge(sess.creator, n) },
		chargeB:     func(n int) error { return s.charge(recipient, n) },
	}
	fromSender, fromRecipient, ended := pipe.splice(ctx, conn, joiner)
	attrs := []any{
		"bytes_from_sender", fromSender,
		"bytes_from_recipient", fromRecipient,
		"elapsed", time.Since(started).String(),
	}
	// a side hanging up ends a transfer; anything else cuts it short
	if errors.Is(ended, io.EOF) {
		logger.InfoContext(ctx, "ARS transfer finished", attrs...)
		return
	}
	logger.InfoContext(ctx, "ARS transfer failed", append(attrs, "reason", ended.Error())...)
}

// awaitJoiner waits for the session's joiner. It gives up when the creator
// hangs up, no proposal arrives, the join timeout passes or the server shuts
// down; if a joiner claimed the session in the meantime, that joiner is
// returned instead.
func (s *ARSServer) awaitJoiner(ctx context.Context, conn bufferedConn, sess *arsSession, pin uint16) (bufferedConn, error) {
	// The creator sends nothing while it waits, so a byte or an error here
	// means it has gone. The peek must finish before the splice reads conn.
	left := make(chan struct{})
	go func() {
		defer close(left)
		_, _ = conn.br.Peek(1)
	}()
	stopPeek := func() {
		_ = conn.SetReadDeadline(time.Now())
		<-left
		_ = conn.SetReadDeadline(time.Time{})
	}

	timeout := time.NewTimer(arsJoinTimeout)
	defer timeout.Stop()

	var reason error
	select {
	case joiner := <-sess.joiner:
		stopPeek()
		return joiner, nil
	case <-left:
		reason = errors.New("the creator hung up")
	case <-sess.noProposal.C:
		stopPeek()
		reason = errARSNoProposal
	case <-timeout.C:
		stopPeek()
		reason = errARSJoinTimeout
	case <-ctx.Done():
		stopPeek()
		reason = ctx.Err()
	}

	if s.unregister(pin, sess) {
		return bufferedConn{}, reason
	}
	// a joiner claimed the session first and is already on its way
	return <-sess.joiner, nil
}

// register adds sess to the session table under a random unused PIN, so a
// PIN can't be guessed from the ones handed out before it. It turns away a
// session over the proxy's limits.
func (s *ARSServer) register(sess *arsSession) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.splices[sess.creator]; n >= s.limits.maxSplicesPerUser {
		return 0, fmt.Errorf("%s is part of %d splices already", sess.creator, n)
	}
	if n := len(s.sessions); n >= s.limits.maxPending {
		return 0, fmt.Errorf("%d sessions are waiting to be joined already", n)
	}
	fromIP := 0
	for _, pending := range s.sessions {
		if pending.creatorIP == sess.creatorIP {
			fromIP++
		}
	}
	if fromIP >= s.limits.maxPendingPerIP {
		return 0, fmt.Errorf("%d sessions from %s are waiting to be joined already", fromIP, sess.creatorIP)
	}
	for range arsPINAttempts {
		pin := uint16(rand.IntN(0xFFFF) + 1) // 1-65535
		if _, taken := s.sessions[pin]; !taken {
			s.sessions[pin] = sess
			return pin, nil
		}
	}
	return 0, fmt.Errorf("no free PIN after %d attempts, %d sessions waiting", arsPINAttempts, len(s.sessions))
}

// unregister removes sess from the session table. It reports false if a
// joiner had already claimed it.
func (s *ARSServer) unregister(pin uint16, sess *arsSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[pin] != sess {
		return false
	}
	delete(s.sessions, pin)
	return true
}

// LinkARSRecipient links recipient to the session that sender's rendezvous
// proposal names: recipient is from then on the one user who can join it, and
// the session stops waiting for a proposal. It links nothing and reports
// false unless the proposal carries one two-byte PIN and one proxy address,
// sender created the session the PIN and cookie name, and the address is the
// one that session was given. With the proxy disabled it always reports
// false. It implements foodgroup.ARSRecipientLinker.
func (s *ARSServer) LinkARSRecipient(sender *state.SessionInstance, recipient state.IdentScreenName, frag wire.ICBMCh2Fragment) bool {
	if !s.enabled {
		s.logger.Debug("dropping rendezvous proposal that names a proxy server: ARS is off",
			"sender", sender.IdentScreenName().String(),
			"recipient", recipient.String())
		return false
	}
	pin, _ := frag.Uint16BE(wire.ICBMRdvTLVTagsPort)
	pinBytes, _ := frag.Bytes(wire.ICBMRdvTLVTagsPort)
	proxyIP, _ := frag.Bytes(wire.ICBMRdvTLVTagsRdvIP)
	// count returns how many times frag carries tag. Clients differ in which
	// copy of a repeated tag they read.
	count := func(tag uint16) int {
		n := 0
		for _, tlv := range frag.TLVList {
			if tlv.Tag == tag {
				n++
			}
		}
		return n
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[pin]
	var reason string
	switch {
	case count(wire.ICBMRdvTLVTagsPort) != 1:
		reason = "the proposal doesn't carry exactly one PIN"
	case count(wire.ICBMRdvTLVTagsRdvIP) != 1:
		reason = "the proposal doesn't carry exactly one proxy address"
	case len(pinBytes) != 2:
		reason = "the PIN isn't two bytes long"
	case !ok:
		reason = "no session for the PIN"
	case sess.cookie != frag.Cookie:
		reason = "the PIN belongs to another cookie"
	case sess.creator != sender.IdentScreenName():
		reason = "the sender didn't create the session"
	case !bytes.Equal(proxyIP, sess.proxyIP[:]):
		reason = "the proxy address isn't the session's"
	case sess.recipient != (state.IdentScreenName{}) && sess.recipient != recipient:
		reason = "the session is proposed to another user"
	}
	if reason != "" {
		s.logger.Debug("dropping ARS proposal",
			"reason", reason,
			"sender", sender.IdentScreenName().String(),
			"recipient", recipient.String(),
			"pin", pin,
			"cookie", fmt.Sprintf("%x", frag.Cookie))
		return false
	}
	sess.recipient = recipient
	sess.noProposal.Stop()
	return true
}

// serveJoiner claims the session named by the JOIN's PIN for the user the
// session was proposed to, sends READY and hands the connection to the
// session's creator, which runs the splice.
func (s *ARSServer) serveJoiner(ctx context.Context, conn bufferedConn, event wire.ARSEventJoin, logger *slog.Logger) {
	joiner := state.NewIdentScreenName(event.ScreenName)
	ip, ok := arsRemoteIP(conn)
	signedOn := ok && s.signedOnAt(joiner, ip)

	s.mu.Lock()
	sess, ok := s.sessions[event.PIN]
	limit := s.limits.maxSplicesPerUser
	var refusal error
	switch {
	case !ok:
		refusal = fmt.Errorf("no session for PIN %d", event.PIN)
	case sess.cookie != event.Cookie:
		refusal = fmt.Errorf("PIN %d belongs to cookie %x", event.PIN, sess.cookie)
	case sess.recipient == (state.IdentScreenName{}):
		refusal = fmt.Errorf("the creator hasn't proposed PIN %d to anyone", event.PIN)
	case sess.recipient != joiner:
		refusal = fmt.Errorf("PIN %d is proposed to %s", event.PIN, sess.recipient)
	case !signedOn:
		refusal = fmt.Errorf("%s isn't signed on from this address", event.ScreenName)
	case s.splices[sess.creator] >= limit:
		refusal = fmt.Errorf("%s is part of %d splices already", sess.creator, s.splices[sess.creator])
	case s.splices[joiner] >= limit:
		refusal = fmt.Errorf("%s is part of %d splices already", joiner, s.splices[joiner])
	default:
		delete(s.sessions, event.PIN)
		s.splices[sess.creator]++
		if joiner != sess.creator {
			s.splices[joiner]++
		}
	}
	s.mu.Unlock()

	if refusal != nil {
		s.reject(ctx, conn, logger, refusal)
		return
	}
	defer s.endSplice(sess.creator, joiner)

	if err := writeARSFrame(conn, wire.ARSReady, nil); err != nil {
		logger.DebugContext(ctx, "failed to send ARS READY to the joiner", "err", err.Error())
		// the creator splices with a closed connection and ends at once
	}
	sess.joiner <- conn
	<-sess.done
}

// endSplice takes a finished splice off its users' counts.
func (s *ARSServer) endSplice(creator, joiner state.IdentScreenName) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, user := range []state.IdentScreenName{creator, joiner} {
		if s.splices[user]--; s.splices[user] <= 0 {
			delete(s.splices, user)
		}
		if joiner == creator {
			break
		}
	}
}

// signedOnAt reports whether screenName is signed on from ip.
func (s *ARSServer) signedOnAt(screenName state.IdentScreenName, ip netip.Addr) bool {
	sess := s.sessionRetriever.RetrieveSession(screenName)
	if sess == nil {
		return false
	}
	for _, instance := range sess.Instances() {
		if remote := instance.RemoteAddr(); remote != nil && remote.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

// charge counts n bytes user is about to send through a splice against the
// user's daily limit. It fails if the limit has no room for them.
func (s *ARSServer) charge(user state.IdentScreenName, n int) error {
	limit := s.limits.dailyBytesPerUser
	if limit > 0 && !s.usage.add(user, int64(n), limit) {
		return fmt.Errorf("%w: %s", errARSDailyLimit, user)
	}
	return nil
}

// reject sends a bad-request ERROR, after which Pidgin gives up on the proxy.
func (s *ARSServer) reject(ctx context.Context, conn bufferedConn, logger *slog.Logger, reason error) {
	logger.DebugContext(ctx, "rejecting ARS request", "err", reason.Error())
	if err := writeARSFrame(conn, wire.ARSError, wire.ARSEventError{Code: wire.ARSErrBadRequest}); err != nil {
		logger.DebugContext(ctx, "failed to send ARS ERROR", "err", err.Error())
	}
}

// arsUsage counts the bytes each user has sent through the proxy in the
// current UTC day.
type arsUsage struct {
	now func() time.Time

	mu sync.Mutex
	// day is the day bytes counts, in days since the Unix epoch.
	day   int64
	bytes map[state.IdentScreenName]int64
}

// add counts n more bytes for user, unless that takes the user's total for
// today over limit.
func (u *arsUsage) add(user state.IdentScreenName, n, limit int64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if day := u.now().Unix() / (24 * 60 * 60); day != u.day {
		u.day = day
		clear(u.bytes)
	}
	if u.bytes[user]+n > limit {
		return false
	}
	u.bytes[user] += n
	return true
}

// arsPipe carries a splice's bytes within its limits.
type arsPipe struct {
	idleTimeout time.Duration
	// limiter caps the splice's throughput, both directions together.
	limiter *rate.Limiter
	// chargeA and chargeB count bytes that a and b are about to send against
	// the daily limit of a's user and of b's. The splice ends when one fails.
	// The first uncounted bytes each connection sends aren't charged.
	chargeA, chargeB func(n int) error
	uncounted        int64

	ctx context.Context
	// active is when either connection last sent a byte, in Unix nanoseconds.
	active atomic.Int64
}

// splice copies between two connections until either side closes, the splice
// goes idle, a limit ends it or ctx ends, then closes both. It carries only
// Direct IM and file transfer streams. It returns the bytes copied each way
// and what ended it.
func (p *arsPipe) splice(ctx context.Context, a, b net.Conn) (ab, ba int64, ended error) {
	p.ctx = ctx
	p.active.Store(time.Now().UnixNano())

	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()
	var once sync.Once
	end := func(err error) {
		once.Do(func() { ended = err })
		_ = a.Close()
		_ = b.Close()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var err error
		ab, err = p.copy(b, a, p.chargeA)
		end(err)
	}()
	go func() {
		defer wg.Done()
		var err error
		ba, err = p.copy(a, b, p.chargeB)
		end(err)
	}()
	wg.Wait()
	if ctx.Err() != nil {
		ended = ctx.Err()
	}
	return ab, ba, ended
}

// copy carries src's bytes to dst until one of them fails, charge fails or
// the splice goes idle. src has to open with a Direct IM or file transfer
// frame.
func (p *arsPipe) copy(dst, src net.Conn, charge func(n int) error) (int64, error) {
	buf := make([]byte, arsCopyBufferLen)
	head := buf[:4]
	for have := 0; have < len(head); {
		n, err := p.read(src, head[have:])
		have += n
		if err != nil {
			return 0, err
		}
	}
	if magic := string(head); magic != "ODC2" && magic != "OFT2" {
		return 0, errARSNotRendezvous
	}
	var written int64
	send := func(b []byte) error {
		// src's user is charged for the bytes past the uncounted ones
		if counted := min(int64(len(b)), written+int64(len(b))-p.uncounted); counted > 0 {
			if err := charge(int(counted)); err != nil {
				return err
			}
		}
		if err := p.write(dst, b); err != nil {
			return err
		}
		written += int64(len(b))
		return nil
	}
	if err := send(head); err != nil {
		return 0, err
	}
	for {
		n, err := p.read(src, buf)
		if n > 0 {
			if err := send(buf[:n]); err != nil {
				return written, err
			}
		}
		if err != nil {
			return written, err
		}
	}
}

// read reads from src. It gives up with errARSIdle once neither connection
// has sent a byte for the idle timeout.
func (p *arsPipe) read(src net.Conn, buf []byte) (int, error) {
	for {
		active := time.Unix(0, p.active.Load())
		_ = src.SetReadDeadline(active.Add(p.idleTimeout))
		n, err := src.Read(buf)
		if n > 0 {
			p.active.Store(time.Now().UnixNano())
			return n, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, err
		}
		if time.Since(time.Unix(0, p.active.Load())) >= p.idleTimeout {
			return 0, errARSIdle
		}
	}
}

// write sends b to dst once the splice's throughput limit allows it. dst has
// the idle timeout to take it.
func (p *arsPipe) write(dst net.Conn, b []byte) error {
	if err := p.limiter.WaitN(p.ctx, len(b)); err != nil {
		return err
	}
	_ = dst.SetWriteDeadline(time.Now().Add(p.idleTimeout))
	_, err := dst.Write(b)
	return err
}

// arsRemoteIP returns the IP address conn's client connects from.
func arsRemoteIP(conn net.Conn) (netip.Addr, bool) {
	addrPort, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	return addrPort.Addr().Unmap(), true
}

// arsService names the service capability stands for.
func arsService(capability uuid.UUID) string {
	switch capability {
	case wire.CapFileTransfer:
		return "file transfer"
	case wire.CapDirectICBM:
		return "Direct IM"
	}
	return capability.String()
}

// arsCapability returns the capability UUID from a CREATE or JOIN TLV.
func arsCapability(tlv wire.TLV) (uuid.UUID, error) {
	if tlv.Tag != wire.ARSTLVCapability {
		return uuid.UUID{}, fmt.Errorf("unexpected ARS capability TLV tag 0x%04x", tlv.Tag)
	}
	capability, err := uuid.FromBytes(tlv.Value)
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("ARS capability TLV: %w", err)
	}
	return capability, nil
}

// readARSFrame reads one ARS frame header and its payload.
func readARSFrame(r io.Reader) (wire.ARSFrameHeader, []byte, error) {
	var frame wire.ARSFrameHeader
	if err := wire.UnmarshalBE(&frame, r); err != nil {
		return frame, nil, fmt.Errorf("unmarshal ARS header: %w", err)
	}
	if frame.Version != wire.ARS {
		return frame, nil, fmt.Errorf("unexpected ARS version 0x%04x", frame.Version)
	}
	const headerRest = wire.ARSFrameHeaderLen - 2 // header bytes after Length
	if frame.Length < headerRest {
		return frame, nil, fmt.Errorf("ARS length %d is shorter than the header", frame.Length)
	}
	if frame.Length > arsMaxFrameLength {
		return frame, nil, fmt.Errorf("ARS length %d is over the %d allowed", frame.Length, arsMaxFrameLength)
	}
	payload := make([]byte, frame.Length-headerRest)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frame, nil, fmt.Errorf("read ARS payload: %w", err)
	}
	return frame, payload, nil
}

// writeARSFrame sends a frame of type frameType with payload, which may be
// nil, in a single write.
func writeARSFrame(w io.Writer, frameType uint16, payload any) error {
	body := &bytes.Buffer{}
	if payload != nil {
		if err := wire.MarshalBE(payload, body); err != nil {
			return fmt.Errorf("marshal ARS payload: %w", err)
		}
	}
	frame := wire.ARSFrameHeader{
		Length:  uint16(wire.ARSFrameHeaderLen - 2 + body.Len()),
		Version: wire.ARS,
		Type:    frameType,
	}
	buf := &bytes.Buffer{}
	if err := wire.MarshalBE(frame, buf); err != nil {
		return fmt.Errorf("marshal ARS header: %w", err)
	}
	buf.Write(body.Bytes())
	_, err := w.Write(buf.Bytes())
	return err
}
