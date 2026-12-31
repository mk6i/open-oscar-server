package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mk6i/open-oscar-server/state"
)

var (
	errNoSession   = errors.New("no session for cookie")
	errSessionFull = errors.New("session already has two sides")
	errCookieInUse = errors.New("another session has the cookie")
	errOtherSide   = errors.New("the session awaits its next side from another address")
)

// session is one relayed connection, identified by the rendezvous cookie.
type session struct {
	cookie [8]byte

	mu        sync.Mutex
	first     net.Conn
	paired    bool
	abandoned bool
	accepted  bool
	// firstUser is the user the first side stands for, set when it arrives.
	firstUser state.IdentScreenName

	// acceptHeld closes when the server holds the recipient's accept.
	acceptHeld chan struct{}
	// arrived closes when the second side turns up.
	arrived chan struct{}
	// released closes when the waiting side has stopped watching its
	// connection, so the second side can use it.
	released chan struct{}
	// finished closes when the relay ends.
	finished chan struct{}
	// cancelled closes when a client cancels the rendezvous.
	cancelled chan struct{}

	offerer   *state.SessionInstance
	offererIP netip.Addr
	recipient state.IdentScreenName
	// recipientIPs holds the address of each of the recipient's instances,
	// since any of them can accept.
	recipientIPs []netip.Addr
	capability   [16]byte
	expiry       *time.Timer
	created      time.Time
}

// awaits reports whether the next side to arrive dials from ip. With ready
// set, it also has to have been told to dial: the recipient by accepting, the
// offerer by the counter-offer that follows the recipient arriving.
func (s *session) awaits(ip netip.Addr, ready bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awaitsLocked(ip, ready)
}

func (s *session) awaitsLocked(ip netip.Addr, ready bool) bool {
	switch {
	case s.abandoned || s.paired:
		return false
	case s.first == nil:
		return slices.Contains(s.recipientIPs, ip) && (s.accepted || !ready)
	}
	return s.offererIP == ip
}

// pending reports whether the session is waiting for its first side.
func (s *session) pending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.first == nil && !s.abandoned
}

// users returns the users a relay for the session counts against, each
// once: the offerer, and the user the first side stands for, or the recipient
// until that side arrives.
func (s *session) users() []state.IdentScreenName {
	offerer, other := s.offerer.IdentScreenName(), s.recipient
	if s.firstUser != (state.IdentScreenName{}) {
		other = s.firstUser
	}
	if offerer == other {
		return []state.IdentScreenName{offerer}
	}
	return []state.IdentScreenName{offerer, other}
}

// markAccepted records the accept and expects the recipient only from the
// address of the instance that sent it.
func (s *session) markAccepted(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepted {
		close(s.acceptHeld)
	}
	s.accepted = true
	s.recipientIPs = []netip.Addr{ip}
}

// claim records a side arriving from ip. It reports whether this side is the
// first. It fails unless the next side is the one awaited from ip, so a
// recipient that dials twice can't fill the offerer's side as well. A first
// side stands for the recipient only if the server holds the recipient's
// accept. Without one, as from AIM 4.1, anyone on the recipient's address
// could have dialed, so the side stands for the offerer.
func (s *session) claim(conn net.Conn, ip netip.Addr) (first bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.abandoned:
		return false, errNoSession
	case s.paired:
		return false, errSessionFull
	case !s.awaitsLocked(ip, false):
		return false, errOtherSide
	case s.first == nil:
		s.first = conn
		s.firstUser = s.offerer.IdentScreenName()
		if s.accepted {
			s.firstUser = s.recipient
		}
		return true, nil
	}
	s.paired = true
	close(s.arrived)
	return false, nil
}

// abandon records that the first side has gone. A second side already paired
// is released, and its first write fails.
func (s *session) abandon() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.abandoned = true
	if s.paired {
		close(s.released)
	}
}

// registry holds the sessions waiting for or running a relay.
type registry struct {
	mu       sync.Mutex
	sessions map[[8]byte]*session
	// relays counts the relays each user is part of, from the time the first
	// side arrives.
	relays map[state.IdentScreenName]int
}

func newRegistry() *registry {
	return &registry{
		sessions: make(map[[8]byte]*session),
		relays:   make(map[state.IdentScreenName]int),
	}
}

// reserve opens a session for an offer. It fails if the cookie is already in
// use or the offer is over lim.
func (r *registry) reserve(sess *session, ttl time.Duration, lim limits) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[sess.cookie]; ok {
		return errCookieInUse
	}
	pending, fromIP := 0, 0
	for _, other := range r.sessions {
		if other.pending() {
			pending++
			if other.offererIP == sess.offererIP {
				fromIP++
			}
		}
	}
	if pending >= lim.maxPending {
		return fmt.Errorf("%d offers are waiting already", pending)
	}
	if fromIP >= lim.maxPendingPerIP {
		return fmt.Errorf("%d offers from %s are waiting already", fromIP, sess.offererIP)
	}
	for _, user := range sess.users() {
		if r.relays[user] >= lim.maxRelaysPerUser {
			return fmt.Errorf("%s is part of %d relays already", user, r.relays[user])
		}
	}
	sess.acceptHeld = make(chan struct{})
	sess.arrived = make(chan struct{})
	sess.released = make(chan struct{})
	sess.finished = make(chan struct{})
	sess.cancelled = make(chan struct{})
	sess.created = time.Now()
	sess.expiry = time.AfterFunc(ttl, func() { r.expire(sess) })
	r.sessions[sess.cookie] = sess
	return nil
}

// startRelay counts a relay against each of its users, unless one of them is
// part of limit relays already.
func (r *registry) startRelay(sess *session, limit int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	users := sess.users()
	for _, user := range users {
		if r.relays[user] >= limit {
			return fmt.Errorf("%s is part of %d relays already", user, r.relays[user])
		}
	}
	for _, user := range users {
		r.relays[user]++
	}
	return nil
}

// endRelay takes a finished relay off its users' counts.
func (r *registry) endRelay(sess *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, user := range sess.users() {
		r.relays[user]--
		if r.relays[user] <= 0 {
			delete(r.relays, user)
		}
	}
}

// find returns the oldest session whose next side dials from ip, and how
// many such sessions there are.
func (r *registry) find(ip netip.Addr, ready bool) (*session, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found *session
	n := 0
	for _, sess := range r.sessions {
		if sess.awaits(ip, ready) {
			n++
			if found == nil || sess.created.Before(found.created) {
				found = sess
			}
		}
	}
	return found, n
}

func (r *registry) expire(sess *session) {
	sess.mu.Lock()
	reached := sess.first != nil
	sess.mu.Unlock()
	if !reached {
		r.remove(sess)
	}
}

// cancel ends a session the clients have called off. It reports whether there
// was one.
func (r *registry) cancel(cookie [8]byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[cookie]
	if !ok {
		return false
	}
	delete(r.sessions, cookie)
	close(sess.cancelled)
	sess.expiry.Stop()
	return true
}

func (r *registry) lookup(cookie [8]byte) (*session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[cookie]
	if !ok {
		return nil, errNoSession
	}
	return sess, nil
}

// remove takes sess out of the registry, unless another session has its
// cookie by now.
func (r *registry) remove(sess *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[sess.cookie] != sess {
		return
	}
	sess.expiry.Stop()
	delete(r.sessions, sess.cookie)
}
