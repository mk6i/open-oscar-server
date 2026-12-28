package icq_legacy

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
)

// LegacySessionManager manages sessions for legacy ICQ clients
type LegacySessionManager struct {
	sessions         map[uint32]*LegacySession    // Indexed by UIN
	addrIndex        map[string]*LegacySession    // Indexed by UDP address string
	listHosts        map[uint32]*LegacySession    // hosts of ActiveLists by the number of the list
	sessionMgr       SessionRegistry              // Unified session manager
	bridge           *LegacyMessageBridge         // OSCAR->legacy bridge for message pump
	onSessionExpired func(session *LegacySession) // Called for expired or displaced sessions
	onUndelivered    func(messages []LegacyOfflineMessage)
	onKicked         func(session *LegacySession)
	userCharset      func(uin uint32) encoding.Encoding
	displaced        map[clientID]*displacement
	config           config.ICQLegacyConfig
	logger           *slog.Logger
	mu               sync.RWMutex

	names *ScreenNames // numbers of the users who have a screen name
	relay *PeerRelay   // carries the connections between clients, nil when they connect directly
}

// clientID identifies a running client program by its user and by the local
// address and peer port in its login.
type clientID struct {
	uin     uint32
	localIP uint32
	port    uint32
}

// displacement counts the refused logins of a client that a newer login of the
// same user has replaced.
type displacement struct {
	since    time.Time
	refusals int
}

const (
	// displacedLifetime is how long the logins of a replaced client are taken
	// as automatic.
	displacedLifetime = 2 * time.Minute
	// maxDisplacedRefusals is the number of automatic logins that are refused.
	// Clients stop after as many attempts.
	maxDisplacedRefusals = 4
)

// SessionRegistry is the interface for the unified session manager
type SessionRegistry interface {
	RemoveSession(session *state.Session)
}

// NewLegacySessionManager creates a new session manager
func NewLegacySessionManager(sessionMgr SessionRegistry, cfg config.ICQLegacyConfig, logger *slog.Logger) *LegacySessionManager {
	return &LegacySessionManager{
		sessions:   make(map[uint32]*LegacySession),
		addrIndex:  make(map[string]*LegacySession),
		listHosts:  make(map[uint32]*LegacySession),
		sessionMgr: sessionMgr,
		config:     cfg,
		logger:     logger,
	}
}

// SetBridge sets the OSCAR->legacy bridge used to start message pumps for new
// sessions. Must be called before any sessions are created.
func (m *LegacySessionManager) SetBridge(bridge *LegacyMessageBridge) {
	m.bridge = bridge
}

// SetOnSessionExpired sets a callback invoked before an expired online session
// is removed, and after an online session is replaced by another login from
// its address. Pending sessions never came online, so they are not reported. The callback should notify contacts and OSCAR clients that the
// user went offline — mirroring what handleLogoff does for graceful logouts.
func (m *LegacySessionManager) SetOnSessionExpired(fn func(session *LegacySession)) {
	m.onSessionExpired = fn
}

// SetOnUndelivered sets a callback that receives the messages which a client
// had not acknowledged when its session ended.
func (m *LegacySessionManager) SetOnUndelivered(fn func(messages []LegacyOfflineMessage)) {
	m.onUndelivered = fn
}

// SetOnKicked sets a callback that tells a client that the server has ended its
// session.
func (m *LegacySessionManager) SetOnKicked(fn func(session *LegacySession)) {
	m.onKicked = fn
}

// SetUserCharset sets the function that returns the code page of a user's
// client, or nil for the server default.
func (m *LegacySessionManager) SetUserCharset(fn func(uin uint32) encoding.Encoding) {
	m.userCharset = fn
}

// SetScreenNames sets the numbers of the users who have a screen name. Must be
// called before any sessions are created.
func (m *LegacySessionManager) SetScreenNames(names *ScreenNames) {
	m.names = names
}

// screenNames returns the numbers of the users who have a screen name.
func (m *LegacySessionManager) screenNames() *ScreenNames {
	if m == nil {
		return nil
	}
	return m.names
}

// numberOf returns the number of a user, or 0 for a user without one.
func (m *LegacySessionManager) numberOf(name state.IdentScreenName) uint32 {
	return m.screenNames().numberOf(name)
}

// assignNumber is numberOf that gives a user without a number a new one.
func (m *LegacySessionManager) assignNumber(ctx context.Context, name state.IdentScreenName) uint32 {
	return m.screenNames().assign(ctx, name)
}

// charsetOfUser returns the code page of a user's client, or nil for the server
// default.
func (m *LegacySessionManager) charsetOfUser(uin uint32) encoding.Encoding {
	if m.userCharset == nil {
		return nil
	}
	return m.userCharset(uin)
}

// CreateSession creates a new legacy session backed by an OSCAR session instance.
func (m *LegacySessionManager) CreateSession(uin uint32, addr *net.UDPAddr, version uint16, instance *state.SessionInstance) (*LegacySession, error) {
	return m.createSession(uin, addr, version, instance, func(*LegacySession) {})
}

// createSession is CreateSession with a function that prepares the session
// before other users can see it.
func (m *LegacySessionManager) createSession(
	uin uint32, addr *net.UDPAddr, version uint16, instance *state.SessionInstance, prepare func(*LegacySession),
) (*LegacySession, error) {
	if instance == nil {
		return nil, fmt.Errorf("missing OSCAR session instance for UIN %d", uin)
	}

	charset := m.charsetOfUser(uin)
	m.mu.Lock()
	// Check if session already exists
	if existing, ok := m.sessions[uin]; ok {
		// Remove old session
		m.removeSessionLocked(existing)
	}

	session := newLegacySession(uin, addr, version, instance)
	session.names = m.names
	session.setCharset(charset)
	prepare(session)
	m.activateSessionLocked(session)

	m.sessions[uin] = session
	displaced := m.claimAddrLocked(session)
	m.mu.Unlock()

	m.logger.Info("created legacy session",
		"uin", uin,
		"addr", addr.String(),
		"version", version,
		"session_id", session.SessionID,
	)
	m.notifyDisplaced(displaced)

	return session, nil
}

// createListHost creates the session of the host of an ActiveList. It has no OSCAR
// session, and other users do not see it as a user.
func (m *LegacySessionManager) createListHost(uin, owner uint32, addr *net.UDPAddr, prepare func(*LegacySession)) *LegacySession {
	charset := m.charsetOfUser(owner)
	session := newLegacySession(uin, addr, ICQLegacyVersionV5, nil)
	session.names = m.names
	session.setCharset(charset)
	prepare(session)

	m.mu.Lock()
	if existing, ok := m.listHosts[uin]; ok {
		m.removeSessionLocked(existing)
	}
	m.listHosts[uin] = session
	displaced := m.claimAddrLocked(session)
	m.mu.Unlock()
	m.notifyDisplaced(displaced)
	return session
}

// listHost returns the session of the host of an ActiveList, or nil when the list
// is offline.
func (m *LegacySessionManager) listHost(uin uint32) *LegacySession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.listHosts[uin]
}

// registryOf returns the map that has a session by its number.
func (m *LegacySessionManager) registryOf(session *LegacySession) map[uint32]*LegacySession {
	if session.IsListHost() {
		return m.listHosts
	}
	return m.sessions
}

// CreatePendingSession creates a legacy session before the OSCAR session exists.
func (m *LegacySessionManager) CreatePendingSession(uin uint32, addr *net.UDPAddr, version uint16) (*LegacySession, error) {
	charset := m.charsetOfUser(uin)
	m.mu.Lock()
	if existing, ok := m.sessions[uin]; ok {
		m.removeSessionLocked(existing)
	}

	session := newLegacySession(uin, addr, version, nil)
	session.names = m.names
	session.charset = charset
	m.sessions[uin] = session
	displaced := m.claimAddrLocked(session)
	m.mu.Unlock()

	m.logger.Info("created pending legacy session",
		"uin", uin,
		"addr", addr.String(),
		"version", version,
		"session_id", session.SessionID,
	)
	m.notifyDisplaced(displaced)

	return session, nil
}

// AttachOSCARSession attaches an AuthService-created OSCAR instance to a pending legacy session.
func (m *LegacySessionManager) AttachOSCARSession(uin uint32, addr *net.UDPAddr, instance *state.SessionInstance) (*LegacySession, error) {
	if instance == nil {
		return nil, fmt.Errorf("missing OSCAR session instance for UIN %d", uin)
	}

	m.mu.Lock()
	session, ok := m.sessions[uin]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("pending legacy session not found for UIN %d", uin)
	}
	if session.Instance != nil && session.Instance != instance {
		m.mu.Unlock()
		return nil, fmt.Errorf("legacy session for UIN %d already has an OSCAR session", uin)
	}

	m.releaseAddrLocked(session)
	session.Addr = addr
	displaced := m.claimAddrLocked(session)
	session.Instance = instance
	session.setCharset(session.textCharset(nil))
	m.activateSessionLocked(session)
	m.mu.Unlock()

	m.logger.Info("attached OSCAR session to legacy session",
		"uin", uin,
		"addr", addr.String(),
		"version", session.Version,
		"session_id", session.SessionID,
	)
	m.notifyDisplaced(displaced)

	return session, nil
}

// claimAddrLocked points the session's address at it. A different session
// that held the address is removed and returned so the caller can notify its
// contacts after releasing the lock.
func (m *LegacySessionManager) claimAddrLocked(session *LegacySession) *LegacySession {
	key := session.Addr.String()
	prev := m.addrIndex[key]
	m.addrIndex[key] = session
	if prev == nil || prev == session {
		return nil
	}
	m.removeSessionLocked(prev)
	return prev
}

// releaseAddrLocked removes the session's address entry if it still points to
// the session.
func (m *LegacySessionManager) releaseAddrLocked(session *LegacySession) {
	if session.Addr == nil {
		return
	}
	key := session.Addr.String()
	if m.addrIndex[key] == session {
		delete(m.addrIndex, key)
	}
}

// notifyDisplaced reports a session removed by claimAddrLocked as offline.
func (m *LegacySessionManager) notifyDisplaced(displaced *LegacySession) {
	if displaced == nil {
		return
	}
	m.logger.Info("removed legacy session replaced by a login from its address",
		"uin", displaced.UIN,
		"addr", displaced.Addr.String(),
	)
	if (displaced.Instance != nil || displaced.IsListHost()) && m.onSessionExpired != nil {
		m.onSessionExpired(displaced)
	}
}

func newLegacySession(uin uint32, addr *net.UDPAddr, version uint16, instance *state.SessionInstance) *LegacySession {
	return &LegacySession{
		UIN:          uin,
		Addr:         addr,
		Version:      version,
		SeqNumServer: 0, // V2 spec: server starts counting at 0
		Status:       ICQLegacyStatusOnline,
		LastActivity: time.Now(),
		Instance:     instance,
		done:         make(chan struct{}),
	}
}

func (m *LegacySessionManager) activateSessionLocked(session *LegacySession) {
	session.Instance.SetSignonComplete()

	// Start the OSCAR message pump for this session. This goroutine drains
	// SNAC messages (BuddyArrived/BuddyDeparted) that the OSCAR buddy system
	// sends to this session's unified SessionInstance, and converts them into
	// legacy protocol packets. Without this, OSCAR->legacy status notifications
	// would be silently dropped.
	if m.bridge != nil {
		m.bridge.StartOSCARMessagePump(session)
	}
}

// GetSession retrieves a session by UIN
func (m *LegacySessionManager) GetSession(uin uint32) *LegacySession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[uin]
}

// directPeer returns the session of a user that a client of the given version
// may connect to, or nil when there is none. Direct connections must be allowed
// for the versions of both clients, and the login of the user must have
// reported a version of the peer protocol. Groupware clients have a peer
// protocol of their own and are never returned.
func (m *LegacySessionManager) directPeer(uin uint32, version uint16) *LegacySession {
	peer := m.reachablePeer(uin, version)
	if peer == nil || peer.Groupware {
		return nil
	}
	return peer
}

// groupwarePeer is directPeer for connections between two Groupware clients.
func (m *LegacySessionManager) groupwarePeer(uin uint32) *LegacySession {
	peer := m.reachablePeer(uin, ICQLegacyVersionV3)
	if peer == nil || !peer.Groupware {
		return nil
	}
	return peer
}

// reachablePeer returns the session of a user that accepts peer connections and
// whose version may connect to the given version.
func (m *LegacySessionManager) reachablePeer(uin uint32, version uint16) *LegacySession {
	peer := m.GetSession(uin)
	if peer == nil || peer.Addr == nil {
		return nil
	}
	if m.relay != nil && !peer.Groupware {
		if user, _, ok := m.relay.user(uin); !ok || m.relay.open(peerPortMain, uin, 0, user.port) == 0 {
			return nil
		}
		return peer
	}
	if !m.config.DirectConnectionEnabled(int(version)) || !m.config.DirectConnectionEnabled(int(peer.Version)) {
		return nil
	}
	peer.mu.RLock()
	defer peer.mu.RUnlock()
	if peer.DCVersion == 0 {
		return nil
	}
	return peer
}

// SetPeerRelay sets the relay that carries the connections between clients.
func (m *LegacySessionManager) SetPeerRelay(relay *PeerRelay) {
	m.relay = relay
}

// peerEndpoint is the address at which other clients reach a user.
type peerEndpoint struct {
	ip      net.IP
	port    uint32
	localIP uint32
	mode    uint8
}

// endpointOf returns the address of a client, or that of the relay when there is
// one.
func (m *LegacySessionManager) endpointOf(peer *LegacySession) peerEndpoint {
	peer.mu.RLock()
	endpoint := peerEndpoint{ip: peer.Addr.IP, port: peer.TCPPort, localIP: peer.InternalIP, mode: peer.DCType}
	peer.mu.RUnlock()
	if m.relay == nil || peer.Groupware {
		return endpoint
	}
	ip := m.relay.address.As4()
	return peerEndpoint{
		ip: ip[:], localIP: binary.LittleEndian.Uint32(ip[:]), mode: peerDirectMode,
		port: uint32(m.relay.open(peerPortMain, peer.UIN, 0, uint16(endpoint.port))),
	}
}

// relayedRequest returns the request of a client to be connected to by another
// one, with the ports of the relay when there is one.
func (m *LegacySessionManager) relayedRequest(target *LegacySession, request PeerRequest) PeerRequest {
	from := m.GetSession(request.FromUIN)
	if m.relay == nil || from == nil || from.Groupware || from.Addr == nil {
		return request
	}
	endpoint := m.endpointOf(from)
	request.IP, request.Mode = endpoint.localIP, endpoint.mode
	from.mu.RLock()
	// Version 7 names the main connection by its port, older versions by 0.
	named := request.Version >= 7 && request.OwnPort == from.TCPPort
	from.mu.RUnlock()
	if request.OwnPort == 0 || named {
		request.Port = endpoint.port
		if named {
			target.mu.RLock()
			request.TargetPort = target.TCPPort
			target.mu.RUnlock()
		}
		m.relay.invite(target.UIN, request.FromUIN)
		return request
	}
	request.Port, request.TargetPort = m.relay.sessionRequest(target.UIN, request)
	return request
}

// hasSessionAt reports whether a user has logged in from an address.
func (m *LegacySessionManager) hasSessionAt(address netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, session := range m.sessions {
		if known, ok := sessionAddress(session); ok && known == address {
			return true
		}
	}
	return false
}

// GetSessionByAddr retrieves a session by UDP address
func (m *LegacySessionManager) GetSessionByAddr(addr *net.UDPAddr) *LegacySession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.addrIndex[addr.String()]
}

// RemoveSession removes a session by UIN
func (m *LegacySessionManager) RemoveSession(uin uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if session, ok := m.sessions[uin]; ok {
		m.removeSessionLocked(session)
	}
}

// Kick ends the session of a user because of a newer login or an operator, and
// tells the client and the contacts of the user.
func (m *LegacySessionManager) Kick(uin uint32) {
	session := m.GetSession(uin)
	if session == nil {
		return
	}
	m.expire([]*LegacySession{session})

	m.mu.Lock()
	now := time.Now()
	for id, d := range m.displaced {
		if now.Sub(d.since) > displacedLifetime {
			delete(m.displaced, id)
		}
	}
	if m.displaced == nil {
		m.displaced = make(map[clientID]*displacement)
	}
	m.displaced[clientID{uin, session.GetInternalIP(), session.GetTCPPort()}] = &displacement{since: now}
	m.mu.Unlock()

	if m.onKicked != nil {
		m.onKicked(session)
	}
}

// refusesReturn reports whether a login is the automatic return of a client that
// a newer login has replaced. Without a refusal two clients of one user would
// replace each other without end.
func (m *LegacySessionManager) refusesReturn(uin uint32, localIP uint32, port uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.sessions[uin]
	if current == nil || (current.GetInternalIP() == localIP && current.GetTCPPort() == port) {
		return false
	}
	d := m.displaced[clientID{uin, localIP, port}]
	if d == nil || time.Since(d.since) > displacedLifetime || d.refusals >= maxDisplacedRefusals {
		return false
	}
	d.refusals++
	return true
}

// removeSessionLocked removes a session (must be called with lock held)
func (m *LegacySessionManager) removeSessionLocked(session *LegacySession) {
	// Remove from unified session manager
	if session.Instance != nil {
		m.sessionMgr.RemoveSession(session.Instance.Session())
	}

	registry := m.registryOf(session)
	if session.done != nil && registry[session.UIN] == session {
		close(session.done)
	}

	// Remove from indexes, leaving entries that point to a newer session
	if registry[session.UIN] == session {
		delete(registry, session.UIN)
	}
	m.releaseAddrLocked(session)

	if messages := session.takeUndelivered(); len(messages) > 0 && m.onUndelivered != nil {
		go m.onUndelivered(messages)
	}

	m.logger.Info("removed legacy session",
		"uin", session.UIN,
	)
}

// CleanupExpired removes sessions that have timed out
func (m *LegacySessionManager) CleanupExpired() int {
	m.mu.Lock()

	timeout := m.config.SessionTimeout
	now := time.Now()

	// Collect expired sessions while holding the lock
	var expired []*LegacySession
	for _, session := range m.sessions {
		limit := timeout
		if session.v5Client().family == v5FamilyPalm {
			limit = max(limit, v5PalmIdleTimeout)
		}
		if now.Sub(session.GetLastActivity()) > limit {
			expired = append(expired, session)
		}
	}
	for _, host := range m.listHosts {
		if now.Sub(host.GetLastActivity()) > timeout {
			expired = append(expired, host)
		}
	}
	m.mu.Unlock()

	return m.expire(expired)
}

// expire reports the sessions as offline and removes them. It returns the
// number of sessions removed.
func (m *LegacySessionManager) expire(expired []*LegacySession) int {
	// Notify contacts outside the lock to avoid deadlock
	for _, session := range expired {
		m.logger.Info("ending legacy session",
			"uin", session.UIN,
			"last_activity", session.GetLastActivity(),
		)
		if (session.Instance != nil || session.IsListHost()) && m.onSessionExpired != nil {
			m.onSessionExpired(session)
		}
	}

	// Re-acquire lock and remove the sessions
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for _, session := range expired {
		if m.registryOf(session)[session.UIN] == session {
			m.removeSessionLocked(session)
			removed++
		}
	}

	return removed
}

// GetAllSessions returns all active sessions, also those of ActiveLists.
func (m *LegacySessionManager) GetAllSessions() []*LegacySession {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sessions := make([]*LegacySession, 0, len(m.sessions)+len(m.listHosts))
	for _, session := range m.sessions {
		sessions = append(sessions, session)
	}
	for _, host := range m.listHosts {
		sessions = append(sessions, host)
	}
	return sessions
}

// isVisibleTo checks if a session is visible to a specific UIN
func (m *LegacySessionManager) isVisibleTo(session *LegacySession, viewerUIN uint32) bool {
	if session.isPresenceHeld() {
		return false
	}
	status := session.GetStatus()

	// If invisible, only visible to those on visible list
	if status&ICQLegacyStatusInvisible != 0 {
		return session.IsOnVisibleList(viewerUIN)
	}

	// If on invisible list, not visible
	if session.IsOnInvisibleList(viewerUIN) {
		return false
	}

	return true
}

// VisibleWatchers returns the sessions of the users who have this user in their
// contact list and may see the status of this user.
func (m *LegacySessionManager) VisibleWatchers(session *LegacySession) []*LegacySession {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var watchers []*LegacySession
	for uin, watcher := range m.sessions {
		if session.IsListHost() && !watcher.v5Client().family.hasActiveLists() {
			continue
		}
		if uin != session.UIN && watcher.IsContact(session.UIN) && m.isVisibleTo(session, uin) {
			watchers = append(watchers, watcher)
		}
	}
	return watchers
}

// NotifyContactsOfStatus notifies contacts of a status change
func (m *LegacySessionManager) NotifyContactsOfStatus(session *LegacySession) []uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Find all sessions that have this user in their contact list
	notified := make([]uint32, 0)

	for uin, otherSession := range m.sessions {
		if uin == session.UIN {
			continue
		}

		if otherSession.IsContact(session.UIN) {
			// Check visibility
			if m.isVisibleTo(session, uin) {
				notified = append(notified, uin)
			}
		}
	}

	return notified
}

// Count returns the number of active sessions
func (m *LegacySessionManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

// StartCleanupRoutine starts a goroutine that periodically cleans up expired sessions
func (m *LegacySessionManager) StartCleanupRoutine(interval time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			removed := m.CleanupExpired()
			if removed > 0 {
				m.logger.Info("session cleanup completed",
					"removed", removed,
					"remaining", m.Count(),
				)
			}
		case <-stop:
			return
		}
	}
}
