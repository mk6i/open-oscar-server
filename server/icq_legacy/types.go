package icq_legacy

import (
	"context"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// truncateField truncates a string field to maxLen if it exceeds the limit,
// logging a warning when truncation occurs. This prevents oversized data from
// crashing old ICQ clients that have fixed-size buffers.
func truncateField(value string, maxLen int, logger *slog.Logger, fieldName string, uin uint32) string {
	if len(value) <= maxLen {
		return value
	}
	logger.Warn("truncating oversized field for legacy client",
		"uin", uin,
		"field", fieldName,
		"max", maxLen,
		"got", len(value),
	)
	return value[:maxLen]
}

// LegacySession represents a connected legacy ICQ client session.
// It holds all state for a single UDP-based ICQ connection, including
// protocol version, sequence numbers, contact/visibility lists, and
// direct connection info for peer-to-peer messaging.
type LegacySession struct {
	// UIN is the user's ICQ identification number.
	UIN uint32

	// Addr is the UDP address of the connected client.
	Addr *net.UDPAddr

	// Version is the ICQ protocol version (2, 3, 4, or 5).
	Version uint16

	// SessionID is the session identifier that a V5 client has chosen. All
	// packets of the connection carry it.
	SessionID uint32

	// SeqNumClient is the last received sequence number from the client.
	SeqNumClient uint16

	// SeqNumServer is the next sequence number to send to the client.
	SeqNumServer uint16

	// Status is the user's current online status (online, away, DND, etc.).
	Status uint32

	// LastActivity is the timestamp of the last received packet from this session.
	LastActivity time.Time

	// ContactList is the user's buddy list (UINs of contacts).
	ContactList []uint32

	// VisibleList contains UINs that can see this user when invisible.
	VisibleList []uint32

	// InvisibleList contains UINs that cannot see this user's online status.
	InvisibleList []uint32

	// Password is stored for session validation during the connection lifetime.
	Password string

	// Direct connection info (for peer-to-peer messaging)

	// TCPPort is the client's TCP listening port for direct connections.
	TCPPort uint32

	// InternalIP is the client's internal/LAN IP address for direct connections.
	InternalIP uint32

	// DCVersion is the client's direct connection protocol version.
	DCVersion uint16

	// DCSubversion is the minor version of the direct connection protocol.
	DCSubversion uint16

	// ClientBuild is the build number of a V2 client, with the client type in
	// the high word.
	ClientBuild uint32

	// surveyFlags holds the login flags with the answers to the usage survey.
	surveyFlags uint32

	// randomChat says whether other users may find this user for a random chat.
	randomChat randomChat

	// DCType is the direct connection type (normal, SOCKS, etc.).
	DCType uint8

	// Groupware marks a V3 session of the ICQ Groupware client, whose packets
	// differ from those of the other V3 clients.
	Groupware bool

	// v5 is what the login of a V5 client says about the program.
	v5 v5Client

	// charset is the code page of the client, or nil for the server default.
	charset encoding.Encoding

	// Instance links this legacy session to the unified OSCAR session manager.
	Instance *state.SessionInstance

	// knownOnline tracks contacts that have been reported as online via
	// SendUserOnline. Subsequent BuddyArrived for the same contact use
	// SendStatusChange instead, which sends the correct V5 packet type.
	knownOnline map[uint32]bool

	// presenceHeld hides the user from everybody until the client has sent the
	// lists that decide who may see this user.
	presenceHeld bool

	// awaitsInvisibleList keeps the presence held until the invisible list of
	// the client has arrived.
	awaitsInvisibleList bool

	names *ScreenNames // of the users on the lists

	// listedViewers holds the users on the lists that the OSCAR session has.
	listedViewers []uint32

	// offlineRequested is set once the client has asked for its stored messages.
	offlineRequested bool

	// pending holds sent packets by sequence number until they are acknowledged.
	pending map[uint16]*pendingPacket

	// sentMessages holds the messages whose packets may still be pending.
	sentMessages []sentMessage

	// done is closed when the session is removed.
	done chan struct{}

	// seen and seenOrder hold the recent client sequence numbers.
	seen      map[uint16]struct{}
	seenOrder []uint16

	mu sync.RWMutex
}

// UpdateActivity updates the last activity timestamp
func (s *LegacySession) UpdateActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastActivity = time.Now()
}

// GetLastActivity returns the last activity timestamp
func (s *LegacySession) GetLastActivity() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.LastActivity
}

// NextServerSeqNum returns and increments the server sequence number
func (s *LegacySession) NextServerSeqNum() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq := s.SeqNumServer
	s.SeqNumServer++
	return seq
}

// takeServerSeqNums takes several consecutive sequence numbers and returns the
// first one.
func (s *LegacySession) takeServerSeqNums(count int) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := s.SeqNumServer
	s.SeqNumServer += uint16(count)
	return first
}

// SetStatus updates the session status
func (s *LegacySession) SetStatus(status uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Status = status
}

// GetStatus returns the current status
func (s *LegacySession) GetStatus() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Status
}

// SetContactList updates the contact list
func (s *LegacySession) SetContactList(contacts []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ContactList = make([]uint32, len(contacts))
	copy(s.ContactList, contacts)
}

// AddContacts adds the UINs that are not yet in the contact list.
func (s *LegacySession) AddContacts(contacts []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, uin := range contacts {
		if !slices.Contains(s.ContactList, uin) {
			s.ContactList = append(s.ContactList, uin)
		}
	}
}

// RemoveContacts removes the UINs from the contact list.
func (s *LegacySession) RemoveContacts(contacts []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ContactList = slices.DeleteFunc(s.ContactList, func(uin uint32) bool {
		return slices.Contains(contacts, uin)
	})
}

// GetContactList returns a copy of the contact list
func (s *LegacySession) GetContactList() []uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	contacts := make([]uint32, len(s.ContactList))
	copy(contacts, s.ContactList)
	return contacts
}

// SetVisibleList updates the visible list with a copy of the provided UINs.
// Users on the visible list can see this session's online status even when invisible.
func (s *LegacySession) SetVisibleList(visible []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.VisibleList = make([]uint32, len(visible))
	copy(s.VisibleList, visible)
}

// SetInvisibleList updates the invisible list with a copy of the provided UINs.
// Users on the invisible list cannot see this session's online status.
func (s *LegacySession) SetInvisibleList(invisible []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.InvisibleList = make([]uint32, len(invisible))
	copy(s.InvisibleList, invisible)
}

// IsOnVisibleList checks if a UIN is on the visible list
func (s *LegacySession) IsOnVisibleList(uin uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Contains(s.VisibleList, uin)
}

// IsOnInvisibleList checks if a UIN is on the invisible list
func (s *LegacySession) IsOnInvisibleList(uin uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Contains(s.InvisibleList, uin)
}

// IsContact checks if a UIN is in the contact list
func (s *LegacySession) IsContact(uin uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Contains(s.ContactList, uin)
}

// MarkContactOnline marks a contact as known-online. Returns true if the
// contact was already known online (i.e. this is a status change, not an
// initial arrival).
func (s *LegacySession) MarkContactOnline(uin uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.knownOnline == nil {
		s.knownOnline = make(map[uint32]bool)
	}
	wasOnline := s.knownOnline[uin]
	s.knownOnline[uin] = true
	return wasOnline
}

// MarkContactOffline removes a contact from the known-online set. It reports
// whether the contact was in the set.
func (s *LegacySession) MarkContactOffline(uin uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	wasOnline := s.knownOnline[uin]
	delete(s.knownOnline, uin)
	return wasOnline
}

// takeOfflineRequest records that the stored messages are being sent. It returns
// false when this was already recorded.
func (s *LegacySession) takeOfflineRequest() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := !s.offlineRequested
	s.offlineRequested = true
	return first
}

// changePrivacyList adds a user to the invisible or the visible list or removes
// one.
func (s *LegacySession) changePrivacyList(uin uint32, invisible bool, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := &s.VisibleList
	if invisible {
		list = &s.InvisibleList
	}
	*list = slices.DeleteFunc(*list, func(u uint32) bool { return u == uin })
	if add {
		*list = append(*list, uin)
	}
}

// applyVisibilityLists copies the visible and the invisible list to the OSCAR
// session. It returns the users who see this user from now on or no longer. While
// the presence is held, the visible list is left out, so that nobody sees the user.
func (s *LegacySession) applyVisibilityLists() []state.IdentScreenName {
	s.mu.Lock()
	defer s.mu.Unlock()
	oscarSession := s.Instance.Session()

	var visible []uint32
	if !s.presenceHeld {
		visible = s.VisibleList
	}
	listed := slices.Concat(visible, s.InvisibleList)
	viewers := slices.Concat(s.listedViewers, listed)
	slices.Sort(viewers)
	viewers = slices.Compact(viewers)
	s.listedViewers = listed

	before := make([]bool, len(viewers))
	for i, uin := range viewers {
		before[i] = oscarSession.VisibleTo(s.names.nameOf(uin))
	}
	oscarSession.SetVisibilityLists(s.names.namesOf(visible), s.names.namesOf(s.InvisibleList))

	var changed []state.IdentScreenName
	for i, uin := range viewers {
		if viewer := s.names.nameOf(uin); oscarSession.VisibleTo(viewer) != before[i] {
			changed = append(changed, viewer)
		}
	}
	return changed
}

// usersOnBothLists returns the users on the visible and on the invisible list.
func (s *LegacySession) usersOnBothLists() []state.IdentScreenName {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var both []state.IdentScreenName
	for _, uin := range s.VisibleList {
		if slices.Contains(s.InvisibleList, uin) {
			both = append(both, s.names.nameOf(uin))
		}
	}
	return both
}

// isPresenceHeld reports whether the user is hidden until the client has sent
// its lists.
func (s *LegacySession) isPresenceHeld() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.presenceHeld
}

// GetExternalIP returns the external IP as uint32 (from UDP address)
func (s *LegacySession) GetExternalIP() uint32 {
	if s.Addr == nil || s.Addr.IP == nil {
		return 0
	}
	ip := s.Addr.IP.To4()
	if ip == nil {
		return 0
	}
	// ICQ stores IP in little-endian format
	return uint32(ip[0]) | uint32(ip[1])<<8 | uint32(ip[2])<<16 | uint32(ip[3])<<24
}

// GetTCPPort returns the TCP port for direct connections
func (s *LegacySession) GetTCPPort() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.TCPPort
}

// GetInternalIP returns the internal IP for direct connections
func (s *LegacySession) GetInternalIP() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.InternalIP
}

// GetDCVersion returns the direct connection protocol version
func (s *LegacySession) GetDCVersion() uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.DCVersion
}

// PeerRequest asks a client to open a peer connection to another client.
type PeerRequest struct {
	FromUIN    uint32 // user who wants the connection
	IP         uint32 // address to connect to, in network byte order when written little-endian
	Port       uint32
	Mode       uint8  // connection mode of the requester
	TargetPort uint32 // port of the asked client that the request is about, 0 when not known
	OwnPort    uint32 // port by which the requester recognizes the connection, 0 when not known
	Version    uint16 // peer protocol version of the requester
	Extra      []byte // further fields between two 2000a clients
}

// SetDirectConnectionInfo sets the direct connection parameters
func (s *LegacySession) SetDirectConnectionInfo(tcpPort, internalIP uint32, dcVersion uint16, dcType uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TCPPort = tcpPort
	s.InternalIP = internalIP
	s.DCVersion = dcVersion
	s.DCType = dcType
}

// UserManager provides user lookup and management for legacy ICQ operations.
type UserManager interface {
	User(ctx context.Context, screenName state.IdentScreenName) (*state.User, error)
}

// AccountManager provides password management for legacy ICQ operations.
type AccountManager interface {
	SetUserPassword(ctx context.Context, screenName state.IdentScreenName, newPassword string) error
	UpdateSuspendedStatus(ctx context.Context, suspendedStatus uint16, screenName state.IdentScreenName) error
}

// ContactPreAuthorizer stores the permission to add a user as a contact.
type ContactPreAuthorizer interface {
	RecordPreAuth(ctx context.Context, owner, requester state.IdentScreenName) error
}

// CatalogRetriever provides the lists that clients load from the server.
type CatalogRetriever interface {
	ICQCatalogEntries(ctx context.Context, catalog state.ICQCatalog) ([]state.ICQCatalogEntry, error)
}

// DepartmentStore stores the departments of the organization that runs the server.
type DepartmentStore interface {
	ICQDepartments(ctx context.Context) (state.ICQDepartmentList, error)
	// SetICQDepartment sets the code of the department of a user, 0 for none, and
	// the number of the pager at work.
	SetICQDepartment(ctx context.Context, name state.IdentScreenName, code uint32, pager string) error
}

// BroadcastStore stores the broadcasts of Groupware clients.
type BroadcastStore interface {
	// ICQBroadcastsAfter returns the oldest broadcasts after a time that a user
	// gets, at most limit.
	ICQBroadcastsAfter(ctx context.Context, uin uint32, after time.Time, limit int) ([]state.ICQBroadcast, error)
	// ICQDepartmentMembers returns the UINs of the members of a department.
	ICQDepartmentMembers(ctx context.Context, code uint32) ([]uint32, error)
	// SaveICQBroadcast stores a broadcast and returns it with its time.
	SaveICQBroadcast(ctx context.Context, broadcast state.ICQBroadcast) (state.ICQBroadcast, error)
}

// RegistrationRequestStore stores the requests for an account that Groupware
// clients send to the administrator.
type RegistrationRequestStore interface {
	SaveICQRegistrationRequest(ctx context.Context, request state.ICQRegistrationRequest) error
}

// SignupWatchStore stores the requests of users about people who are not
// registered yet.
type SignupWatchStore interface {
	// EndICQSignupWatch removes the parts of a request that are set in done.
	EndICQSignupWatch(ctx context.Context, done state.ICQSignupWatch) error
	// ICQSignupMatches returns the requests whose address a user has published
	// and that were made by uin or are about uin.
	ICQSignupMatches(ctx context.Context, uin uint32) ([]state.ICQSignupWatch, error)
	SaveICQSignupWatch(ctx context.Context, watch state.ICQSignupWatch, now time.Time) error
}

// ActiveListStore stores the directory entries of ActiveLists.
type ActiveListStore interface {
	CheckICQActiveListPassword(ctx context.Context, uin uint32, password string) (bool, error)
	CreateICQActiveList(ctx context.Context, uin, owner uint32, password, registration string, now time.Time) error
	DeleteICQActiveList(ctx context.Context, uin uint32) error
	// ICQActiveList returns state.ErrNoICQActiveList when there is no such list.
	ICQActiveList(ctx context.Context, uin uint32) (state.ICQActiveList, error)
	ICQActiveListByRegistration(ctx context.Context, registration string) (uint32, error)
	ICQActiveListRegistered(ctx context.Context, uin uint32) error
	// IsICQActiveListNumber also reports the numbers of removed lists.
	IsICQActiveListNumber(ctx context.Context, uin uint32) (bool, error)
	SaveICQActiveList(ctx context.Context, list state.ICQActiveList) error
	SearchICQActiveLists(ctx context.Context, search state.ICQActiveListSearch) ([]state.ICQActiveList, error)
	SetICQActiveListPassword(ctx context.Context, uin uint32, password string) error
}

// UsageReportStore stores the usage reports of clients.
type UsageReportStore interface {
	SaveICQUsageReport(ctx context.Context, report state.ICQUsageReport) error
}

// RelationshipFetcher provides the contact list and privacy relation of two users.
type RelationshipFetcher interface {
	Relationship(ctx context.Context, me state.IdentScreenName, them state.IdentScreenName) (state.Relationship, error)
}

// SessionRetriever provides OSCAR session lookup for cross-protocol routing.
type SessionRetriever interface {
	RetrieveSession(screenName state.IdentScreenName) *state.Session
}

// BuddyBroadcaster provides presence broadcast for OSCAR buddy notifications.
type BuddyBroadcaster interface {
	BroadcastBuddyArrived(ctx context.Context, screenName state.IdentScreenName, userInfo wire.TLVUserInfo) error
	BroadcastBuddyDeparted(ctx context.Context, screenName state.IdentScreenName) error
	BroadcastPresence(ctx context.Context, you *state.Session, viewers []state.IdentScreenName) error
}

// OfflineMessageManager provides offline message storage and retrieval.
type OfflineMessageManager interface {
	DeleteMessages(ctx context.Context, recip state.IdentScreenName) error
	// DeleteMessagesUntil deletes the messages sent in or before the second of
	// the given time.
	DeleteMessagesUntil(ctx context.Context, recip state.IdentScreenName, until time.Time) error
	RetrieveMessages(ctx context.Context, recip state.IdentScreenName) ([]state.OfflineMessage, error)
	SaveMessage(ctx context.Context, offlineMessage state.OfflineMessage) (int, error)
}

// ICQUserFinder provides user search capabilities for legacy ICQ operations.
type ICQUserFinder interface {
	FindByUIN(ctx context.Context, UIN uint32) (state.User, error)
	// FindByICQEmail returns the user with a matching published ICQ email address.
	FindByICQEmail(ctx context.Context, email string) (state.User, error)
	FindByICQName(ctx context.Context, firstName, lastName, nickName string) ([]state.User, error)
	FindByICQInterests(ctx context.Context, code uint16, keywords []string) ([]state.User, error)
	FindByICQKeyword(ctx context.Context, keyword string) ([]state.User, error)
	// SearchICQDirectory returns up to limit users for whom all criteria of at
	// least one alternative hold.
	SearchICQDirectory(ctx context.Context, alternatives [][]state.ICQDirectoryCriterion, limit int) ([]state.User, error)
}

// ICQUserUpdater provides profile update capabilities for legacy ICQ operations.
type ICQUserUpdater interface {
	// ClearICQPasswordChange notes that a user has changed the password.
	ClearICQPasswordChange(ctx context.Context, name state.IdentScreenName) error
	SetBasicInfo(ctx context.Context, name state.IdentScreenName, data state.ICQBasicInfo) error
	// SetICQOtherEmails sets the second and the old email address of a user.
	SetICQOtherEmails(ctx context.Context, name state.IdentScreenName, second, old string) error
	SetWorkInfo(ctx context.Context, name state.IdentScreenName, data state.ICQWorkInfo) error
	SetMoreInfo(ctx context.Context, name state.IdentScreenName, data state.ICQMoreInfo) error
	SetInterests(ctx context.Context, name state.IdentScreenName, data state.ICQInterests) error
	SetAffiliations(ctx context.Context, name state.IdentScreenName, data state.ICQAffiliations) error
	SetUserNotes(ctx context.Context, name state.IdentScreenName, data state.ICQUserNotes) error
	SetPermissions(ctx context.Context, name state.IdentScreenName, data state.ICQPermissions) error
	SetHomepageCategory(ctx context.Context, name state.IdentScreenName, data state.ICQHomepageCategory) error
	SetICQInfo(ctx context.Context, name state.IdentScreenName, info state.ICQInfo) error
}

// BuddyListRegistry provides buddy list registration for cross-protocol
// presence visibility. Legacy sessions must register their buddy list so that
// OSCAR's BroadcastVisibility/AllRelationships can discover them.
type BuddyListRegistry interface {
	RegisterBuddyList(ctx context.Context, user state.IdentScreenName) error
	UnregisterBuddyList(ctx context.Context, user state.IdentScreenName) error
}

// BuddyService provides client-side buddy list management through the OSCAR
// Buddy food group path used by OSCAR and TOC clients.
type BuddyService interface {
	AddBuddies(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x03_0x04_BuddyAddBuddies) (*wire.SNACMessage, error)
}

// LegacyMessageSender is the interface for sending messages to legacy ICQ clients.
// It provides methods for delivering messages and status notifications to
// connected legacy sessions.
type LegacyMessageSender interface {
	// SendUserOnline sends a user online notification to a legacy client.
	SendUserOnline(uin uint32, targetUIN uint32, status uint32, ip net.IP, port uint16) error

	// SendUserOffline sends a user offline notification to a legacy client.
	SendUserOffline(uin uint32, targetUIN uint32) error
}

// ICBMService is the interface for sending SNAC messages to the OSCAR ICBM service.
type ICBMService interface {
	ChannelMsgToHost(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error)
}
