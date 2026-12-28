package icq_legacy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// ProtocolDispatcher routes packets to the appropriate version handler
type ProtocolDispatcher struct {
	v1Handler        *V1Handler
	v2Handler        *V2Handler
	v3Handler        *V3Handler
	groupwareHandler *GroupwareHandler
	v4Handler        *V4Handler
	v5Handler        *V5Handler
	config           config.ICQLegacyConfig
	logger           *slog.Logger
}

// NewProtocolDispatcher creates a new protocol dispatcher
func NewProtocolDispatcher(
	v1Handler *V1Handler,
	v2Handler *V2Handler,
	v3Handler *V3Handler,
	groupwareHandler *GroupwareHandler,
	v4Handler *V4Handler,
	v5Handler *V5Handler,
	cfg config.ICQLegacyConfig,
	logger *slog.Logger,
) *ProtocolDispatcher {
	return &ProtocolDispatcher{
		v1Handler:        v1Handler,
		v2Handler:        v2Handler,
		v3Handler:        v3Handler,
		groupwareHandler: groupwareHandler,
		v4Handler:        v4Handler,
		v5Handler:        v5Handler,
		config:           cfg,
		logger:           logger,
	}
}

// Dispatch routes a packet to the appropriate handler based on protocol version
func (d *ProtocolDispatcher) Dispatch(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	version, err := DetectProtocolVersion(packet)
	if err != nil {
		return fmt.Errorf("detecting protocol version: %w", err)
	}

	// Check if version is supported
	if !d.config.SupportsVersion(int(version)) {
		return fmt.Errorf("unsupported protocol version: %d", version)
	}

	d.logger.Debug("dispatching packet",
		"version", version,
		"addr", addr.String(),
		"size", len(packet),
	)

	switch version {
	case ICQLegacyVersionV1:
		return d.v1Handler.Handle(session, addr, packet)
	case ICQLegacyVersionV2:
		return d.v2Handler.Handle(session, addr, packet)
	case ICQLegacyVersionV3:
		if isGroupwarePacket(session, packet) {
			return d.groupwareHandler.Handle(session, addr, packet)
		}
		return d.v3Handler.Handle(session, addr, packet)
	case ICQLegacyVersionV4:
		return d.v4Handler.Handle(session, addr, packet)
	case ICQLegacyVersionV5:
		return d.v5Handler.Handle(session, addr, packet)
	default:
		return fmt.Errorf("unknown protocol version: %d", version)
	}
}

// isGroupwarePacket reports whether a V3 packet comes from the ICQ Groupware
// client. That client sends no valid checkcode, all other V3 clients do. The
// session decides for a client that is logged in.
func isGroupwarePacket(session *LegacySession, packet []byte) bool {
	if session != nil && session.Version == ICQLegacyVersionV3 {
		return session.Groupware
	}
	return !validV3Checkcode(packet)
}

// SendUserOnline sends a user online notification to a session
// This is the central dispatcher that routes to the appropriate protocol handler
func (d *ProtocolDispatcher) SendUserOnline(toSession *LegacySession, onlineUIN uint32, status uint32) error {
	if toSession == nil {
		return nil
	}

	d.logger.Debug("dispatching user online notification",
		"to_uin", toSession.UIN,
		"to_version", toSession.Version,
		"online_uin", onlineUIN,
		"status", fmt.Sprintf("0x%08X", status),
	)

	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendUserOnline(toSession, onlineUIN, status)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendUserOnline(toSession, onlineUIN, status)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendUserOnline(toSession, onlineUIN, status)
		}
		return d.v3Handler.sendUserOnline(toSession, onlineUIN, status)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendUserOnline(toSession, onlineUIN, status)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendUserOnline(toSession, onlineUIN, status)
	default:
		return nil
	}
}

// SendOnlineMessage sends an online message to a session
// This is the central dispatcher that routes to the appropriate protocol handler
func (d *ProtocolDispatcher) SendOnlineMessage(toSession *LegacySession, fromUIN uint32, msgType uint16, message string) error {
	if toSession == nil {
		return nil
	}

	d.logger.Debug("dispatching online message",
		"to_uin", toSession.UIN,
		"to_version", toSession.Version,
		"from_uin", fromUIN,
		"msg_type", fmt.Sprintf("0x%04X", msgType),
	)

	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendOnlineMessage(toSession, fromUIN, msgType, message)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendOnlineMessage(toSession, fromUIN, msgType, message)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendOnlineMessage(toSession, fromUIN, msgType, message)
		}
		return d.v3Handler.sendOnlineMessage(toSession, fromUIN, msgType, message)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendOnlineMessage(toSession, fromUIN, msgType, message)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendOnlineMessage(toSession, fromUIN, msgType, message)
	default:
		return nil
	}
}

// SendUserOffline sends a user offline notification to a session
// This is the central dispatcher that routes to the appropriate protocol handler
func (d *ProtocolDispatcher) SendUserOffline(toSession *LegacySession, offlineUIN uint32) error {
	if toSession == nil {
		return nil
	}

	d.logger.Debug("dispatching user offline notification",
		"to_uin", toSession.UIN,
		"to_version", toSession.Version,
		"offline_uin", offlineUIN,
	)

	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendUserOffline(toSession, offlineUIN)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendUserOffline(toSession, offlineUIN)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendUserOffline(toSession, offlineUIN)
		}
		return d.v3Handler.sendUserOffline(toSession, offlineUIN)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendUserOffline(toSession, offlineUIN)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendUserOffline(toSession, offlineUIN)
	default:
		return nil
	}
}

// errNoPeerRequests is returned for a client whose handler has no peer requests.
var errNoPeerRequests = errors.New("peer requests are not supported for this protocol version")

// SendPeerRequest asks a client to open a peer connection to another client.
func (d *ProtocolDispatcher) SendPeerRequest(toSession *LegacySession, request PeerRequest) error {
	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendPeerRequest(toSession, request)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendPeerRequest(toSession, request)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendPeerRequest(toSession, request)
		}
		return d.v3Handler.sendPeerRequest(toSession, request)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendPeerRequest(toSession, request)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendPeerRequest(toSession, request)
	default:
		return errNoPeerRequests
	}
}

// SendPeerRequestFailed tells a client that its peer request to a user failed.
func (d *ProtocolDispatcher) SendPeerRequestFailed(toSession *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error {
	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendPeerRequestFailed(toSession, fromUIN)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendPeerRequestFailed(toSession, fromUIN, ownPort, targetPort)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendPeerRequestFailed(toSession, fromUIN, ownPort, targetPort)
		}
		return d.v3Handler.sendPeerRequestFailed(toSession, fromUIN, ownPort, targetPort)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendPeerRequestFailed(toSession, fromUIN, ownPort, targetPort)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendPeerRequestFailed(toSession, fromUIN, ownPort, targetPort)
	default:
		return errNoPeerRequests
	}
}

// SendKick tells a client that the server has ended its session because of a
// newer login or an operator (0x0028).
func (d *ProtocolDispatcher) SendKick(session *LegacySession) error {
	switch session.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendKick(session)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendKick(session)
	case ICQLegacyVersionV3:
		if session.Groupware {
			return d.groupwareHandler.sendKick(session)
		}
		return d.v3Handler.sendKick(session)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendKick(session)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendKick(session)
	default:
		return nil
	}
}

// sendSessionEnded tells a client that stopped acknowledging packets that it has
// no session any more. A client that still runs then logs in again.
func (d *ProtocolDispatcher) sendSessionEnded(session *LegacySession) {
	var err error
	switch session.Version {
	case ICQLegacyVersionV1:
		err = d.v1Handler.sendNotConnected(session.Addr)
	case ICQLegacyVersionV2:
		err = d.v2Handler.sendNotConnected(session.Addr)
	case ICQLegacyVersionV3:
		if session.Groupware {
			err = d.groupwareHandler.sendKick(session)
		} else {
			err = d.v3Handler.sendNotConnected(session.Addr)
		}
	case ICQLegacyVersionV4:
		err = d.v4Handler.sendNotConnected(session.Addr)
	case ICQLegacyVersionV5:
		err = d.v5Handler.sendSessionEnded(session)
	}
	if err != nil {
		d.logger.Debug("failed to report the end of a session", "uin", session.UIN, "err", err)
	}
}

// SendStatusChange sends a status change notification to a session
// This is the central dispatcher that routes to the appropriate protocol handler
// This is different from SendUserOnline - it's used when a user changes status
// while already online (e.g., from Away to Online, or Online to DND)
func (d *ProtocolDispatcher) SendStatusChange(toSession *LegacySession, changedUIN uint32, newStatus uint32) error {
	if toSession == nil {
		return nil
	}

	d.logger.Debug("dispatching status change notification",
		"to_uin", toSession.UIN,
		"to_version", toSession.Version,
		"changed_uin", changedUIN,
		"new_status", fmt.Sprintf("0x%08X", newStatus),
	)

	switch toSession.Version {
	case ICQLegacyVersionV1:
		return d.v1Handler.sendUserStatus(toSession, changedUIN, newStatus)
	case ICQLegacyVersionV2:
		return d.v2Handler.sendUserStatus(toSession, changedUIN, newStatus)
	case ICQLegacyVersionV3:
		if toSession.Groupware {
			return d.groupwareHandler.sendUserStatus(toSession, changedUIN, newStatus)
		}
		return d.v3Handler.sendUserStatus(toSession, changedUIN, newStatus)
	case ICQLegacyVersionV4:
		return d.v4Handler.sendUserStatus(toSession, changedUIN, newStatus)
	case ICQLegacyVersionV5:
		return d.v5Handler.sendUserStatus(toSession, changedUIN, newStatus)
	default:
		return nil
	}
}

// PacketSender is the interface for sending packets
type PacketSender interface {
	SendPacket(addr *net.UDPAddr, packet []byte) error
	SendToSession(session *LegacySession, packet []byte) error
}

// MessageDispatcher is the interface for cross-protocol message dispatching
// It routes messages to the protocol handler of the target's version
type MessageDispatcher interface {
	// SendUserOnline notifies a session that a user has come online
	SendUserOnline(toSession *LegacySession, onlineUIN uint32, status uint32) error

	// SendUserOffline notifies a session that a user has gone offline
	SendUserOffline(toSession *LegacySession, offlineUIN uint32) error

	// SendStatusChange notifies a session that a user has changed their status
	// This is different from SendUserOnline - it's used when a user changes
	// status while already online (e.g., Away -> Online, Online -> DND)
	SendStatusChange(toSession *LegacySession, changedUIN uint32, newStatus uint32) error

	// SendOnlineMessage sends an instant message to a session
	SendOnlineMessage(toSession *LegacySession, fromUIN uint32, msgType uint16, message string) error

	// SendPeerRequest asks a client to open a peer connection to another client.
	SendPeerRequest(toSession *LegacySession, request PeerRequest) error

	// SendPeerRequestFailed tells a client that its peer request to a user
	// failed. The ports are those of the request.
	SendPeerRequestFailed(toSession *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error
}

// BaseHandler holds what the version handlers depend on and the actions that
// build no packets of their own.
type BaseHandler struct {
	sessions   *LegacySessionManager
	service    LegacyService
	sender     PacketSender
	dispatcher MessageDispatcher
	logger     *slog.Logger
}

// SetSender sets the packet sender, which is created after the handlers.
func (h *BaseHandler) SetSender(sender PacketSender) {
	h.sender = sender
}

// SetDispatcher sets the dispatcher that sends packets to users of any version.
func (h *BaseHandler) SetDispatcher(dispatcher MessageDispatcher) {
	h.dispatcher = dispatcher
}

// routeMessage sends a message to a user of any client or stores it.
// Requests that need a connection between the two clients are dropped, and so are
// unknown types above 255, because the type of an ICQ message in OSCAR has 8 bits.
func (h *BaseHandler) routeMessage(session *LegacySession, toUIN uint32, msgType uint16, text string) {
	if plainType := msgType &^ multiRecipientFlag; peerOnlyMessage(plainType) || plainType > math.MaxUint8 {
		h.logger.Debug("dropping message of a type that is not relayed", "from", session.UIN, "to", toUIN, "type", msgType)
		return
	}
	err := h.service.ProcessMessage(context.Background(), session, MessageRequest{
		FromUIN: session.UIN,
		ToUIN:   toUIN,
		MsgType: msgType,
		Message: text,
	})
	if err != nil {
		h.logger.Error("failed to process message", "from", session.UIN, "to", toUIN, "err", err)
	}
}

// announceLogin reports a user who logged in to the users who have this user in
// their contact list.
func (h *BaseHandler) announceLogin(session *LegacySession) {
	if err := h.service.NotifyUserOnline(context.Background(), session.UIN, session.GetStatus()); err != nil {
		h.logger.Error("failed to announce user", "uin", session.UIN, "err", err)
	}
	for _, watcher := range h.sessions.VisibleWatchers(session) {
		if err := h.dispatcher.SendUserOnline(watcher, session.UIN, session.GetStatus()); err != nil {
			h.logger.Debug("failed to report user online", "uin", session.UIN, "to", watcher.UIN, "err", err)
		}
	}
}

// holdPresence hides a user who logged in until the client has sent the lists
// that decide who may see this user.
func (h *BaseHandler) holdPresence(session *LegacySession, awaitsInvisibleList bool) {
	session.mu.Lock()
	session.presenceHeld, session.awaitsInvisibleList = true, awaitsInvisibleList
	session.mu.Unlock()
	status := session.GetStatus() | ICQLegacyStatusInvisible
	if err := h.service.NotifyUserOnline(context.Background(), session.UIN, status); err != nil {
		h.logger.Error("failed to register user", "uin", session.UIN, "err", err)
	}
}

// invisibleListArrived ends the wait of a held presence for the invisible list.
func (h *BaseHandler) invisibleListArrived(session *LegacySession) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.awaitsInvisibleList = false
}

// releasePresence announces a user whose presence was held. It does nothing for
// other users and while the client has yet to send its invisible list.
func (h *BaseHandler) releasePresence(session *LegacySession) {
	session.mu.Lock()
	held := session.presenceHeld && !session.awaitsInvisibleList
	if held {
		session.presenceHeld = false
	}
	session.mu.Unlock()
	if held {
		h.announceLogin(session)
	}
}

// changeVisibility changes the visible or the invisible list of a user and tells
// the users who see this user from now on or no longer.
func (h *BaseHandler) changeVisibility(session *LegacySession, change func()) {
	before := h.sessions.VisibleWatchers(session)
	change()
	if err := h.service.ProcessVisibilityLists(context.Background(), session); err != nil {
		h.logger.Error("failed to apply visibility lists", "uin", session.UIN, "err", err)
	}
	after := h.sessions.VisibleWatchers(session)
	for _, watcher := range before {
		if !slices.Contains(after, watcher) {
			if err := h.dispatcher.SendUserOffline(watcher, session.UIN); err != nil {
				h.logger.Debug("failed to report user offline", "uin", session.UIN, "to", watcher.UIN, "err", err)
			}
		}
	}
	for _, watcher := range after {
		if !slices.Contains(before, watcher) {
			if err := h.dispatcher.SendUserOnline(watcher, session.UIN, session.GetStatus()); err != nil {
				h.logger.Debug("failed to report user online", "uin", session.UIN, "to", watcher.UIN, "err", err)
			}
		}
	}
}

// changeStatus stores the new status of a user and reports it to the users who
// have this user in their contact list. Those who may no longer see the user
// get an offline report.
func (h *BaseHandler) changeStatus(session *LegacySession, status uint32) {
	if session.isPresenceHeld() {
		session.SetStatus(status)
		return
	}
	oldStatus := session.GetStatus()
	oldWatchers := h.sessions.VisibleWatchers(session)
	session.SetStatus(status)
	if _, err := h.service.ProcessStatusChange(context.Background(), StatusChangeRequest{
		UIN:       session.UIN,
		NewStatus: status,
		OldStatus: oldStatus,
	}); err != nil {
		h.logger.Error("failed to process status change", "uin", session.UIN, "err", err)
	}

	watchers := h.sessions.VisibleWatchers(session)
	for _, watcher := range watchers {
		if err := h.dispatcher.SendStatusChange(watcher, session.UIN, status); err != nil {
			h.logger.Debug("failed to report status", "uin", session.UIN, "to", watcher.UIN, "err", err)
		}
	}
	for _, watcher := range oldWatchers {
		if slices.Contains(watchers, watcher) {
			continue
		}
		if err := h.dispatcher.SendUserOffline(watcher, session.UIN); err != nil {
			h.logger.Debug("failed to report user offline", "uin", session.UIN, "to", watcher.UIN, "err", err)
		}
	}
}

// AuthService provides OSCAR authentication and BOS session registration.
type AuthService interface {
	FLAPLogin(ctx context.Context, inFrame wire.FLAPSignonFrame, endpointCfg config.Endpoint) (wire.TLVRestBlock, error)
	CrackCookie(authCookie []byte) (state.ServerCookie, time.Time, error)
	RegisterBOSSession(ctx context.Context, authCookie state.ServerCookie, cfg func(*state.Session)) (*state.SessionInstance, error)
}

// LegacyService is the interface for the ICQ legacy service layer.
// It defines all business logic operations that protocol handlers delegate to,
// keeping handlers thin and protocol-independent logic centralized.
type LegacyService interface {
	// ValidateCredentials checks if the given UIN and password are valid, for
	// a client at addr. Returns true if credentials are valid, false otherwise,
	// and false once addr has used up its login attempts.
	ValidateCredentials(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (bool, error)

	// AuthenticateUser validates user credentials and returns authentication result.
	// This is the service layer method for authentication that handlers call after
	// parsing login packets. It validates credentials and returns a typed result
	// struct containing success/failure and session data.
	// The method does NOT contain any protocol-specific packet building logic.
	// Handlers are responsible for building protocol-specific responses based on
	// the returned AuthResult.
	// A client at addr that has used up its login attempts gets a failed result.
	AuthenticateUser(ctx context.Context, addr *net.UDPAddr, req AuthRequest) (*AuthResult, error)

	// RegisterNewUser creates a new user account for legacy ICQ registration.
	// Returns the newly assigned UIN on success.
	RegisterNewUser(ctx context.Context, nickname, firstName, lastName, email, password string) (uint32, error)

	// GetOfflineMessages retrieves stored offline messages for the given UIN.
	GetOfflineMessages(ctx context.Context, uin uint32) ([]LegacyOfflineMessage, error)

	// AckOfflineMessages acknowledges and deletes offline messages for the given UIN.
	AckOfflineMessages(ctx context.Context, uin uint32) error

	// AckOfflineMessagesUntil deletes the offline messages that were sent in or
	// before the second of the given time.
	AckOfflineMessagesUntil(ctx context.Context, uin uint32, until time.Time) error

	// ProcessMessage delivers a message to a user of any client or stores it.
	ProcessMessage(ctx context.Context, session *LegacySession, req MessageRequest) error

	// ProcessContactList processes a contact list and returns online status for each contact.
	// This is the service layer method for contact list processing that handlers call after
	// parsing contact list packets. It checks the online status of each contact and returns
	// a ContactListResult containing the status of each contact.
	// The method does NOT contain any protocol-specific packet building logic.
	// Handlers are responsible for building protocol-specific responses based on
	// the returned ContactListResult.
	ProcessContactList(ctx context.Context, instance *state.SessionInstance, req ContactListRequest) (*ContactListResult, error)

	// ProcessUserAdd processes a user add request and returns information about the target user.
	// This is the service layer method for user add operations that handlers call after
	// parsing user add packets (CMD_USER_ADD). It checks if the target user is online
	// and returns their status, along with whether to send a "you were added" notification.
	// The method does NOT contain any protocol-specific packet building logic.
	// Handlers are responsible for building protocol-specific responses based on
	// the returned UserAddResult.
	ProcessUserAdd(ctx context.Context, instance *state.SessionInstance, req UserAddRequest) (*UserAddResult, error)

	// ProcessStatusChange processes a status change and returns notification targets.
	// This is the service layer method for status changes that handlers call after
	// parsing status change packets. It determines which users should be notified
	// of the status change (users who have this user in their contact list).
	// The method does NOT contain any protocol-specific packet building logic.
	// The method does NOT directly send packets to other sessions.
	// Handlers are responsible for building protocol-specific responses based on
	// the returned StatusChangeResult.
	ProcessStatusChange(ctx context.Context, req StatusChangeRequest) (*StatusChangeResult, error)

	// ProcessVisibilityLists applies the visible and the invisible list of a user
	// to OSCAR users.
	ProcessVisibilityLists(ctx context.Context, session *LegacySession) error

	// GetFullUserInfo returns the complete user record including all ICQ info fields.
	// This is used by V3 info packets that need home, work, and more info fields.
	GetFullUserInfo(ctx context.Context, viewerUIN uint32, uin uint32) (*state.User, error)
	// IsOnlineFor reports whether a user is online and may be seen by the viewer.
	IsOnlineFor(ctx context.Context, viewerUIN uint32, uin uint32) bool

	// SearchByName searches for users by nickname, first name, last name, or email.
	SearchByName(ctx context.Context, viewerUIN uint32, nick, first, last, email string) ([]LegacyUserSearchResult, error)

	// SearchDirectory returns the UINs of up to limit users for whom all criteria
	// of at least one alternative hold.
	SearchDirectory(ctx context.Context, alternatives [][]state.ICQDirectoryCriterion, limit int) ([]uint32, error)

	// NotifyUserOffline broadcasts a user departure to OSCAR clients.
	NotifyUserOffline(ctx context.Context, uin uint32) error

	// NotifyUserOnline broadcasts a user arrival to OSCAR clients after legacy login.
	NotifyUserOnline(ctx context.Context, uin uint32, status uint32) error

	// CatalogEntries returns the entries of a list that clients load from the
	// server, with the deleted ones.
	CatalogEntries(ctx context.Context, catalog state.ICQCatalog) ([]state.ICQCatalogEntry, error)

	// RegisterActiveList creates an ActiveList and returns its number.
	RegisterActiveList(ctx context.Context, addr *net.UDPAddr, req ActiveListRegistration) (uint32, error)

	// CheckActiveListPassword reports whether a password is that of an
	// ActiveList, for a host at addr.
	CheckActiveListPassword(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (bool, error)

	// LoginActiveList checks the login of the host of an ActiveList. The result
	// is nil when it is refused.
	LoginActiveList(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (*state.ICQActiveList, error)

	// ActiveList returns the directory entry of an ActiveList, or nil when there
	// is no such list.
	ActiveList(ctx context.Context, uin uint32) (*state.ICQActiveList, error)

	// SearchActiveLists returns the ActiveLists that meet all conditions.
	SearchActiveLists(ctx context.Context, search state.ICQActiveListSearch) ([]state.ICQActiveList, error)

	// UpdateActiveList changes the directory entry of an ActiveList.
	UpdateActiveList(ctx context.Context, uin uint32, change func(list *state.ICQActiveList)) error

	// SetActiveListPassword changes the password of an ActiveList.
	SetActiveListPassword(ctx context.Context, uin uint32, password string) error

	// DeleteActiveList removes an ActiveList.
	DeleteActiveList(ctx context.Context, uin uint32) error

	// SendActiveListAnswer sends a user the answer of an ActiveList to a request
	// for membership.
	SendActiveListAnswer(ctx context.Context, list, to uint32, msgType uint16, text string, charset encoding.Encoding) error

	// SaveUsageReport stores a usage report if the server collects them.
	SaveUsageReport(ctx context.Context, report state.ICQUsageReport) error

	// SaveSignupWatch stores the request of a user about the person with an email
	// address that no user has published yet. The user is told about the
	// registration, and with addMe the new user is asked to add this user.
	SaveSignupWatch(ctx context.Context, uin uint32, email string, addMe bool) error

	// IsBlocked reports whether one of two users blocks the other.
	IsBlocked(ctx context.Context, uin1, uin2 uint32) (bool, error)

	// Unregister closes the account of a user whose password is given.
	Unregister(ctx context.Context, uin uint32, password string) error

	// SetNotes saves the user's notes to the database.
	// This is used by the V3 SET_NOTES (0x0596) command.
	SetNotes(ctx context.Context, uin uint32, notes string) error

	// Password Operations
	// SetPassword changes the user's password after validating the old password.
	// This is used by the V3 SET_PASSWORD (0x049C) command.
	// An empty oldPassword skips the validation.
	SetPassword(ctx context.Context, uin uint32, oldPassword, newPassword string) error

	// Auth Mode Operations
	// SetAuthMode sets whether authorization is required to add the user to a contact list.
	// This is used by the V3 SET_AUTH (0x0514) command.
	// When authRequired is true, other users must request authorization before adding
	// this user to their contact list.
	SetAuthMode(ctx context.Context, uin uint32, authRequired bool) error

	// SetInterests saves the user's interests to the database.
	// This is used by the V5 META_SET_INTERESTS (0x0410) command.
	SetInterests(ctx context.Context, uin uint32, interests state.ICQInterests) error

	// SetAffiliations saves the user's affiliations to the database.
	// This is used by the V5 META_SET_AFFILIATIONS (0x041A) command.
	SetAffiliations(ctx context.Context, uin uint32, affiliations state.ICQAffiliations) error

	// SetHomepageCategory saves the user's homepage category to the database.
	// This is used by the V5 META_SET_HPCAT (0x0442) command.
	SetHomepageCategory(ctx context.Context, uin uint32, hpcat state.ICQHomepageCategory) error

	// Profile Update Operations
	// UpdateBasicInfo updates a user's basic profile information.
	UpdateBasicInfo(ctx context.Context, uin uint32, info state.ICQBasicInfo) error

	// CompleteMessage adds the fields that a legacy client needs to display a typed
	// message, in the given code page.
	CompleteMessage(ctx context.Context, fromUIN uint32, charset encoding.Encoding, msgType uint16, text string) (uint16, string)

	// GroupwareAccount reports whether a user has to change the password and
	// whether the user may send broadcasts.
	GroupwareAccount(ctx context.Context, uin uint32) (mustChangePassword, canBroadcast bool, err error)

	// TakesRegistrationRequests reports whether users can ask the administrator
	// for an account.
	TakesRegistrationRequests() bool

	// RequestRegistration stores a request for an account.
	RequestRegistration(ctx context.Context, request state.ICQRegistrationRequest) error

	// StoreBroadcast stores a broadcast and returns it with its time.
	StoreBroadcast(ctx context.Context, broadcast state.ICQBroadcast) (state.ICQBroadcast, error)

	// BroadcastsAfter returns the oldest stored broadcasts to a user after a time,
	// at most limit.
	BroadcastsAfter(ctx context.Context, uin uint32, after time.Time, limit int) ([]state.ICQBroadcast, error)

	// BroadcastReceivers returns the sessions of the online users who get a
	// broadcast.
	BroadcastReceivers(ctx context.Context, broadcast state.ICQBroadcast) ([]*LegacySession, error)

	// Departments returns the list of departments.
	Departments(ctx context.Context) (state.ICQDepartmentList, error)

	// UpdateDepartment updates the code of the department of a user and the number
	// of the pager at work.
	UpdateDepartment(ctx context.Context, uin uint32, code uint32, pager string) error

	// UpdateOtherEmails updates the second and the old email address of a user.
	UpdateOtherEmails(ctx context.Context, uin uint32, second, old string) error
	// UpdateWorkInfo updates a user's work information.
	UpdateWorkInfo(ctx context.Context, uin uint32, info state.ICQWorkInfo) error
	// UpdateMoreInfo updates a user's additional profile information.
	UpdateMoreInfo(ctx context.Context, uin uint32, info state.ICQMoreInfo) error
	// UpdatePermissions updates a user's permission settings.
	UpdatePermissions(ctx context.Context, uin uint32, info state.ICQPermissions) error
}
