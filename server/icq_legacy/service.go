package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
	"github.com/patrickmn/go-cache"
	"golang.org/x/text/encoding"
	"golang.org/x/time/rate"
)

// firstUIN is the lowest number that a new user gets.
const firstUIN uint32 = 100000

// ICQLegacyService provides the service layer for legacy ICQ protocols (v2-v5).
// It bridges legacy protocol handlers with the existing infrastructure, implementing
// the LegacyService interface defined in server/icq_legacy/handler.go.
//
// Following the OSCAR foodgroup architecture pattern, this service contains all
// business logic (authentication, messaging, contact list processing, status changes,
// user info retrieval) while protocol handlers remain thin routing layers.
//
// Service methods accept typed request structs and return typed response structs,
// keeping the service layer protocol-independent. Handlers are responsible for
// parsing protocol-specific packets into request structs and building
// protocol-specific response packets from the returned result structs.
type ICQLegacyService struct {
	authService           AuthService
	userManager           UserManager
	accountManager        AccountManager
	createAccount         state.CreateAccountFunc
	sessionRetriever      SessionRetriever
	buddyBroadcaster      BuddyBroadcaster
	offlineMessageManager OfflineMessageManager
	icbmService           ICBMService
	userFinder            ICQUserFinder
	userUpdater           ICQUserUpdater
	buddyListRegistry     BuddyListRegistry
	buddyService          BuddyService
	contactPreAuthorizer  ContactPreAuthorizer
	relationshipFetcher   RelationshipFetcher
	catalogRetriever      CatalogRetriever
	usageReportStore      UsageReportStore // nil if the server collects no usage reports
	signupWatchStore      SignupWatchStore
	activeListStore       ActiveListStore // nil without ActiveLists
	departmentStore       DepartmentStore
	// departmentsEnabled tells whether clients get the list of departments.
	departmentsEnabled  bool
	broadcastStore      BroadcastStore
	broadcastEnabled    bool
	registrationStore   RegistrationRequestStore // nil when requests are not taken
	registrationLimiter *IPRateLimiter           // limits the requests per client IP
	activeListUpdate    sync.Mutex               // held while an entry is changed
	charset             encoding.Encoding        // code page of the legacy clients
	// legacySessionManager tracks legacy ICQ UDP sessions for presence, messaging,
	// and contact notifications (shared with protocol handlers).
	legacySessionManager *LegacySessionManager
	// loginLimiter limits password checks per client IP
	loginLimiter        *IPRateLimiter
	registrationEnabled bool
	// registration is held while an account is created, so that each new user
	// gets a different UIN.
	registration sync.Mutex
	lastUIN      uint32 // UIN of the last created account
	// passedChecks holds the client addresses and UINs that just passed a
	// password check, so the login that follows doesn't count as another
	// attempt.
	passedChecks *cache.Cache
	logger       *slog.Logger
	timeNow      func() time.Time
}

// NewICQLegacyService creates a new ICQLegacyService with the given dependencies.
func NewICQLegacyService(
	authService AuthService,
	userManager UserManager,
	accountManager AccountManager,
	createAccount state.CreateAccountFunc,
	sessionRetriever SessionRetriever,
	buddyBroadcaster BuddyBroadcaster,
	offlineMessageManager OfflineMessageManager,
	userFinder ICQUserFinder,
	userUpdater ICQUserUpdater,
	buddyListRegistry BuddyListRegistry,
	buddyService BuddyService,
	icbmSvc ICBMService,
	contactPreAuthorizer ContactPreAuthorizer,
	relationshipFetcher RelationshipFetcher,
	catalogRetriever CatalogRetriever,
	usageReportStore UsageReportStore,
	signupWatchStore SignupWatchStore,
	activeListStore ActiveListStore,
	departmentStore DepartmentStore,
	departmentsEnabled bool,
	broadcastStore BroadcastStore,
	broadcastEnabled bool,
	registrationStore RegistrationRequestStore,
	charset encoding.Encoding,
	legacySessionManager *LegacySessionManager,
	loginLimiter *IPRateLimiter,
	registrationEnabled bool,
	logger *slog.Logger,
) *ICQLegacyService {
	return &ICQLegacyService{
		authService:           authService,
		userManager:           userManager,
		accountManager:        accountManager,
		createAccount:         createAccount,
		sessionRetriever:      sessionRetriever,
		buddyBroadcaster:      buddyBroadcaster,
		offlineMessageManager: offlineMessageManager,
		userFinder:            userFinder,
		userUpdater:           userUpdater,
		buddyListRegistry:     buddyListRegistry,
		buddyService:          buddyService,
		icbmService:           icbmSvc,
		contactPreAuthorizer:  contactPreAuthorizer,
		relationshipFetcher:   relationshipFetcher,
		catalogRetriever:      catalogRetriever,
		usageReportStore:      usageReportStore,
		signupWatchStore:      signupWatchStore,
		activeListStore:       activeListStore,
		departmentStore:       departmentStore,
		departmentsEnabled:    departmentsEnabled,
		broadcastStore:        broadcastStore,
		broadcastEnabled:      broadcastEnabled,
		registrationStore:     registrationStore,
		registrationLimiter:   NewIPRateLimiter(rate.Every(10*time.Minute), 5),
		charset:               charset,
		legacySessionManager:  legacySessionManager,
		loginLimiter:          loginLimiter,
		registrationEnabled:   registrationEnabled,
		passedChecks:          cache.New(time.Minute, time.Minute),
		logger:                logger,
		timeNow:               time.Now,
	}
}

// ValidateCredentials checks if the given UIN and password are valid, for a
// client at addr. Returns true if credentials are valid, false otherwise, and
// false once addr has used up its login attempts. When the password is valid,
// the next AuthenticateUser for the same addr and UIN within a minute doesn't
// count as another attempt.
// The password is validated by AuthService without registering a BOS session.
func (s *ICQLegacyService) ValidateCredentials(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (bool, error) {
	if !s.allowLogin(ctx, addr, uin) {
		return false, nil
	}
	ok, err := s.checkPassword(ctx, uin, password)
	if ok {
		s.passedChecks.SetDefault(passedCheckKey(addr, uin), struct{}{})
	}
	return ok, err
}

// takePassedCheck reports whether the client at addr just passed a password
// check for uin, and forgets it.
func (s *ICQLegacyService) takePassedCheck(addr *net.UDPAddr, uin uint32) bool {
	key := passedCheckKey(addr, uin)
	if _, found := s.passedChecks.Get(key); !found {
		return false
	}
	s.passedChecks.Delete(key)
	return true
}

func passedCheckKey(addr *net.UDPAddr, uin uint32) string {
	return addr.String() + "/" + strconv.FormatUint(uint64(uin), 10)
}

// allowLogin reports whether the client at addr may make another login
// attempt.
func (s *ICQLegacyService) allowLogin(ctx context.Context, addr *net.UDPAddr, uin uint32) bool {
	if s.loginLimiter.Allow(addr.IP.String()) {
		return true
	}
	s.logger.InfoContext(ctx, "legacy ICQ login rate limited", "uin", uin, "addr", addr.String())
	return false
}

// checkPassword checks a password without a login limit, for a signed-on
// user's own account.
func (s *ICQLegacyService) checkPassword(ctx context.Context, uin uint32, password string) (bool, error) {
	if uin == 0 {
		return false, nil
	}
	block, err := s.legacyFLAPLogin(ctx, uin, password)
	if err != nil {
		if errors.Is(err, state.ErrNoUser) {
			return false, nil
		}
		return false, fmt.Errorf("AuthService.FLAPLogin: %w", err)
	}

	if block.HasTag(wire.LoginTLVTagsErrorSubcode) {
		s.logger.Debug("credentials validation failed", "uin", uin)
		return false, nil
	}

	s.logger.Debug("credentials validated successfully", "uin", uin)
	return true, nil
}

// AuthenticateUser validates user credentials and returns authentication result.
// This is the service layer method for authentication that handlers call after
// parsing login packets. It validates credentials and returns a typed result
// struct containing success/failure and session data.
//
// The method does NOT contain any protocol-specific packet building logic.
// Handlers are responsible for building protocol-specific responses based on
// the returned AuthResult. A client at addr that has used up its login
// attempts gets a failed result, unless ValidateCredentials just passed for
// the same addr and UIN.
func (s *ICQLegacyService) AuthenticateUser(ctx context.Context, addr *net.UDPAddr, req AuthRequest) (*AuthResult, error) {
	result := &AuthResult{
		Success:   false,
		ErrorCode: 0x0001, // Default to bad password error
	}

	if !s.takePassedCheck(addr, req.UIN) && !s.allowLogin(ctx, addr, req.UIN) {
		return result, nil
	}

	// Validate that UIN is provided
	if req.UIN == 0 {
		s.logger.Debug("authentication failed - no UIN provided")
		result.ErrorCode = 0x0002 // User not found
		return result, nil
	}

	block, err := s.legacyFLAPLogin(ctx, req.UIN, req.Password)
	if err != nil {
		if errors.Is(err, state.ErrNoUser) {
			s.logger.Debug("authentication failed - user not found", "uin", req.UIN)
			result.ErrorCode = 0x0002 // User not found
			return result, nil
		}
		return nil, fmt.Errorf("AuthService.FLAPLogin: %w", err)
	}

	if errCode, ok := block.Uint16BE(wire.LoginTLVTagsErrorSubcode); ok {
		s.logger.Debug("authentication failed",
			"uin", req.UIN,
			"error_code", fmt.Sprintf("0x%04X", errCode),
		)
		if errCode == wire.LoginErrICQUserErr || errCode == wire.LoginErrDeletedAccount {
			result.ErrorCode = 0x0002 // User not found
		}
		if errCode == wire.LoginErrSuspendedAccount || errCode == wire.LoginErrSuspendedAccountAge {
			result.ErrorCode = authErrorSuspended
		}
		return result, nil
	}

	authCookie, ok := block.Bytes(wire.LoginTLVTagsAuthorizationCookie)
	if !ok {
		return nil, fmt.Errorf("authorization cookie missing from auth response")
	}

	serverCookie, _, err := s.authService.CrackCookie(authCookie)
	if err != nil {
		return nil, fmt.Errorf("AuthService.CrackCookie: %w", err)
	}

	instance, err := s.authService.RegisterBOSSession(ctx, serverCookie, func(sess *state.Session) {
		sess.OnSessionClose(func() {
			s.legacySessionManager.Kick(req.UIN)
		})
	})
	if err != nil {
		return nil, fmt.Errorf("AuthService.RegisterBOSSession: %w", err)
	}
	if instance == nil {
		s.logger.Debug("authentication failed - missing OSCAR session", "uin", req.UIN)
		return result, nil
	}

	// Nobody may see the user until NotifyUserOnline sets the status.
	instance.SetUserStatusBitmask(wire.OServiceUserStatusInvisible)

	// Authentication successful
	result.Success = true
	result.ErrorCode = 0 // Success
	result.SessionID = uuid.New().String()
	result.oscarSession = instance

	s.logger.Info("user authenticated successfully",
		"uin", req.UIN,
		"version", req.Version,
		"status", fmt.Sprintf("0x%08X", req.Status),
	)

	return result, nil
}

func (s *ICQLegacyService) legacyFLAPLogin(ctx context.Context, uin uint32, password string) (wire.TLVRestBlock, error) {
	if s.legacySessionManager.screenNames().Assigned(uin) {
		return wire.TLVRestBlock{}, state.ErrNoUser
	}
	screenName := strconv.FormatUint(uint64(uin), 10)
	signonFrame := wire.FLAPSignonFrame{}
	signonFrame.Append(wire.NewTLVBE(wire.LoginTLVTagsScreenName, screenName))
	signonFrame.Append(wire.NewTLVBE(wire.LoginTLVTagsPlaintextPassword, password))
	return s.authService.FLAPLogin(ctx, signonFrame, config.Endpoint{})
}

// nameOf returns the screen name of the user with a number.
func (s *ICQLegacyService) nameOf(uin uint32) state.IdentScreenName {
	return s.legacySessionManager.screenNames().nameOf(uin)
}

// ProcessContactList processes a contact list and returns online status for each contact.
// This is the service layer method for contact list processing that handlers call after
// parsing contact list packets. It checks the online status of each contact and returns
// a ContactListResult containing the status of each contact.
//
// The method does NOT contain any protocol-specific packet building logic.
// Handlers are responsible for:
// - Parsing protocol-specific contact list packets into ContactListRequest
// - Using the returned ContactListResult to send online/offline notifications
// - Building protocol-specific response packets
func (s *ICQLegacyService) ProcessContactList(ctx context.Context, instance *state.SessionInstance, req ContactListRequest) (*ContactListResult, error) {
	result := &ContactListResult{
		OnlineContacts: make([]ContactStatus, 0, len(req.Contacts)),
	}

	// Validate request
	if req.UIN == 0 {
		s.logger.Debug("ProcessContactList: invalid owner UIN")
		return result, nil
	}

	s.logger.Debug("ProcessContactList: processing contact list",
		"owner_uin", req.UIN,
		"contact_count", len(req.Contacts),
	)

	// Sync legacy contact list to clientSideBuddyList so the OSCAR
	// relationship query (AllRelationships) can discover this legacy user's
	// contacts. Legacy clients use client-side buddy lists, not feedbag.
	refused, err := s.addBuddies(ctx, instance, req.UIN, req.Contacts)
	if err != nil {
		return nil, err
	}

	// Check online status for each contact
	for _, contactUIN := range req.Contacts {
		status := ContactStatus{
			UIN:     contactUIN,
			Online:  false,
			Status:  0,
			Version: 0,
		}

		if slices.Contains(refused, contactUIN) {
			status.AuthRequired = true
			result.OnlineContacts = append(result.OnlineContacts, status)
			continue
		}

		// Check if contact is online via legacy session manager
		legacySession := s.legacySessionManager.GetSession(contactUIN)
		if legacySession != nil {
			// Check visibility — invisible users should not appear online
			// unless the viewer is on their visible list
			contactStatus := legacySession.GetStatus()
			if s.legacySessionManager.isVisibleTo(legacySession, req.UIN) {
				status.Online = true
				status.Status = contactStatus
				s.logger.Debug("ProcessContactList: contact online (legacy)",
					"contact_uin", contactUIN,
					"status", fmt.Sprintf("0x%08X", status.Status),
				)
			}
		}

		// If not found in legacy sessions, check OSCAR sessions
		if legacySession == nil {
			contactScreenName := s.nameOf(contactUIN)
			oscarSession := s.sessionRetriever.RetrieveSession(contactScreenName)
			if s.oscarUserVisibleTo(ctx, oscarSession, contactUIN, req.UIN) {
				status.Online = true
				status.Status = oscarSessionStatus(oscarSession)
				status.Version = 0 // OSCAR client, not legacy
				s.logger.Debug("ProcessContactList: contact online (OSCAR)",
					"contact_uin", contactUIN,
					"status", fmt.Sprintf("0x%08X", status.Status),
				)
			}
		}

		result.OnlineContacts = append(result.OnlineContacts, status)
	}

	s.logger.Debug("ProcessContactList: completed",
		"owner_uin", req.UIN,
		"total_contacts", len(req.Contacts),
		"online_count", countOnlineContacts(result.OnlineContacts),
	)

	return result, nil
}

// addBuddies adds contacts to the buddy list of a legacy user. It returns the
// contacts that the buddy service refuses because they require an authorization
// that the user does not have. These, and all of them after an error, are removed
// from the contact list of the session, so that the user gets no presence of them.
func (s *ICQLegacyService) addBuddies(ctx context.Context, instance *state.SessionInstance, ownerUIN uint32, contacts []uint32) ([]uint32, error) {
	if len(contacts) == 0 {
		return nil, nil
	}
	session := s.legacySessionManager.GetSession(ownerUIN)

	snac := wire.SNAC_0x03_0x04_BuddyAddBuddies{}
	for _, uin := range contacts {
		snac.Buddies = append(snac.Buddies, struct {
			ScreenName string `oscar:"len_prefix=uint8"`
		}{ScreenName: s.nameOf(uin).String()})
	}
	reply, err := s.buddyService.AddBuddies(ctx, instance, wire.SNACFrame{}, snac)
	if err != nil {
		if session != nil {
			session.RemoveContacts(contacts)
		}
		return nil, fmt.Errorf("BuddyService.AddBuddies: %w", err)
	}
	var refused []uint32
	if reply != nil {
		if rejection, ok := reply.Body.(wire.SNAC_0x03_0x0A_BuddyRejectNotification); ok {
			for _, buddy := range rejection.Buddies {
				refused = append(refused, s.legacySessionManager.numberOf(state.NewIdentScreenName(buddy.ScreenName)))
			}
		}
	}
	if session != nil && len(refused) > 0 {
		session.RemoveContacts(refused)
	}

	// A legacy client sends its whole contact list at every login. The recorded
	// permission keeps an accepted contact when that user requires authorization later.
	for _, uin := range contacts {
		if slices.Contains(refused, uin) {
			continue
		}
		if err := s.contactPreAuthorizer.RecordPreAuth(ctx, s.nameOf(uin), s.nameOf(ownerUIN)); err != nil {
			s.logger.Error("failed to record accepted contact", "from", uin, "to", ownerUIN, "err", err)
		}
	}
	return refused, nil
}

// oscarUserVisibleTo reports whether a legacy user may see that the owner of an
// OSCAR session is online. The session is nil when the owner is offline.
func (s *ICQLegacyService) oscarUserVisibleTo(ctx context.Context, session *state.Session, ownerUIN, viewerUIN uint32) bool {
	if session == nil || !session.VisibleTo(s.nameOf(viewerUIN)) {
		return false
	}
	rel, err := s.relationshipFetcher.Relationship(ctx, s.nameOf(viewerUIN), s.nameOf(ownerUIN))
	if err != nil {
		s.logger.Error("failed to check privacy settings", "owner", ownerUIN, "viewer", viewerUIN, "err", err)
		return false
	}
	return !rel.BlocksYou && !rel.YouBlock
}

// IsOnlineFor reports whether a user is online and may be seen by the viewer.
func (s *ICQLegacyService) IsOnlineFor(ctx context.Context, viewerUIN uint32, uin uint32) bool {
	if session := s.legacySessionManager.GetSession(uin); session != nil {
		return viewerUIN == uin || s.legacySessionManager.isVisibleTo(session, viewerUIN)
	}
	return s.oscarUserVisibleTo(ctx, s.sessionRetriever.RetrieveSession(s.nameOf(uin)), uin, viewerUIN)
}

// IsBlocked reports whether one of two users blocks the other.
func (s *ICQLegacyService) IsBlocked(ctx context.Context, uin1, uin2 uint32) (bool, error) {
	rel, err := s.relationshipFetcher.Relationship(ctx, s.nameOf(uin1), s.nameOf(uin2))
	if err != nil {
		return false, fmt.Errorf("Relationship: %w", err)
	}
	return rel.BlocksYou || rel.YouBlock, nil
}

// oscarSessionStatus returns the status of an OSCAR session as a legacy status.
func oscarSessionStatus(session *state.Session) uint32 {
	return shownStatus(session.TLVUserInfo())
}

// countOnlineContacts counts the number of online contacts in a ContactStatus slice.
func countOnlineContacts(contacts []ContactStatus) int {
	count := 0
	for _, c := range contacts {
		if c.Online {
			count++
		}
	}
	return count
}

// ProcessUserAdd processes a user add request and returns information about the target user.
// This is the service layer method for user add operations that handlers call after
// parsing user add packets (CMD_USER_ADD). It checks if the target user is online
// and returns their status, along with whether to send a "you were added" notification.
//
// The method does NOT contain any protocol-specific packet building logic.
// Handlers are responsible for:
// - Parsing protocol-specific user add packets into UserAddRequest
// - Using the returned UserAddResult to send online notifications if target is online
// - Building protocol-specific "you were added" notifications if SendYouWereAdded is true
func (s *ICQLegacyService) ProcessUserAdd(ctx context.Context, instance *state.SessionInstance, req UserAddRequest) (*UserAddResult, error) {
	result := &UserAddResult{
		TargetOnline:     false,
		TargetStatus:     0,
		TargetVersion:    0,
		SendYouWereAdded: false,
	}

	// Validate request
	if req.FromUIN == 0 {
		s.logger.Debug("ProcessUserAdd: invalid from UIN")
		return result, nil
	}
	if req.TargetUIN == 0 {
		s.logger.Debug("ProcessUserAdd: invalid target UIN")
		return result, nil
	}

	s.logger.Debug("ProcessUserAdd: processing user add",
		"from_uin", req.FromUIN,
		"target_uin", req.TargetUIN,
	)

	// Sync to clientSideBuddyList so OSCAR's BuddyArrived/Departed
	// notifications reach this legacy user for the newly added contact.
	refused, err := s.addBuddies(ctx, instance, req.FromUIN, []uint32{req.TargetUIN})
	if err != nil {
		return nil, err
	}
	if len(refused) > 0 {
		result.AuthRequired = true
		return result, nil
	}

	// Check if target user is online via legacy session manager
	legacySession := s.legacySessionManager.GetSession(req.TargetUIN)
	if legacySession != nil {
		result.TargetOnline = s.legacySessionManager.isVisibleTo(legacySession, req.FromUIN)
		result.TargetStatus = legacySession.GetStatus()
		// SendYouWereAdded is true for legacy clients so they know someone added them
		result.SendYouWereAdded = true

		s.logger.Debug("ProcessUserAdd: target online (legacy)",
			"target_uin", req.TargetUIN,
			"status", fmt.Sprintf("0x%08X", result.TargetStatus),
		)
		return result, nil
	}

	// Check if target user is online via OSCAR session
	targetScreenName := s.nameOf(req.TargetUIN)
	oscarSession := s.sessionRetriever.RetrieveSession(targetScreenName)
	if s.oscarUserVisibleTo(ctx, oscarSession, req.TargetUIN, req.FromUIN) {
		result.TargetOnline = true
		result.TargetStatus = oscarSessionStatus(oscarSession)
		result.TargetVersion = 0 // OSCAR client, not legacy
		// For OSCAR clients, we don't send "you were added" via legacy protocol
		// OSCAR has its own buddy notification mechanism
		result.SendYouWereAdded = false

		s.logger.Debug("ProcessUserAdd: target online (OSCAR)",
			"target_uin", req.TargetUIN,
		)
		return result, nil
	}

	// Target is offline
	s.logger.Debug("ProcessUserAdd: target offline",
		"target_uin", req.TargetUIN,
	)

	return result, nil
}

// ProcessMessage passes a message to the ICBM service, which applies the block
// lists, relays the message to the session of the recipient or stores it. The
// message bridge delivers it to a recipient with a legacy client.
func (s *ICQLegacyService) ProcessMessage(ctx context.Context, session *LegacySession, req MessageRequest) error {
	if req.FromUIN == 0 || req.ToUIN == 0 {
		return nil
	}
	if session.Instance == nil {
		return fmt.Errorf("login of UIN %d is not complete", req.FromUIN)
	}
	from, to := s.nameOf(req.FromUIN), s.nameOf(req.ToUIN)

	if to.UIN() == 0 {
		return s.sendToAIM(ctx, session, to, req)
	}

	if req.MsgType&^multiRecipientFlag == ICQLegacyMsgAuthGrant {
		if err := s.contactPreAuthorizer.RecordPreAuth(ctx, from, to); err != nil {
			s.logger.Error("failed to record authorization", "from", req.FromUIN, "to", req.ToUIN, "err", err)
		}
	}

	if peerOnlyMessage(req.MsgType &^ multiRecipientFlag) {
		return nil
	}
	toOSCAR := s.legacySessionManager.GetSession(req.ToUIN) == nil && s.sessionRetriever.RetrieveSession(to) != nil
	if toOSCAR || req.MsgType&^multiRecipientFlag > math.MaxUint8 {
		var ok bool
		if req.MsgType, req.Message, ok = oscarMessage(req.MsgType, req.Message); !ok {
			return nil
		}
	}

	charset := s.charset
	if !isASCII(req.Message) {
		// OSCAR clients expect ICQ messages in the server default.
		if !toOSCAR {
			charset = s.charsetFor(ctx, req.ToUIN)
		}
		req.Message = convertMessage(session.textCharset(s.charset), charset, req.MsgType, req.Message)
	}

	return s.relayMessage(ctx, session, req, wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
		ChannelID:  wire.ICBMChannelICQ,
		ScreenName: to.String(),
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
					UIN:         req.FromUIN,
					MessageType: uint8(req.MsgType),
					Flags:       icqMessageFlags(req.MsgType),
					Message:     req.Message,
				}),
				storeOption(charset),
			},
		},
	})
}

// relayMessage passes a message to the ICBM service.
func (s *ICQLegacyService) relayMessage(
	ctx context.Context, session *LegacySession, req MessageRequest, snac wire.SNAC_0x04_0x06_ICBMChannelMsgToHost,
) error {
	frame := wire.SNACFrame{
		FoodGroup: wire.ICBM,
		SubGroup:  wire.ICBMChannelMsgToHost,
	}
	reply, err := s.icbmService.ChannelMsgToHost(ctx, session.Instance, frame, snac)
	if err != nil {
		return fmt.Errorf("ICBMService.ChannelMsgToHost: %w", err)
	}
	if reply != nil {
		if refusal, ok := reply.Body.(wire.SNACError); ok {
			s.logger.Debug("message not delivered", "from", req.FromUIN, "to", req.ToUIN, "code", refusal.Code)
		}
	}
	return nil
}

// errRegistrationDisabled is returned when legacy clients may not create accounts.
var errRegistrationDisabled = errors.New("registration from legacy clients is disabled")

// RegisterNewUser creates a new user account for legacy ICQ registration.
// It generates a new unique UIN and creates the account with the password.
// The profile fields are not stored.
// Returns the newly assigned UIN on success.
func (s *ICQLegacyService) RegisterNewUser(ctx context.Context, nickname, firstName, lastName, email, password string) (uint32, error) {
	if !s.registrationEnabled {
		return 0, errRegistrationDisabled
	}

	s.registration.Lock()
	defer s.registration.Unlock()
	newUIN := s.lastUIN
	for {
		var err error
		if newUIN, err = s.nextFreeUIN(ctx, newUIN); err != nil {
			return 0, fmt.Errorf("generating new UIN: %w", err)
		}
		screenName := state.DisplayScreenName(strconv.FormatUint(uint64(newUIN), 10))
		err = s.createAccount(ctx, screenName, password)
		if errors.Is(err, state.ErrDupUser) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("creating account: %w", err)
		}
		break
	}
	s.lastUIN = newUIN

	s.logger.Info("registered new legacy ICQ user",
		"uin", newUIN,
		"nickname", nickname,
		"email", email,
	)

	return newUIN, nil
}

// TakesRegistrationRequests reports whether users can ask the administrator for an
// account.
func (s *ICQLegacyService) TakesRegistrationRequests() bool {
	return s.registrationStore != nil
}

// RequestRegistration stores a request for an account.
func (s *ICQLegacyService) RequestRegistration(ctx context.Context, request state.ICQRegistrationRequest) error {
	if s.registrationStore == nil {
		return errRegistrationDisabled
	}
	if !s.registrationLimiter.Allow(request.Address) {
		return errors.New("too many registration requests from one address")
	}
	request.Received = s.timeNow()
	return s.registrationStore.SaveICQRegistrationRequest(ctx, request)
}

// nextFreeUIN returns the lowest number above the given one that no user
// and no ActiveList has.
func (s *ICQLegacyService) nextFreeUIN(ctx context.Context, after uint32) (uint32, error) {
	for uin := max(after+1, firstUIN); uin < 999999999; uin++ {
		if behind := s.legacySessionManager.screenNames().afterRange(uin); behind != uin {
			uin = behind - 1
			continue
		}
		user, err := s.userManager.User(ctx, s.nameOf(uin))
		if err != nil && !errors.Is(err, state.ErrNoUser) {
			return 0, fmt.Errorf("checking UIN availability: %w", err)
		}
		if user != nil {
			continue
		}
		if s.activeListStore != nil {
			if used, err := s.activeListStore.IsICQActiveListNumber(ctx, uin); err != nil {
				return 0, err
			} else if used {
				continue
			}
		}
		return uin, nil
	}
	return 0, errors.New("no available UINs")
}

// GetOfflineMessages retrieves stored offline messages for the given UIN.
// Messages are converted from the internal OSCAR ICBM format to the legacy
// LegacyOfflineMessage format suitable for delivery by protocol handlers.
func (s *ICQLegacyService) GetOfflineMessages(ctx context.Context, uin uint32) ([]LegacyOfflineMessage, error) {
	s.deliverSignupNotices(ctx, uin, true)

	screenName := s.nameOf(uin)
	messages, err := s.offlineMessageManager.RetrieveMessages(ctx, screenName)
	if err != nil {
		return nil, fmt.Errorf("retrieving offline messages: %w", err)
	}

	result := make([]LegacyOfflineMessage, 0, len(messages))
	for _, msg := range messages {
		legacyMsg := LegacyOfflineMessage{
			FromUIN:   s.legacySessionManager.assignNumber(ctx, msg.Sender),
			ToUIN:     uin,
			Timestamp: msg.Sent,
		}

		// Extract message text from OSCAR format
		if payload, hasIM := msg.Message.Bytes(wire.ICBMTLVAOLIMData); hasIM {
			msgText, err := wire.UnmarshalICBMMessageText(payload)
			if err == nil {
				legacyMsg.Message = s.receivedText(ctx, uin, msg.Sender, msgText)
				legacyMsg.MsgType = ICQLegacyMsgText
			}
		}

		// ICQ messages between legacy clients are stored with their type.
		if payload, hasICQ := msg.Message.Bytes(wire.ICBMTLVData); hasICQ && msg.Message.ChannelID == wire.ICBMChannelICQ {
			if msgType, text, err := parseICQMessage(payload); err == nil {
				legacyMsg.MsgType, legacyMsg.Message = msgType, text
				legacyMsg.FromUIN = s.storedSender(ctx, legacyMsg.FromUIN, binary.LittleEndian.Uint32(payload))
				if !isASCII(text) {
					from, ok := messageCharset(msg.Message.TLVRestBlock)
					if !ok {
						from = s.charset
					}
					legacyMsg.Message = convertMessage(from, s.charsetFor(ctx, uin), msgType, text)
				}
				legacyMsg.MsgType, legacyMsg.Message = s.CompleteMessage(
					ctx, legacyMsg.FromUIN, s.charsetFor(ctx, uin), legacyMsg.MsgType, legacyMsg.Message)
			}
		}

		// Restore the original legacy message type if it was stored.
		// Without this, auth requests and "you were added" messages
		// are delivered as normal text (0x0001), causing the client
		// to display the raw FE-delimited fields as garbage.
		if blob, hasBlob := msg.Message.Bytes(wire.ICBMTLVICQBlob); hasBlob && len(blob) >= 2 {
			legacyMsg.MsgType = uint16(blob[0]) | uint16(blob[1])<<8
		}

		result = append(result, legacyMsg)
	}

	return result, nil
}

// receivedText returns the text of a plain message from OSCAR in the code page
// of the recipient.
func (s *ICQLegacyService) receivedText(ctx context.Context, uin uint32, sender state.IdentScreenName, text string) string {
	if sender.UIN() != 0 && isASCII(text) {
		return text
	}
	return plainText(s.charset, s.charsetFor(ctx, uin), sender, text)
}

// StoreUndelivered stores messages whose recipient did not acknowledge them, for
// delivery at the next login.
func (s *ICQLegacyService) StoreUndelivered(ctx context.Context, messages []LegacyOfflineMessage) {
	for _, msg := range messages {
		if err := s.storeMessage(ctx, msg); err != nil {
			s.logger.Error("failed to store undelivered message", "from", msg.FromUIN, "to", msg.ToUIN, "err", err)
		}
	}
}

// storeMessage stores a message for the next login of its recipient. The text is
// in the code page of the recipient.
func (s *ICQLegacyService) storeMessage(ctx context.Context, msg LegacyOfflineMessage) error {
	return s.storeMessageOf(ctx, msg.FromUIN, msg)
}

// storeMessageOf is storeMessage for a sender without an account. The message is
// kept under the given account.
func (s *ICQLegacyService) storeMessageOf(ctx context.Context, account uint32, msg LegacyOfflineMessage) error {
	charset := s.charset
	if !isASCII(msg.Message) {
		charset = s.charsetFor(ctx, msg.ToUIN)
	}
	_, err := s.offlineMessageManager.SaveMessage(ctx, state.OfflineMessage{
		Sender:    s.nameOf(account),
		Recipient: s.nameOf(msg.ToUIN),
		Sent:      msg.Timestamp.UTC(),
		Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
			ChannelID:  wire.ICBMChannelICQ,
			ScreenName: s.nameOf(msg.ToUIN).String(),
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
						UIN:         msg.FromUIN,
						MessageType: uint8(msg.MsgType),
						Flags:       icqMessageFlags(msg.MsgType),
						Message:     msg.Message,
					}),
					storeOption(charset),
				},
			},
		},
	})
	return err
}

// AckOfflineMessages acknowledges and deletes offline messages for the given UIN.
// Called after a client has received all offline messages to clear them from storage.
func (s *ICQLegacyService) AckOfflineMessages(ctx context.Context, uin uint32) error {
	screenName := s.nameOf(uin)
	return s.offlineMessageManager.DeleteMessages(ctx, screenName)
}

// AckOfflineMessagesUntil deletes the offline messages that were sent in or
// before the second of the given time.
func (s *ICQLegacyService) AckOfflineMessagesUntil(ctx context.Context, uin uint32, until time.Time) error {
	return s.offlineMessageManager.DeleteMessagesUntil(ctx, s.nameOf(uin), until)
}

// activeUser returns a user, or state.ErrNoUser for a deleted account.
func (s *ICQLegacyService) activeUser(ctx context.Context, screenName state.IdentScreenName) (*state.User, error) {
	user, err := s.userManager.User(ctx, screenName)
	if err == nil && user != nil && user.SuspendedStatus == wire.LoginErrDeletedAccount {
		return nil, state.ErrNoUser
	}
	return user, err
}

// GetFullUserInfo retrieves the complete user record including all ICQ info fields.
// This is used by V3 info packets that need home, work, and more info fields.
func (s *ICQLegacyService) GetFullUserInfo(ctx context.Context, viewerUIN uint32, uin uint32) (*state.User, error) {
	screenName := s.nameOf(uin)
	user, err := s.activeUser(ctx, screenName)
	if err != nil {
		s.logger.Debug("GetFullUserInfo failed", "uin", uin, "err", err)
		return nil, err
	}
	if user == nil {
		return nil, nil
	}
	if user.ICQInfo.Basic.EmailAddress = user.ICQEmailFor(s.nameOf(viewerUIN)); !user.ICQInfo.Basic.PublishEmail && viewerUIN != uin {
		user.ICQInfo.Basic.SecondEmail, user.ICQInfo.Basic.OldEmail = "", ""
	}
	shown := s.shownUser(uin, *user)
	return &shown, nil
}

// SearchDirectory returns the UINs of the users for whom all criteria of at
// least one alternative hold.
func (s *ICQLegacyService) SearchDirectory(ctx context.Context, alternatives [][]state.ICQDirectoryCriterion, limit int) ([]uint32, error) {
	users, err := s.userFinder.SearchICQDirectory(ctx, alternatives, limit)
	if err != nil {
		return nil, fmt.Errorf("searching directory: %w", err)
	}
	uins := make([]uint32, 0, len(users))
	for _, user := range users {
		if uin := s.legacySessionManager.numberOf(user.IdentScreenName); uin != 0 {
			uins = append(uins, uin)
		}
	}
	for _, criteria := range alternatives {
		if len(uins) >= limit {
			break
		}
		if len(criteria) != 1 || !isExactNickname(criteria[0]) {
			continue
		}
		user, err := s.findAIMUser(ctx, criteria[0].Value)
		if err != nil {
			return nil, err
		}
		if user == nil {
			continue
		}
		if uin := s.legacySessionManager.numberOf(user.IdentScreenName); !slices.Contains(uins, uin) {
			uins = append(uins, uin)
		}
	}
	return uins, nil
}

// SearchByName searches for users by nickname, first name, last name, or email.
// If email is provided, it takes priority over name-based search.
// Returns a slice of matching users.
func (s *ICQLegacyService) SearchByName(ctx context.Context, viewerUIN uint32, nick, first, last, email string) ([]LegacyUserSearchResult, error) {
	var users []state.User
	var err error

	if email != "" {
		user, findErr := s.userFinder.FindByICQEmail(ctx, email)
		if findErr == nil {
			users = []state.User{user}
		}
	} else {
		users, err = s.userFinder.FindByICQName(ctx, first, last, nick)
	}

	if err != nil {
		return nil, err
	}

	if nick != "" && first == "" && last == "" && email == "" {
		user, err := s.findAIMUser(ctx, nick)
		if err != nil {
			return nil, err
		}
		if user != nil && !slices.ContainsFunc(users, func(u state.User) bool {
			return u.IdentScreenName == user.IdentScreenName
		}) {
			users = append(users, *user)
		}
	}

	results := make([]LegacyUserSearchResult, 0, len(users))
	for _, user := range users {
		if s.legacySessionManager.numberOf(user.IdentScreenName) != 0 {
			results = append(results, *s.userToSearchResult(user, viewerUIN))
		}
	}

	return results, nil
}

// ProcessStatusChange processes a status change and returns notification targets.
// This is the service layer method for status changes that handlers call after
// parsing status change packets. It determines which users should be notified
// of the status change (users who have this user in their contact list).
//
// The method does NOT contain any protocol-specific packet building logic.
// The method does NOT directly send packets to other sessions.
// Handlers are responsible for:
// - Parsing protocol-specific status change packets into StatusChangeRequest
// - Using the returned StatusChangeResult to send notifications to each target
// - Building protocol-specific notification packets
func (s *ICQLegacyService) ProcessStatusChange(ctx context.Context, req StatusChangeRequest) (*StatusChangeResult, error) {
	result := &StatusChangeResult{
		NotifyTargets: make([]NotifyTarget, 0),
	}

	// Validate request
	if req.UIN == 0 {
		s.logger.Debug("ProcessStatusChange: invalid UIN")
		return result, nil
	}

	s.logger.Debug("ProcessStatusChange: processing status change",
		"uin", req.UIN,
		"old_status", fmt.Sprintf("0x%08X", req.OldStatus),
		"new_status", fmt.Sprintf("0x%08X", req.NewStatus),
	)

	// Get all users who have this user in their contact list
	// These are the users who should be notified of the status change
	// Use the legacy session manager's NotifyContactsOfStatus method
	session := s.legacySessionManager.GetSession(req.UIN)
	if session != nil {
		// Get all UINs that should be notified (users who have this user in their contact list)
		contactsToNotify := s.legacySessionManager.NotifyContactsOfStatus(session)
		for _, contactUIN := range contactsToNotify {
			result.NotifyTargets = append(result.NotifyTargets, NotifyTarget{
				UIN:     contactUIN,
				Version: 0, // Version will be determined by handler from session
			})
		}
	}

	// Update the legacy session's OSCAR instance status and broadcast it.
	statusSession := s.legacySessionManager.GetSession(req.UIN)
	if statusSession != nil && statusSession.Instance != nil {
		oscarStatus := mapLegacyStatusToOSCAR(req.NewStatus)
		setOSCARStatus(statusSession.Instance, oscarStatus)

		oscarSession := statusSession.Instance.Session()
		if err := s.buddyBroadcaster.BroadcastPresence(ctx, oscarSession, nil); err != nil {
			s.logger.Error("failed to broadcast status", "uin", req.UIN, "err", err)
		}
		// Users on both lists see the user only while the status is invisible.
		if both := statusSession.usersOnBothLists(); len(both) > 0 && !oscarSession.Invisible() {
			if err := s.buddyBroadcaster.BroadcastPresence(ctx, oscarSession, both); err != nil {
				s.logger.Error("failed to broadcast status", "uin", req.UIN, "err", err)
			}
		}
	}

	s.logger.Debug("ProcessStatusChange: completed",
		"uin", req.UIN,
		"notify_count", len(result.NotifyTargets),
	)

	return result, nil
}

// NotifyUserOnline broadcasts a user arrival to OSCAR clients who have
// this user as a buddy. Called after legacy login completes.
func (s *ICQLegacyService) NotifyUserOnline(ctx context.Context, uin uint32, status uint32) error {
	screenName := s.nameOf(uin)

	// Register buddy list so OSCAR's AllRelationships can discover this legacy user.
	// This mirrors what OSCAR and TOC servers do during signon.
	if err := s.buddyListRegistry.RegisterBuddyList(ctx, screenName); err != nil {
		s.logger.Error("NotifyUserOnline: failed to register buddy list", "uin", uin, "err", err)
	}

	// Update the legacy session's OSCAR instance status bitmask so that
	// session.TLVUserInfo() reflects the correct status.
	oscarStatus := mapLegacyStatusToOSCAR(status)
	onlineSession := s.legacySessionManager.GetSession(uin)
	if onlineSession != nil && onlineSession.Instance != nil {
		setOSCARStatus(onlineSession.Instance, oscarStatus)

		onlineSession.applyVisibilityLists()

		// Use the session's TLVUserInfo — same as OSCAR's SetUserInfoFields
		userInfo := onlineSession.Instance.Session().TLVUserInfo()

		if err := s.buddyBroadcaster.BroadcastBuddyArrived(ctx, screenName, userInfo); err != nil {
			s.logger.Debug("NotifyUserOnline: failed to broadcast arrival", "uin", uin, "err", err)
		}
	}

	return nil
}

// ProcessVisibilityLists applies the visible and the invisible list of a user to
// OSCAR users and tells those who see the user from now on or no longer.
func (s *ICQLegacyService) ProcessVisibilityLists(ctx context.Context, session *LegacySession) error {
	if session.Instance == nil {
		return nil
	}
	changed := session.applyVisibilityLists()
	if len(changed) == 0 {
		return nil
	}
	if err := s.buddyBroadcaster.BroadcastPresence(ctx, session.Instance.Session(), changed); err != nil {
		return fmt.Errorf("BuddyBroadcaster.BroadcastPresence: %w", err)
	}
	return nil
}

// NotifyUserOffline broadcasts a user departure to OSCAR clients who have
// this user as a buddy. Legacy clients are notified separately by the handler.
func (s *ICQLegacyService) NotifyUserOffline(ctx context.Context, uin uint32) error {
	screenName := s.nameOf(uin)

	if err := s.buddyBroadcaster.BroadcastBuddyDeparted(ctx, screenName); err != nil {
		s.logger.Debug("failed to broadcast departure", "err", err)
	}

	// Unregister buddy list so OSCAR's AllRelationships no longer includes
	// this legacy user. Mirrors OSCAR/TOC signoff behavior.
	if err := s.buddyListRegistry.UnregisterBuddyList(ctx, screenName); err != nil {
		s.logger.Error("NotifyUserOffline: failed to unregister buddy list", "uin", uin, "err", err)
	}

	return nil
}

// UpdateBasicInfo updates a user's basic profile information (nickname, name, email, etc.).
// This is used by V3/V5 handlers when processing META_SET_BASIC (0x03EA) commands.
func (s *ICQLegacyService) UpdateBasicInfo(ctx context.Context, uin uint32, info state.ICQBasicInfo) error {
	screenName := s.nameOf(uin)
	charset, err := s.firstCountryCharset(ctx, uin, info.CountryCode)
	if err != nil {
		return err
	}
	if err := s.userUpdater.SetBasicInfo(ctx, screenName, info); err != nil {
		return err
	}
	if charset != nil {
		if err := s.changeCharset(ctx, uin, charset); err != nil {
			return err
		}
	}
	if info.EmailAddress != "" && info.PublishEmail {
		s.deliverSignupNotices(ctx, uin, false)
	}
	return nil
}

// UpdateOtherEmails updates the second and the old email address of a user.
func (s *ICQLegacyService) UpdateOtherEmails(ctx context.Context, uin uint32, second, old string) error {
	return s.userUpdater.SetICQOtherEmails(ctx, s.nameOf(uin), second, old)
}

// UpdateWorkInfo updates a user's work information (company, department, position, etc.).
// This is used by V3/V5 handlers when processing META_SET_WORK (0x03F4) commands.
func (s *ICQLegacyService) UpdateWorkInfo(ctx context.Context, uin uint32, info state.ICQWorkInfo) error {
	screenName := s.nameOf(uin)
	return s.userUpdater.SetWorkInfo(ctx, screenName, info)
}

// Departments returns the list of departments. It is empty when departments are
// switched off.
func (s *ICQLegacyService) Departments(ctx context.Context) (state.ICQDepartmentList, error) {
	if !s.departmentsEnabled {
		return state.ICQDepartmentList{Version: 1}, nil
	}
	return s.departmentStore.ICQDepartments(ctx)
}

// UpdateDepartment updates the code of the department of a user and the number of
// the pager at work.
func (s *ICQLegacyService) UpdateDepartment(ctx context.Context, uin uint32, code uint32, pager string) error {
	return s.departmentStore.SetICQDepartment(ctx, s.nameOf(uin), code, pager)
}

// UpdateMoreInfo updates a user's additional profile information (homepage, birthday, languages, etc.).
// This is used by V3/V5 handlers when processing META_SET_MORE (0x03FE) commands.
func (s *ICQLegacyService) UpdateMoreInfo(ctx context.Context, uin uint32, info state.ICQMoreInfo) error {
	screenName := s.nameOf(uin)
	return s.userUpdater.SetMoreInfo(ctx, screenName, info)
}

// SetInterests saves the user's interests to the database.
// This is used by the V5 META_SET_INTERESTS (0x0410) command.
//
// Parameters:
//   - uin: The UIN of the user whose interests to update
//   - interests: The new interests to save
//
// Returns nil on success, or an error if the update fails.
func (s *ICQLegacyService) SetInterests(ctx context.Context, uin uint32, interests state.ICQInterests) error {
	screenName := s.nameOf(uin)

	if err := s.userUpdater.SetInterests(ctx, screenName, interests); err != nil {
		s.logger.Error("SetInterests: failed to update interests",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating interests: %w", err)
	}

	s.logger.Debug("SetInterests: interests updated",
		"uin", uin,
		"count", interests.Count,
	)

	return nil
}

// SetAffiliations saves the user's affiliations to the database.
// This is used by the V5 META_SET_AFFILIATIONS (0x041A) command.
//
// Parameters:
//   - uin: The UIN of the user whose affiliations to update
//   - affiliations: The new affiliations to save
//
// Returns nil on success, or an error if the update fails.
func (s *ICQLegacyService) SetAffiliations(ctx context.Context, uin uint32, affiliations state.ICQAffiliations) error {
	screenName := s.nameOf(uin)

	if err := s.userUpdater.SetAffiliations(ctx, screenName, affiliations); err != nil {
		s.logger.Error("SetAffiliations: failed to update affiliations",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating affiliations: %w", err)
	}

	s.logger.Debug("SetAffiliations: affiliations updated",
		"uin", uin,
		"past_count", affiliations.PastCount,
		"current_count", affiliations.CurrentCount,
	)

	return nil
}

// UpdatePermissions updates a user's permission settings (auth required, web aware, etc.).
// This is used by V3/V5 handlers when processing permission-related commands.
func (s *ICQLegacyService) UpdatePermissions(ctx context.Context, uin uint32, info state.ICQPermissions) error {
	screenName := s.nameOf(uin)
	return s.userUpdater.SetPermissions(ctx, screenName, info)
}

// CatalogEntries returns the entries of a list that clients load from the
// server, with the deleted ones.
func (s *ICQLegacyService) CatalogEntries(ctx context.Context, catalog state.ICQCatalog) ([]state.ICQCatalogEntry, error) {
	return s.catalogRetriever.ICQCatalogEntries(ctx, catalog)
}

// SaveUsageReport stores a usage report if the server collects them.
func (s *ICQLegacyService) SaveUsageReport(ctx context.Context, report state.ICQUsageReport) error {
	if s.usageReportStore == nil {
		return nil
	}
	report.Received = s.timeNow()
	return s.usageReportStore.SaveICQUsageReport(ctx, report)
}

// Unregister closes the account of a user whose password is given. The account
// gets the status "deleted": it can't log in and is not found in searches, but
// its data is kept and its UIN is not given to another user.
func (s *ICQLegacyService) Unregister(ctx context.Context, uin uint32, password string) error {
	valid, err := s.checkPassword(ctx, uin, password)
	if err != nil {
		return fmt.Errorf("validating credentials: %w", err)
	}
	if !valid {
		return errors.New("invalid password")
	}
	if err := s.accountManager.UpdateSuspendedStatus(ctx, wire.LoginErrDeletedAccount, s.nameOf(uin)); err != nil {
		return fmt.Errorf("closing account: %w", err)
	}
	s.logger.Info("account unregistered", "uin", uin)
	return nil
}

// SetNotes saves the user's notes to the database.
// This is used by the V3 SET_NOTES (0x0596) command.
//
// Parameters:
//   - uin: The UIN of the user whose notes to update
//   - notes: The new notes content to save
//
// Returns nil on success, or an error if the update fails.
func (s *ICQLegacyService) SetNotes(ctx context.Context, uin uint32, notes string) error {
	screenName := s.nameOf(uin)

	userNotes := state.ICQUserNotes{
		Notes: notes,
	}

	if err := s.userUpdater.SetUserNotes(ctx, screenName, userNotes); err != nil {
		s.logger.Error("SetNotes: failed to update notes",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating notes: %w", err)
	}

	s.logger.Debug("SetNotes: notes updated",
		"uin", uin,
		"notes_len", len(notes),
	)

	return nil
}

// SetPassword changes the user's password.
// This is used by the V3 SET_PASSWORD (0x049C) command.
// The old password is validated unless oldPassword is empty.
//
// Parameters:
//   - uin: The UIN of the user whose password to change
//   - oldPassword: The current password (empty to skip validation)
//   - newPassword: The new password to set
//
// Returns nil on success, or an error if validation fails or update fails.
func (s *ICQLegacyService) SetPassword(ctx context.Context, uin uint32, oldPassword, newPassword string) error {
	screenName := s.nameOf(uin)

	// If old password is provided, validate it first
	if oldPassword != "" {
		valid, err := s.checkPassword(ctx, uin, oldPassword)
		if err != nil {
			s.logger.Error("SetPassword: failed to validate old password",
				"uin", uin,
				"err", err,
			)
			return fmt.Errorf("validating old password: %w", err)
		}
		if !valid {
			s.logger.Info("SetPassword: old password validation failed",
				"uin", uin,
			)
			return errors.New("invalid old password")
		}
	}

	// Update the password using AccountManager
	if err := s.accountManager.SetUserPassword(ctx, screenName, newPassword); err != nil {
		s.logger.Error("SetPassword: failed to update password",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating password: %w", err)
	}

	if err := s.userUpdater.ClearICQPasswordChange(ctx, screenName); err != nil {
		return err
	}

	s.logger.Info("SetPassword: password updated successfully",
		"uin", uin,
	)

	return nil
}

// SetAuthMode sets whether authorization is required to add the user to a contact list.
// This is used by the V3 SET_AUTH (0x0514) command.
//
// When authRequired is true, other users must request authorization before adding
// this user to their contact list. The auth mode is stored in the user's
// ICQPermissions.AuthRequired field.
//
// Parameters:
//   - uin: The UIN of the user whose auth mode to set
//   - authRequired: true if authorization is required, false otherwise
//
// Returns nil on success, or an error if the update fails.
func (s *ICQLegacyService) SetAuthMode(ctx context.Context, uin uint32, authRequired bool) error {
	screenName := s.nameOf(uin)

	// Get current user to preserve other permission settings
	user, err := s.userManager.User(ctx, screenName)
	if err != nil {
		s.logger.Error("SetAuthMode: failed to get user",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("getting user: %w", err)
	}
	if user == nil {
		s.logger.Error("SetAuthMode: user not found",
			"uin", uin,
		)
		return errors.New("user not found")
	}

	// Update the auth mode while preserving other permission settings
	permissions := user.ICQInfo.Permissions
	permissions.AuthRequired = authRequired

	if err := s.userUpdater.SetPermissions(ctx, screenName, permissions); err != nil {
		s.logger.Error("SetAuthMode: failed to update permissions",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating permissions: %w", err)
	}

	s.logger.Debug("SetAuthMode: auth mode updated",
		"uin", uin,
		"auth_required", authRequired,
	)

	return nil
}

// SetHomepageCategory saves the user's homepage category to the database.
// This is used by the V5 META_SET_HPCAT (0x0442) command.
//
// Parameters:
//   - uin: The UIN of the user whose homepage category to update
//   - hpcat: The new homepage category to save
//
// Returns nil on success, or an error if the update fails.
func (s *ICQLegacyService) SetHomepageCategory(ctx context.Context, uin uint32, hpcat state.ICQHomepageCategory) error {
	screenName := s.nameOf(uin)

	if err := s.userUpdater.SetHomepageCategory(ctx, screenName, hpcat); err != nil {
		s.logger.Error("SetHomepageCategory: failed to update homepage category",
			"uin", uin,
			"err", err,
		)
		return fmt.Errorf("updating homepage category: %w", err)
	}

	s.logger.Debug("SetHomepageCategory: homepage category updated",
		"uin", uin,
		"enabled", hpcat.Enabled,
		"index", hpcat.Index,
		"description", hpcat.Description,
	)

	return nil
}

// userToSearchResult converts a state.User to a LegacyUserSearchResult,
// populating basic profile fields and checking online status.
func (s *ICQLegacyService) userToSearchResult(user state.User, viewerUIN uint32) *LegacyUserSearchResult {
	uin := s.legacySessionManager.numberOf(user.IdentScreenName)
	screenName := user.IdentScreenName
	user = s.shownUser(uin, user)

	nickname := user.ICQInfo.Basic.Nickname
	// Use UIN as fallback nickname if not set
	if nickname == "" {
		nickname = user.IdentScreenName.String()
	}

	result := &LegacyUserSearchResult{
		UIN:       uin,
		Nickname:  nickname,
		FirstName: user.ICQInfo.Basic.FirstName,
		LastName:  user.ICQInfo.Basic.LastName,
		Email:     user.ICQEmailFor(s.nameOf(viewerUIN)),
		Gender:    uint8(user.ICQInfo.More.Gender),
		Age:       uint8(user.Age(s.timeNow)),
	}

	// Check if user is online
	session := s.sessionRetriever.RetrieveSession(screenName)
	if session != nil {
		result.Online = true
		result.Status = ICQLegacyStatusOnline
	}

	return result
}

// setOSCARStatus sets the status of an OSCAR session and marks the user as away
// for AIM clients if the status is one of the away kinds.
func setOSCARStatus(instance *state.SessionInstance, status uint32) {
	const unavailable = wire.OServiceUserStatusAway | wire.OServiceUserStatusBusy |
		wire.OServiceUserStatusDND | wire.OServiceUserStatusOut
	instance.SetUserStatusBitmask(status)
	if status&unavailable != 0 {
		instance.SetUserInfoFlag(wire.OServiceUserFlagUnavailable)
	} else {
		instance.ClearUserInfoFlag(wire.OServiceUserFlagUnavailable)
	}
}

// mapLegacyStatusToOSCAR converts a legacy ICQ status value to the equivalent
// OSCAR status flags used by the AIM/OSCAR protocol.
func mapLegacyStatusToOSCAR(legacyStatus uint32) uint32 {
	oscarStatus := wire.OServiceUserStatusAvailable
	switch {
	case legacyStatus&ICQLegacyStatusDND != 0:
		oscarStatus = wire.OServiceUserStatusAway | wire.OServiceUserStatusDND | wire.OServiceUserStatusBusy
	case legacyStatus&ICQLegacyStatusOccupied != 0:
		oscarStatus = wire.OServiceUserStatusAway | wire.OServiceUserStatusBusy
	case legacyStatus&ICQLegacyStatusNA != 0:
		oscarStatus = wire.OServiceUserStatusAway | wire.OServiceUserStatusOut
	case legacyStatus&ICQLegacyStatusAway != 0:
		oscarStatus = wire.OServiceUserStatusAway
	case legacyStatus&ICQLegacyStatusFFC != 0:
		oscarStatus = wire.OServiceUserStatusChat
	}

	if legacyStatus&ICQLegacyStatusInvisible != 0 {
		oscarStatus |= wire.OServiceUserStatusInvisible
	}
	if legacyStatus&ICQLegacyStatusFlagWebAware != 0 {
		oscarStatus |= wire.OServiceUserStatusWebAware
	}
	if legacyStatus&ICQLegacyStatusFlagHideIP != 0 {
		oscarStatus |= wire.OServiceUserStatusHideIP
	}
	if legacyStatus&ICQLegacyStatusFlagBirthday != 0 {
		oscarStatus |= wire.OServiceUserStatusBirthday
	}
	if legacyStatus&ICQLegacyStatusFlagDCAuth != 0 {
		oscarStatus |= wire.OServiceUserStatusDirectRequireAuth
	}

	return oscarStatus
}
