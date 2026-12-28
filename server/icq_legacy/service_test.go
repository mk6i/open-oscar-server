package icq_legacy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/time/rate"
)

// Once a client address has used up its login attempts, logins from it fail
// without a password check, whichever login path they take. A login right
// after a passed ValidateCredentials for the same address and UIN doesn't
// count as another attempt.
func TestICQLegacyService_loginRateLimit(t *testing.T) {
	otherAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.8"), Port: 4000}
	sameIPOtherPort := &net.UDPAddr{IP: testClientAddr.IP, Port: testClientAddr.Port + 1}
	type attempt struct {
		authenticate bool // AuthenticateUser instead of ValidateCredentials
		addr         *net.UDPAddr
		uin          uint32 // 12345 if zero
		passwordOK   bool
		wantChecked  bool
	}
	tests := []struct {
		name     string
		attempts []attempt
	}{
		{
			name: "AuthenticateUser",
			attempts: []attempt{
				{authenticate: true, addr: testClientAddr, wantChecked: true},
				{authenticate: true, addr: testClientAddr, wantChecked: false},
			},
		},
		{
			name: "ValidateCredentials",
			attempts: []attempt{
				{addr: testClientAddr, wantChecked: true},
				{addr: testClientAddr, wantChecked: false},
			},
		},
		{
			name: "both paths share an address's attempts",
			attempts: []attempt{
				{addr: testClientAddr, wantChecked: true},
				{authenticate: true, addr: testClientAddr, wantChecked: false},
			},
		},
		{
			name: "another address still gets its attempts",
			attempts: []attempt{
				{addr: testClientAddr, wantChecked: true},
				{addr: testClientAddr, wantChecked: false},
				{authenticate: true, addr: otherAddr, wantChecked: true},
			},
		},
		{
			name: "a login after a passed check is not another attempt",
			attempts: []attempt{
				{addr: testClientAddr, passwordOK: true, wantChecked: true},
				{authenticate: true, addr: testClientAddr, wantChecked: true},
				{authenticate: true, addr: testClientAddr, wantChecked: false},
			},
		},
		{
			name: "a passed check doesn't cover another UIN",
			attempts: []attempt{
				{addr: testClientAddr, passwordOK: true, wantChecked: true},
				{authenticate: true, addr: testClientAddr, uin: 54321, wantChecked: false},
			},
		},
		{
			name: "a passed check doesn't cover another port on the same IP",
			attempts: []attempt{
				{addr: testClientAddr, passwordOK: true, wantChecked: true},
				{authenticate: true, addr: sameIPOtherPort, wantChecked: false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authSvc := newMockAuthService(t)
			svc := NewICQLegacyService(
				authSvc,
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				NewIPRateLimiter(rate.Every(time.Hour), 1),
				true,
				slog.Default(),
			)

			for i, a := range tt.attempts {
				uin := a.uin
				if uin == 0 {
					uin = 12345
				}
				if a.wantChecked {
					block := wire.TLVRestBlock{
						TLVList: []wire.TLV{
							wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrInvalidPassword),
						},
					}
					if a.passwordOK {
						block = wire.TLVRestBlock{}
					}
					authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
						Return(block, nil).Once()
				}
				if a.authenticate {
					got, err := svc.AuthenticateUser(context.Background(), a.addr, AuthRequest{UIN: uin, Password: "guess"})
					assert.NoError(t, err)
					assert.False(t, got.Success, "attempt %d", i)
					assert.Equal(t, uint16(0x0001), got.ErrorCode, "attempt %d", i)
				} else {
					ok, err := svc.ValidateCredentials(context.Background(), a.addr, uin, "guess")
					assert.NoError(t, err)
					assert.Equal(t, a.passwordOK, ok, "attempt %d", i)
				}
			}
		})
	}
}

func TestICQLegacyService_AuthenticateUser(t *testing.T) {
	password := "secret123"
	authCookie := []byte("auth-cookie")
	screenName := state.DisplayScreenName("12345")
	serverCookie := state.ServerCookie{ScreenName: screenName}
	oscarSession := newTestOSCARInstance(screenName)
	successBlock := wire.TLVRestBlock{
		TLVList: []wire.TLV{
			wire.NewTLVBE(wire.LoginTLVTagsAuthorizationCookie, authCookie),
		},
	}

	tests := []struct {
		name       string
		setupAuth  func(*mockAuthService)
		req        AuthRequest
		wantResult *AuthResult
		wantErr    error
	}{
		{
			name: "valid credentials",
			req: AuthRequest{
				UIN:      12345,
				Password: password,
				Version:  ICQLegacyVersionV5,
			},
			setupAuth: func(authSvc *mockAuthService) {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(successBlock, nil)
				authSvc.EXPECT().CrackCookie(authCookie).
					Return(serverCookie, time.Now().Add(time.Minute), nil)
				authSvc.EXPECT().RegisterBOSSession(mock.Anything, serverCookie, mock.Anything).
					Return(oscarSession, nil)
			},
			wantResult: &AuthResult{
				Success:   true,
				ErrorCode: 0,
			},
		},
		{
			name: "bad password",
			req: AuthRequest{
				UIN:      12345,
				Password: "wrongpass",
				Version:  ICQLegacyVersionV5,
			},
			setupAuth: func(authSvc *mockAuthService) {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(wire.TLVRestBlock{
						TLVList: []wire.TLV{
							wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrInvalidPassword),
						},
					}, nil)
			},
			wantResult: &AuthResult{
				Success:   false,
				ErrorCode: 0x0001,
			},
		},
		{
			name: "user not found",
			req: AuthRequest{
				UIN:      99999,
				Password: password,
				Version:  ICQLegacyVersionV5,
			},
			setupAuth: func(authSvc *mockAuthService) {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(wire.TLVRestBlock{
						TLVList: []wire.TLV{
							wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrICQUserErr),
						},
					}, nil)
			},
			wantResult: &AuthResult{
				Success:   false,
				ErrorCode: 0x0002,
			},
		},
		{
			name: "missing UIN (UIN=0)",
			req: AuthRequest{
				UIN:      0,
				Password: password,
			},
			wantResult: &AuthResult{
				Success:   false,
				ErrorCode: 0x0002,
			},
		},
		{
			name: "no password hash",
			req: AuthRequest{
				UIN:      12345,
				Password: password,
				Version:  ICQLegacyVersionV5,
			},
			setupAuth: func(authSvc *mockAuthService) {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(wire.TLVRestBlock{
						TLVList: []wire.TLV{
							wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrInvalidPassword),
						},
					}, nil)
			},
			wantResult: &AuthResult{
				Success:   false,
				ErrorCode: 0x0001,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			authSvc := newMockAuthService(t)
			if tc.setupAuth != nil {
				tc.setupAuth(authSvc)
			}

			svc := NewICQLegacyService(
				authSvc,
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			got, err := svc.AuthenticateUser(context.Background(), testClientAddr, tc.req)

			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.wantResult.Success, got.Success)
			assert.Equal(t, tc.wantResult.ErrorCode, got.ErrorCode)
			if tc.wantResult.Success {
				assert.NotEmpty(t, got.SessionID)
				assert.Same(t, oscarSession, got.oscarSession)
			}
		})
	}
}

func TestICQLegacyService_ProcessMessage(t *testing.T) {
	const from, to = uint32(11111), uint32(22222)
	card := pluginSeparator + string(v3Bytes(t, v5Card))
	errStore := errors.New("store")

	tests := []struct {
		name      string
		legacy    bool
		oscar     bool
		msgType   uint16
		text      string
		wantType  uint8
		wantFlags uint8
		wantText  string
		reply     *wire.SNACMessage
		err       error
	}{
		{name: "legacy recipient", legacy: true, msgType: ICQLegacyMsgText, text: "hello", wantType: 1, wantText: "hello"},
		{name: "several recipients", legacy: true, msgType: ICQLegacyMsgURL | multiRecipientFlag, text: "a\xfeb", wantType: 4, wantFlags: 0x80, wantText: "a\xfeb"},
		{name: "plugin message to a legacy recipient", legacy: true, msgType: ICQLegacyMsgPlugin, text: card, wantType: 26, wantText: card},
		{name: "plugin message to an OSCAR recipient", oscar: true, msgType: ICQLegacyMsgPlugin, text: card, wantType: 1, wantText: pluginText(card)},
		{name: "plugin message that is stored", msgType: ICQLegacyMsgPlugin, text: card, wantType: 26, wantText: card},
		{name: "unknown type", legacy: true, msgType: 300, text: "a\xfeb", wantType: 1, wantText: "a\r\nb"},
		{name: "blocked", legacy: true, msgType: ICQLegacyMsgText, text: "hello", wantType: 1, wantText: "hello",
			reply: &wire.SNACMessage{Body: wire.SNACError{Code: wire.ErrorCodeInLocalPermitDeny}}},
		{name: "error", msgType: ICQLegacyMsgText, text: "hello", wantType: 1, wantText: "hello", err: errStore},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sender := newTestLegacySession(from, legacySessionOptOSCARSess)
			sessions := map[uint32]*LegacySession{from: sender}
			if tc.legacy {
				sessions[to] = newTestLegacySession(to)
			}
			var oscarSession *state.Session
			if tc.oscar {
				oscarSession = newTestOSCARInstance("22222").Session()
			}
			retriever := newMockSessionRetriever(t)
			retriever.EXPECT().RetrieveSession(uinScreenName(to)).Return(oscarSession).Maybe()
			users := newMockUserManager(t)
			users.EXPECT().User(mock.Anything, uinScreenName(to)).Return(&state.User{}, nil).Maybe()
			icbm := newMockICBMService(t)
			icbm.EXPECT().ChannelMsgToHost(mock.Anything, sender.Instance, wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMChannelMsgToHost,
			}, wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "22222",
				TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
					wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
						UIN: from, MessageType: tc.wantType, Flags: tc.wantFlags, Message: tc.wantText,
					}),
					wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
				}},
			}).Return(tc.reply, tc.err).Once()

			svc := &ICQLegacyService{
				icbmService:          icbm,
				sessionRetriever:     retriever,
				userManager:          users,
				legacySessionManager: &LegacySessionManager{sessions: sessions},
				logger:               slog.Default(),
			}
			err := svc.ProcessMessage(context.Background(), sender, MessageRequest{
				FromUIN: from, ToUIN: to, MsgType: tc.msgType, Message: tc.text,
			})
			assert.ErrorIs(t, err, tc.err)
		})
	}

	t.Run("login not complete", func(t *testing.T) {
		svc := &ICQLegacyService{logger: slog.Default()}
		assert.Error(t, svc.ProcessMessage(context.Background(), &LegacySession{UIN: from}, MessageRequest{FromUIN: from, ToUIN: to}))
	})
	t.Run("no number", func(t *testing.T) {
		svc := &ICQLegacyService{logger: slog.Default()}
		assert.NoError(t, svc.ProcessMessage(context.Background(), nil, MessageRequest{FromUIN: from}))
		assert.NoError(t, svc.ProcessMessage(context.Background(), nil, MessageRequest{ToUIN: to}))
	})
}

func TestICQLegacyService_ProcessContactList(t *testing.T) {
	tests := []struct {
		name       string
		mockParams mockParams
		req        ContactListRequest
		legacyMgr  *LegacySessionManager
		wantResult *ContactListResult
	}{
		{
			name: "mixed online/offline contacts",
			req: ContactListRequest{
				UIN:      11111,
				Contacts: []uint32{22222, 33333},
			},
			mockParams: mockParams{
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("22222"),
							result:     nil, // not on OSCAR either
						},
						{
							screenName: state.NewIdentScreenName("33333"),
							result:     newTestOSCARInstance("33333").Session(), // online via OSCAR
						},
					},
				},
			},
			legacyMgr: &LegacySessionManager{
				sessions: make(map[uint32]*LegacySession),
			},
			wantResult: &ContactListResult{
				OnlineContacts: []ContactStatus{
					{UIN: 22222, Online: false, Status: 0},
					{UIN: 33333, Online: true, Status: ICQLegacyStatusOnline},
				},
			},
		},
		{
			name: "empty list",
			req: ContactListRequest{
				UIN:      11111,
				Contacts: []uint32{},
			},
			legacyMgr: &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
			wantResult: &ContactListResult{
				OnlineContacts: []ContactStatus{},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			for _, p := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(p.screenName).
					Return(p.result)
			}

			buddySvc := newMockBuddyService(t)
			if len(tc.req.Contacts) > 0 {
				buddySvc.EXPECT().
					AddBuddies(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil, nil).
					Once()
			}
			preAuthorizer := newMockContactPreAuthorizer(t)
			for _, uin := range tc.req.Contacts {
				preAuthorizer.EXPECT().
					RecordPreAuth(mock.Anything, uinScreenName(uin), state.NewIdentScreenName("11111")).
					Return(nil).
					Once()
			}
			relationships := newMockRelationshipFetcher(t)
			relationships.EXPECT().
				Relationship(mock.Anything, state.NewIdentScreenName("11111"), mock.Anything).
				Return(state.Relationship{}, nil).
				Maybe()

			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				sessionRetriever,
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				buddySvc,
				newMockICBMService(t),
				preAuthorizer,
				relationships,
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				tc.legacyMgr,
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			var instance *state.SessionInstance
			if tc.req.UIN != 0 {
				instance = newTestOSCARInstance(state.DisplayScreenName(strconv.FormatUint(uint64(tc.req.UIN), 10)))
			}

			got, err := svc.ProcessContactList(context.Background(), instance, tc.req)

			assert.NoError(t, err)
			assert.Equal(t, len(tc.wantResult.OnlineContacts), len(got.OnlineContacts))
			for i, want := range tc.wantResult.OnlineContacts {
				assert.Equal(t, want.UIN, got.OnlineContacts[i].UIN)
				assert.Equal(t, want.Online, got.OnlineContacts[i].Online)
				if want.Online {
					assert.Equal(t, want.Status, got.OnlineContacts[i].Status)
				}
			}
		})
	}
}

func TestICQLegacyService_authorizationMissing(t *testing.T) {
	rejection := &wire.SNACMessage{Body: wire.SNAC_0x03_0x0A_BuddyRejectNotification{
		Buddies: []struct {
			ScreenName string `oscar:"len_prefix=uint8"`
		}{{ScreenName: "22222"}},
	}}
	newService := func(t *testing.T, accepted ...uint32) (*ICQLegacyService, *LegacySession) {
		viewer := newTestLegacySession(11111)
		viewer.SetContactList([]uint32{22222, 33333})
		preAuthorizer := newMockContactPreAuthorizer(t)
		for _, uin := range accepted {
			preAuthorizer.EXPECT().RecordPreAuth(mock.Anything, uinScreenName(uin), uinScreenName(11111)).Return(nil).Once()
		}
		buddies := newMockBuddyService(t)
		buddies.EXPECT().AddBuddies(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(rejection, nil).Once()
		return &ICQLegacyService{
			buddyService:         buddies,
			contactPreAuthorizer: preAuthorizer,
			legacySessionManager: &LegacySessionManager{sessions: map[uint32]*LegacySession{
				11111: viewer, 22222: newTestLegacySession(22222), 33333: newTestLegacySession(33333),
			}},
			logger: slog.Default(),
		}, viewer
	}

	t.Run("contact list", func(t *testing.T) {
		svc, viewer := newService(t, 33333)
		got, err := svc.ProcessContactList(context.Background(), viewer.Instance, ContactListRequest{UIN: 11111, Contacts: []uint32{22222, 33333}})
		assert.NoError(t, err)
		assert.Equal(t, []ContactStatus{{UIN: 22222, AuthRequired: true}, {UIN: 33333, Online: true}}, got.OnlineContacts)
		assert.Equal(t, []uint32{33333}, viewer.GetContactList())
		assert.Empty(t, svc.legacySessionManager.VisibleWatchers(svc.legacySessionManager.GetSession(22222)))
	})
	t.Run("added contact", func(t *testing.T) {
		svc, viewer := newService(t)
		got, err := svc.ProcessUserAdd(context.Background(), viewer.Instance, UserAddRequest{FromUIN: 11111, TargetUIN: 22222})
		assert.NoError(t, err)
		assert.Equal(t, &UserAddResult{AuthRequired: true}, got)
		assert.False(t, viewer.IsContact(22222))
	})
}

func TestICQLegacyService_oscarUserVisibleTo(t *testing.T) {
	owner, viewer := state.NewIdentScreenName("22222"), state.NewIdentScreenName("11111")
	online := newTestOSCARInstance("22222").Session()
	invisible := newTestOSCARInstance("22222")
	invisible.SetUserStatusBitmask(wire.OServiceUserStatusInvisible)

	tests := []struct {
		name         string
		session      *state.Session
		blocksViewer bool
		want         bool
	}{
		{name: "online", session: online, want: true},
		{name: "offline"},
		{name: "invisible", session: invisible.Session()},
		{name: "viewer blocked", session: online, blocksViewer: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			relationships := newMockRelationshipFetcher(t)
			relationships.EXPECT().Relationship(mock.Anything, viewer, owner).
				Return(state.Relationship{BlocksYou: tc.blocksViewer}, nil).Maybe()

			svc := &ICQLegacyService{relationshipFetcher: relationships, logger: slog.Default()}
			assert.Equal(t, tc.want, svc.oscarUserVisibleTo(context.Background(), tc.session, 22222, 11111))
		})
	}
}

func TestICQLegacyService_ProcessMessage_recordsGrant(t *testing.T) {
	for _, msgType := range []uint16{ICQLegacyMsgAuthGrant, ICQLegacyMsgAuthGrant | multiRecipientFlag} {
		preAuthorizer := newMockContactPreAuthorizer(t)
		preAuthorizer.EXPECT().
			RecordPreAuth(mock.Anything, state.NewIdentScreenName("11111"), state.NewIdentScreenName("22222")).
			Return(nil).
			Once()
		icbm := newMockICBMService(t)
		icbm.EXPECT().ChannelMsgToHost(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Once()
		svc := &ICQLegacyService{
			icbmService:          icbm,
			contactPreAuthorizer: preAuthorizer,
			legacySessionManager: &LegacySessionManager{sessions: map[uint32]*LegacySession{22222: newTestLegacySession(22222)}},
			logger:               slog.Default(),
		}
		err := svc.ProcessMessage(context.Background(), newTestLegacySession(11111, legacySessionOptOSCARSess), MessageRequest{
			FromUIN: 11111, ToUIN: 22222, MsgType: msgType,
		})
		assert.NoError(t, err)
	}
}

func TestICQLegacyService_GetOfflineMessages_unicode(t *testing.T) {
	frags, err := wire.ICBMFragmentListUnicode("Привіт")
	assert.NoError(t, err)
	messages := newMockOfflineMessageManager(t)
	messages.EXPECT().RetrieveMessages(mock.Anything, state.NewIdentScreenName("12345")).Return([]state.OfflineMessage{{
		Sender: state.NewIdentScreenName("99999"),
		Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
			ChannelID:    wire.ICBMChannelIM,
			TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)}},
		},
	}}, nil)

	watches := newMockSignupWatchStore(t)
	watches.EXPECT().ICQSignupMatches(mock.Anything, uint32(12345)).Return(nil, nil)
	users := newMockUserManager(t)
	users.EXPECT().User(mock.Anything, state.NewIdentScreenName("12345")).Return(&state.User{}, nil)
	svc := &ICQLegacyService{
		offlineMessageManager: messages, signupWatchStore: watches, userManager: users,
		legacySessionManager: &LegacySessionManager{}, charset: charmap.Windows1251, logger: slog.Default(),
	}
	got, err := svc.GetOfflineMessages(context.Background(), 12345)
	assert.NoError(t, err)
	assert.Equal(t, "\xcf\xf0\xe8\xe2\xb3\xf2", got[0].Message)
}

func TestICQLegacyService_ProcessStatusChange(t *testing.T) {
	tests := []struct {
		name        string
		mockParams  mockParams
		req         StatusChangeRequest
		legacyMgr   *LegacySessionManager
		wantTargets int
	}{
		{
			name: "status change with notification targets",
			req: StatusChangeRequest{
				UIN:       11111,
				OldStatus: ICQLegacyStatusOnline,
				NewStatus: ICQLegacyStatusAway,
			},
			legacyMgr: &LegacySessionManager{
				sessions: map[uint32]*LegacySession{
					11111: newTestLegacySession(11111, legacySessionOptContactList([]uint32{22222})),
					22222: newTestLegacySession(22222, legacySessionOptContactList([]uint32{11111})),
				},
			},
			wantTargets: 1,
		},
		{
			name: "no targets - session not found",
			req: StatusChangeRequest{
				UIN:       99999,
				OldStatus: ICQLegacyStatusOnline,
				NewStatus: ICQLegacyStatusAway,
			},
			legacyMgr:   &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
			wantTargets: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				tc.legacyMgr,
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			got, err := svc.ProcessStatusChange(context.Background(), tc.req)

			assert.NoError(t, err)
			assert.Len(t, got.NotifyTargets, tc.wantTargets)
		})
	}
}

func TestICQLegacyService_GetFullUserInfo(t *testing.T) {
	tests := []struct {
		name         string
		viewerUIN    uint32
		userMissing  bool
		publishEmail bool
		wantEmail    string
	}{
		{
			name:         "published email shown to another user",
			viewerUIN:    11111,
			publishEmail: true,
			wantEmail:    "john@example.com",
		},
		{
			name:         "unpublished email hidden from another user",
			viewerUIN:    11111,
			publishEmail: false,
			wantEmail:    "",
		},
		{
			name:         "unpublished email shown to its owner",
			viewerUIN:    12345,
			publishEmail: false,
			wantEmail:    "john@example.com",
		},
		{
			name:        "user not found",
			viewerUIN:   11111,
			userMissing: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var user *state.User
			if !tc.userMissing {
				user = &state.User{
					IdentScreenName: state.NewIdentScreenName("12345"),
					ICQInfo: state.ICQInfo{
						Basic: state.ICQBasicInfo{
							EmailAddress: "john@example.com",
							SecondEmail:  "john@example.com",
							OldEmail:     "john@example.com",
							PublishEmail: tc.publishEmail,
						},
					},
				}
			}
			userManager := newMockUserManager(t)
			userManager.EXPECT().
				User(matchContext(), state.NewIdentScreenName("12345")).
				Return(user, nil)

			svc := NewICQLegacyService(
				newMockAuthService(t),
				userManager,
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			got, err := svc.GetFullUserInfo(context.Background(), tc.viewerUIN, 12345)
			assert.NoError(t, err)
			if tc.userMissing {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, tc.wantEmail, got.ICQInfo.Basic.EmailAddress)
			assert.Equal(t, tc.wantEmail, got.ICQInfo.Basic.SecondEmail)
			assert.Equal(t, tc.wantEmail, got.ICQInfo.Basic.OldEmail)
		})
	}
}

func TestICQLegacyService_SearchByName(t *testing.T) {
	tests := []struct {
		name       string
		mockParams mockParams
		nick       string
		first      string
		last       string
		email      string
		wantCount  int
	}{
		{
			name:  "matches by name",
			first: "John",
			last:  "Doe",
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByICQNameParams: findByICQNameParams{
						{
							firstName: "John",
							lastName:  "Doe",
							nickName:  "",
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("12345"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											Nickname:  "JD",
											FirstName: "John",
											LastName:  "Doe",
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("12345"),
							result:     nil,
						},
					},
				},
			},
			wantCount: 1,
		},
		{
			name:  "matches by email",
			email: "john@example.com",
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByICQEmailParams: findByICQEmailParams{
						{
							email: "john@example.com",
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("12345"),
								ICQInfo: state.ICQInfo{
									Basic: state.ICQBasicInfo{
										Nickname:     "JD",
										EmailAddress: "john@example.com",
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("12345"),
							result:     nil,
						},
					},
				},
			},
			wantCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, p := range tc.mockParams.findByICQNameParams {
				userFinder.EXPECT().
					FindByICQName(matchContext(), p.firstName, p.lastName, p.nickName).
					Return(p.result, p.err)
			}
			for _, p := range tc.mockParams.findByICQEmailParams {
				userFinder.EXPECT().
					FindByICQEmail(matchContext(), p.email).
					Return(p.result, p.err)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, p := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(p.screenName).
					Return(p.result)
			}

			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				sessionRetriever,
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				userFinder,
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			got, err := svc.SearchByName(context.Background(), 11111, tc.nick, tc.first, tc.last, tc.email)

			assert.NoError(t, err)
			assert.Len(t, got, tc.wantCount)
		})
	}
}

func TestICQLegacyService_GetOfflineMessages(t *testing.T) {
	fixedTime := time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)

	tests := []struct {
		name       string
		mockParams mockParams
		uin        uint32
		wantCount  int
	}{
		{
			name: "messages exist",
			uin:  12345,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recip: state.NewIdentScreenName("12345"),
							messages: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("99999"),
									Recipient: state.NewIdentScreenName("12345"),
									Sent:      fixedTime,
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: func() wire.TLVList {
												frags, _ := wire.ICBMFragmentListASCII("hello offline")
												return wire.TLVList{
													wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags),
												}
											}(),
										},
									},
								},
							},
						},
					},
				},
			},
			wantCount: 1,
		},
		{
			name: "no messages",
			uin:  12345,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recip:    state.NewIdentScreenName("12345"),
							messages: []state.OfflineMessage{},
						},
					},
				},
			},
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			offlineMsgMgr := newMockOfflineMessageManager(t)
			watches := newMockSignupWatchStore(t)
			watches.EXPECT().ICQSignupMatches(matchContext(), tc.uin).Return(nil, nil)
			for _, p := range tc.mockParams.retrieveMessagesParams {
				offlineMsgMgr.EXPECT().
					RetrieveMessages(matchContext(), p.recip).
					Return(p.messages, p.err)
			}

			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				offlineMsgMgr,
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				watches,
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			got, err := svc.GetOfflineMessages(context.Background(), tc.uin)

			assert.NoError(t, err)
			assert.Len(t, got, tc.wantCount)
			if tc.wantCount > 0 {
				assert.Equal(t, uint32(99999), got[0].FromUIN)
				assert.Equal(t, tc.uin, got[0].ToUIN)
			}
		})
	}
}

func TestICQLegacyService_RegisterNewUser(t *testing.T) {
	tests := []struct {
		name string
		// createAccountErr is the error returned by account creation
		createAccountErr error
		wantUIN          uint32
		wantErr          error
	}{
		{
			name:    "success",
			wantUIN: 100000,
		},
		{
			name:             "account creation fails",
			createAccountErr: state.ErrPasswordInvalid,
			wantErr:          state.ErrPasswordInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			userManager := newMockUserManager(t)
			// generateNewUIN calls User() to find an available UIN.
			// Return nil (available) for the first UIN checked (100000).
			userManager.EXPECT().
				User(matchContext(), state.NewIdentScreenName(strconv.FormatUint(100000, 10))).
				Return(nil, nil)

			createAccount := func(ctx context.Context, screenName state.DisplayScreenName, password string) error {
				assert.Equal(t, state.DisplayScreenName("100000"), screenName)
				assert.Equal(t, "secret12", password)
				return tc.createAccountErr
			}

			svc := NewICQLegacyService(
				newMockAuthService(t),
				userManager,
				newMockAccountManager(t),
				createAccount,
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			uin, err := svc.RegisterNewUser(context.Background(), "Nick", "First", "Last", "test@example.com", "secret12")

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantUIN, uin)
		})
	}
}

func TestICQLegacyService_RegisterNewUser_simultaneous(t *testing.T) {
	var mu sync.Mutex
	taken := map[string]bool{"100000": true}
	users := newMockUserManager(t)
	users.EXPECT().User(mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, name state.IdentScreenName) (*state.User, error) {
			mu.Lock()
			defer mu.Unlock()
			if taken[name.String()] && name.String() != "100002" {
				return &state.User{}, nil
			}
			return nil, state.ErrNoUser
		})
	taken["100002"] = true // created by somebody else after the check
	svc := &ICQLegacyService{userManager: users, logger: slog.Default(), registrationEnabled: true}
	svc.createAccount = func(_ context.Context, name state.DisplayScreenName, _ string) error {
		mu.Lock()
		defer mu.Unlock()
		if taken[string(name)] {
			return fmt.Errorf("insert: %w", state.ErrDupUser)
		}
		taken[string(name)] = true
		return nil
	}

	uins := make([]uint32, 4)
	var wg sync.WaitGroup
	for i := range uins {
		wg.Go(func() {
			var err error
			uins[i], err = svc.RegisterNewUser(context.Background(), "", "", "", "", "secret12")
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	assert.ElementsMatch(t, []uint32{100001, 100003, 100004, 100005}, uins)
}

func TestICQLegacyService_GetFullUserInfo_deletedAccount(t *testing.T) {
	users := newMockUserManager(t)
	users.EXPECT().User(mock.Anything, state.NewIdentScreenName("12345")).
		Return(&state.User{SuspendedStatus: wire.LoginErrDeletedAccount}, nil)
	svc := &ICQLegacyService{userManager: users, logger: slog.Default()}

	_, err := svc.GetFullUserInfo(context.Background(), 11111, 12345)
	assert.ErrorIs(t, err, state.ErrNoUser)
}

func TestICQLegacyService_Unregister(t *testing.T) {
	authKey := "test-auth-key"
	password := "secret123"
	passHash := wire.StrongMD5PasswordHash(password, authKey)

	tests := []struct {
		name       string
		mockParams mockParams
		uin        uint32
		password   string
		wantErr    bool
	}{
		{
			name:     "success",
			uin:      12345,
			password: password,
			mockParams: mockParams{
				userManagerParams: userManagerParams{
					userParams: userParams{
						{
							screenName: state.NewIdentScreenName("12345"),
							result: &state.User{
								AuthKey:       authKey,
								StrongMD5Pass: passHash,
							},
						},
					},
				},
			},
		},
		{
			name:     "wrong password",
			uin:      12345,
			password: "wrongpass",
			mockParams: mockParams{
				userManagerParams: userManagerParams{
					userParams: userParams{
						{
							screenName: state.NewIdentScreenName("12345"),
							result: &state.User{
								AuthKey:       authKey,
								StrongMD5Pass: passHash,
							},
						},
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			authSvc := newMockAuthService(t)
			if tc.wantErr {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(wire.TLVRestBlock{
						TLVList: []wire.TLV{
							wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrInvalidPassword),
						},
					}, nil)
			} else {
				authSvc.EXPECT().FLAPLogin(mock.Anything, mock.Anything, config.Endpoint{}).
					Return(wire.TLVRestBlock{}, nil)
			}

			userManager := newMockUserManager(t)
			accountManager := newMockAccountManager(t)
			if !tc.wantErr {
				accountManager.EXPECT().
					UpdateSuspendedStatus(matchContext(), wire.LoginErrDeletedAccount, state.NewIdentScreenName("12345")).
					Return(nil)
			}

			svc := NewICQLegacyService(
				authSvc,
				userManager,
				accountManager,
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				newMockContactPreAuthorizer(t),
				newMockRelationshipFetcher(t),
				newMockCatalogRetriever(t),
				nil, // usageReportStore
				newMockSignupWatchStore(t),
				nil,   // activeListStore
				nil,   // departmentStore
				false, // departmentsEnabled
				nil,   // broadcastStore
				false, // broadcastEnabled
				nil,   // registrationStore
				charmap.Windows1251,
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				true,
				slog.Default(),
			)

			err := svc.Unregister(context.Background(), tc.uin, tc.password)

			if tc.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "invalid password")
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestICQLegacyService_ProcessVisibilityLists(t *testing.T) {
	const listed, hidden = uint32(22222), uint32(33333)
	setup := func(t *testing.T, status uint32) (*ICQLegacyService, *LegacySession, func(...uint32), func() []bool) {
		session := newTestLegacySession(11111, legacySessionOptOSCARSess)
		session.Instance.SetUserStatusBitmask(status)
		broadcaster := newMockBuddyBroadcaster(t)
		expect := func(viewers ...uint32) {
			broadcaster.EXPECT().BroadcastPresence(mock.Anything, session.Instance.Session(), (*ScreenNames)(nil).namesOf(viewers)).
				Return(nil).Once()
		}
		visibleTo := func() []bool {
			oscarSession := session.Instance.Session()
			return []bool{oscarSession.VisibleTo(uinScreenName(listed)), oscarSession.VisibleTo(uinScreenName(hidden))}
		}
		return &ICQLegacyService{buddyBroadcaster: broadcaster, logger: slog.Default()}, session, expect, visibleTo
	}

	t.Run("invisible list", func(t *testing.T) {
		svc, session, expect, visibleTo := setup(t, wire.OServiceUserStatusAvailable)
		session.SetVisibleList([]uint32{listed})
		session.SetInvisibleList([]uint32{hidden})
		expect(hidden)
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))
		assert.Equal(t, []bool{true, false}, visibleTo())
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))

		session.SetInvisibleList(nil)
		expect(hidden)
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))
		assert.Equal(t, []bool{true, true}, visibleTo())
	})
	t.Run("visible list of an invisible user", func(t *testing.T) {
		svc, session, expect, visibleTo := setup(t, wire.OServiceUserStatusInvisible)
		session.SetInvisibleList([]uint32{hidden})
		session.SetVisibleList([]uint32{listed})
		expect(listed)
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))
		assert.Equal(t, []bool{true, false}, visibleTo())

		session.SetVisibleList(nil)
		expect(listed)
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))
		assert.Equal(t, []bool{false, false}, visibleTo())
	})
	t.Run("held presence", func(t *testing.T) {
		svc, session, _, visibleTo := setup(t, wire.OServiceUserStatusInvisible)
		session.presenceHeld = true
		session.SetVisibleList([]uint32{listed})
		session.SetInvisibleList([]uint32{hidden})
		assert.NoError(t, svc.ProcessVisibilityLists(context.Background(), session))
		assert.Equal(t, []bool{false, false}, visibleTo())
	})
}

func TestICQLegacyService_ProcessStatusChange_OSCARUsers(t *testing.T) {
	const both = uint32(22222)
	manager := newTestLegacySessionManager()
	session := newTestLegacySession(11111, legacySessionOptOSCARSess)
	session.SetVisibleList([]uint32{both})
	session.SetInvisibleList([]uint32{both, 33333})
	manager.sessions[session.UIN] = session
	broadcaster := newMockBuddyBroadcaster(t)
	svc := &ICQLegacyService{legacySessionManager: manager, buddyBroadcaster: broadcaster, logger: slog.Default()}
	oscarSession := session.Instance.Session()
	expect := func(viewers []state.IdentScreenName) {
		broadcaster.EXPECT().BroadcastPresence(mock.Anything, oscarSession, viewers).Return(nil).Once()
	}

	expect(nil)
	_, err := svc.ProcessStatusChange(context.Background(), StatusChangeRequest{UIN: 11111, NewStatus: ICQLegacyStatusInvisible})
	assert.NoError(t, err)
	assert.True(t, oscarSession.Invisible())

	expect(nil)
	expect([]state.IdentScreenName{uinScreenName(both)})
	_, err = svc.ProcessStatusChange(context.Background(), StatusChangeRequest{UIN: 11111, NewStatus: ICQLegacyStatusOnline})
	assert.NoError(t, err)
	assert.False(t, oscarSession.Invisible())
}

func TestSetOSCARStatus(t *testing.T) {
	session := newTestLegacySession(11111, legacySessionOptOSCARSess)
	for _, tc := range []struct {
		status uint32
		away   bool
	}{
		{ICQLegacyStatusOnline, false},
		{ICQLegacyStatusAway, true},
		{ICQLegacyStatusOnline | ICQLegacyStatusFlagWebAware, false},
		{ICQLegacyStatusOnline | ICQLegacyStatusInvisible, false},
		{ICQLegacyStatusDND | ICQLegacyStatusInvisible, true},
		{ICQLegacyStatusFFC, false},
	} {
		setOSCARStatus(session.Instance, mapLegacyStatusToOSCAR(tc.status))
		assert.Equal(t, tc.away, session.Instance.Session().Away(), "%#x", tc.status)
	}
}
