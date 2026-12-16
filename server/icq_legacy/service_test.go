package icq_legacy

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				NewIPRateLimiter(rate.Every(time.Hour), 1),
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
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
	tests := []struct {
		name       string
		sess       *LegacySession
		mockParams mockParams
		req        MessageRequest
		wantResult *MessageResult
		wantErr    error
		legacyMgr  *LegacySessionManager
	}{
		{
			name: "target online - legacy session exists",
			req: MessageRequest{
				FromUIN: 11111,
				ToUIN:   22222,
				MsgType: ICQLegacyMsgText,
				Message: "hello",
			},
			legacyMgr: &LegacySessionManager{
				sessions: map[uint32]*LegacySession{
					22222: newTestLegacySession(22222),
				},
			},
			wantResult: &MessageResult{
				Delivered:     true,
				StoredOffline: false,
				TargetOnline:  true,
				TargetVersion: ICQLegacyVersionV5,
			},
		},
		{
			name: "target online - OSCAR session",
			sess: newTestLegacySession(11111, legacySessionOptOSCARSess),
			req: MessageRequest{
				FromUIN: 11111,
				ToUIN:   22222,
				MsgType: ICQLegacyMsgText,
				Message: "hello from legacy",
			},
			mockParams: mockParams{
				icbmFoodgroupParams: icbmFoodgroupParams{
					channelMsgToHostParams: channelMsgToHostParams{
						{
							screenName: state.NewIdentScreenName("11111"),
							inFrame: wire.SNACFrame{
								FoodGroup: wire.ICBM,
								SubGroup:  wire.ICBMChannelMsgToHost,
							},
							inBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
								ChannelID:  wire.ICBMChannelICQ,
								ScreenName: "22222",
								TLVRestBlock: wire.TLVRestBlock{
									TLVList: wire.TLVList{
										wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
											UIN:         11111,
											MessageType: wire.ICBMMsgTypePlain,
											Message:     "hello from legacy",
										}),
										wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
									},
								},
							},
						},
					},
				},
			},
			wantResult: &MessageResult{
				Delivered:     true,
				StoredOffline: false,
				TargetOnline:  true,
				TargetVersion: 0,
			},
			legacyMgr: &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
		},
		{
			name: "target offline - stored",
			sess: newTestLegacySession(11111, legacySessionOptOSCARSess),
			req: MessageRequest{
				FromUIN: 11111,
				ToUIN:   22222,
				MsgType: ICQLegacyMsgText,
				Message: "offline msg",
			},
			mockParams: mockParams{
				icbmFoodgroupParams: icbmFoodgroupParams{
					channelMsgToHostParams: channelMsgToHostParams{
						{
							screenName: state.NewIdentScreenName("11111"),
							inFrame: wire.SNACFrame{
								FoodGroup: wire.ICBM,
								SubGroup:  wire.ICBMChannelMsgToHost,
							},
							inBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
								ChannelID:  wire.ICBMChannelICQ,
								ScreenName: "22222",
								TLVRestBlock: wire.TLVRestBlock{
									TLVList: wire.TLVList{
										wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
											UIN:         11111,
											MessageType: wire.ICBMMsgTypePlain,
											Message:     "offline msg",
										}),
										wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
									},
								},
							},
							result: &wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMErr,
								},
								Body: wire.SNACError{
									Code: wire.ErrorCodeNotLoggedOn,
								},
							},
						},
					},
				},
			},
			wantResult: &MessageResult{
				Delivered:     false,
				StoredOffline: true,
				TargetOnline:  false,
				TargetVersion: 0,
			},
			legacyMgr: &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
		},
		{
			name: "invalid sender UIN (0)",
			req: MessageRequest{
				FromUIN: 0,
				ToUIN:   22222,
				MsgType: ICQLegacyMsgText,
				Message: "hello",
			},
			wantResult: &MessageResult{
				Delivered:     false,
				StoredOffline: false,
				TargetOnline:  false,
			},
			legacyMgr: &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
		},
		{
			name: "invalid target UIN (0)",
			req: MessageRequest{
				FromUIN: 11111,
				ToUIN:   0,
				MsgType: ICQLegacyMsgText,
				Message: "hello",
			},
			wantResult: &MessageResult{
				Delivered:     false,
				StoredOffline: false,
				TargetOnline:  false,
			},
			legacyMgr: &LegacySessionManager{sessions: map[uint32]*LegacySession{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			icbmSvc := newMockICBMService(t)
			for _, msg := range tc.mockParams.channelMsgToHostParams {
				icbmSvc.EXPECT().
					ChannelMsgToHost(matchContext(), matchSession(msg.screenName), msg.inFrame, msg.inBody).
					Return(msg.result, msg.err)
			}

			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				icbmSvc,
				tc.legacyMgr,
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			got, err := svc.ProcessMessage(context.Background(), tc.sess, tc.req)

			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.wantResult.Delivered, got.Delivered)
			assert.Equal(t, tc.wantResult.StoredOffline, got.StoredOffline)
			assert.Equal(t, tc.wantResult.TargetOnline, got.TargetOnline)
			assert.Equal(t, tc.wantResult.TargetVersion, got.TargetVersion)
		})
	}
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
							result:     &state.Session{}, // online via OSCAR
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
			userFinder := newMockICQUserFinder(t)
			// ProcessContactList adds both forward and reverse buddy entries
			buddySvc.EXPECT().
				AddBuddies(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(nil, nil).
				Maybe()
			userFinder.EXPECT().
				FindByUIN(mock.Anything, mock.Anything).
				Return(state.User{}, nil).
				Maybe()

			svc := NewICQLegacyService(
				newMockAuthService(t),
				newMockUserManager(t),
				newMockAccountManager(t),
				nil, // createAccount
				sessionRetriever,
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				userFinder,
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				buddySvc,
				newMockICBMService(t),
				tc.legacyMgr,
				newUnlimitedLoginLimiter(),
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				tc.legacyMgr,
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			got, err := svc.ProcessStatusChange(context.Background(), tc.req)

			assert.NoError(t, err)
			assert.Len(t, got.NotifyTargets, tc.wantTargets)
		})
	}
}

func TestICQLegacyService_SearchByUIN(t *testing.T) {
	foundUser := func(publishEmail bool) state.User {
		return state.User{
			IdentScreenName: state.NewIdentScreenName("12345"),
			ICQInfo: state.ICQInfo{
				Basic: state.ICQBasicInfo{
					Nickname:     "CoolUser",
					FirstName:    "John",
					LastName:     "Doe",
					EmailAddress: "john@example.com",
					PublishEmail: publishEmail,
				},
			},
		}
	}
	foundParams := func(publishEmail bool) mockParams {
		return mockParams{
			icqUserFinderParams: icqUserFinderParams{
				findByUINParams: findByUINParams{
					{
						UIN:    12345,
						result: foundUser(publishEmail),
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
		}
	}

	tests := []struct {
		name       string
		mockParams mockParams
		viewerUIN  uint32
		uin        uint32
		wantResult *LegacyUserSearchResult
		wantErr    bool
	}{
		{
			name:       "found, published email shown to another user",
			viewerUIN:  11111,
			uin:        12345,
			mockParams: foundParams(true),
			wantResult: &LegacyUserSearchResult{
				UIN:       12345,
				Nickname:  "CoolUser",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john@example.com",
			},
		},
		{
			name:       "found, unpublished email hidden from another user",
			viewerUIN:  11111,
			uin:        12345,
			mockParams: foundParams(false),
			wantResult: &LegacyUserSearchResult{
				UIN:       12345,
				Nickname:  "CoolUser",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "",
			},
		},
		{
			name:       "found, unpublished email shown to its owner",
			viewerUIN:  12345,
			uin:        12345,
			mockParams: foundParams(false),
			wantResult: &LegacyUserSearchResult{
				UIN:       12345,
				Nickname:  "CoolUser",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john@example.com",
			},
		},
		{
			name:      "not found",
			viewerUIN: 11111,
			uin:       99999,
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 99999,
							err: state.ErrNoUser,
						},
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, p := range tc.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), p.UIN).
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				userFinder,
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			got, err := svc.SearchByUIN(context.Background(), tc.viewerUIN, tc.uin)

			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.wantResult.UIN, got.UIN)
			assert.Equal(t, tc.wantResult.Nickname, got.Nickname)
			assert.Equal(t, tc.wantResult.FirstName, got.FirstName)
			assert.Equal(t, tc.wantResult.LastName, got.LastName)
			assert.Equal(t, tc.wantResult.Email, got.Email)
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			got, err := svc.GetFullUserInfo(context.Background(), tc.viewerUIN, 12345)
			assert.NoError(t, err)
			if tc.userMissing {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, tc.wantEmail, got.ICQInfo.Basic.EmailAddress)
		})
	}
}

func TestICQLegacyService_GetUserInfoForProtocol(t *testing.T) {
	tests := []struct {
		name         string
		viewerUIN    uint32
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
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			userManager := newMockUserManager(t)
			userManager.EXPECT().
				User(matchContext(), state.NewIdentScreenName("12345")).
				Return(&state.User{
					IdentScreenName: state.NewIdentScreenName("12345"),
					ICQInfo: state.ICQInfo{
						Basic: state.ICQBasicInfo{
							EmailAddress: "john@example.com",
							PublishEmail: tc.publishEmail,
						},
					},
				}, nil)

			sessionRetriever := newMockSessionRetriever(t)
			sessionRetriever.EXPECT().
				RetrieveSession(state.NewIdentScreenName("12345")).
				Return(nil)

			svc := NewICQLegacyService(
				newMockAuthService(t),
				userManager,
				newMockAccountManager(t),
				nil, // createAccount
				sessionRetriever,
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			got, err := svc.GetUserInfoForProtocol(context.Background(), tc.viewerUIN, 12345)
			assert.NoError(t, err)
			assert.Equal(t, tc.wantEmail, got.Email)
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				userFinder,
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				offlineMsgMgr,
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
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
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			uin, err := svc.RegisterNewUser(context.Background(), "Nick", "First", "Last", "test@example.com", "secret12")

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantUIN, uin)
		})
	}
}

func TestICQLegacyService_DeleteUser(t *testing.T) {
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
					deleteUserParams: deleteUserParams{
						{
							screenName: state.NewIdentScreenName("12345"),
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
			for _, p := range tc.mockParams.deleteUserParams {
				userManager.EXPECT().
					DeleteUser(matchContext(), p.screenName).
					Return(p.err)
			}

			svc := NewICQLegacyService(
				authSvc,
				userManager,
				newMockAccountManager(t),
				nil, // createAccount
				newMockSessionRetriever(t),
				newMockMessageRelayer(t),
				newMockBuddyBroadcaster(t),
				newMockOfflineMessageManager(t),
				newMockICQUserFinder(t),
				newMockICQUserUpdater(t),
				newMockFeedbagManager(t),
				newMockRelationshipFetcher(t),
				newMockBuddyListRegistry(t),
				newMockBuddyService(t),
				newMockICBMService(t),
				&LegacySessionManager{sessions: map[uint32]*LegacySession{}},
				newUnlimitedLoginLimiter(),
				slog.Default(),
			)

			err := svc.DeleteUser(context.Background(), tc.uin, tc.password)

			if tc.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "invalid password")
				return
			}
			assert.NoError(t, err)
		})
	}
}
