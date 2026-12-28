package icq_legacy

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// signupAddress is the address new@test.lan as a string of a packet.
const signupAddress = "0d 00 6e 65 77 40 74 65 73 74 2e 6c 61 6e 00"

func TestHandlers_SignupWatch(t *testing.T) {
	expect := func(service *mockLegacyService, uin uint32) {
		service.EXPECT().SaveSignupWatch(mock.Anything, uin, "new@test.lan", false).Return(nil).Once()
		service.EXPECT().SaveSignupWatch(mock.Anything, uin, "new@test.lan", true).Return(errInvalidEmail).Once()
	}
	const details = signupAddress + " 03 00 61 fe 00"

	v1 := newV1Env(t)
	expect(v1.service, testV1Alice)
	session := v1.online(testV1Alice, 0)
	v1.receive(session, "01 00 74 04 03 00 a1 86 01 00"+signupAddress)
	v1.receive(session, "01 00 7e 04 04 00 a1 86 01 00"+details)

	v2 := newV2Env(t)
	expect(v2.service, testV2Dave)
	session = v2.online(testV2Dave, 5)
	v2.receive(session, "02 00 74 04 03 00 a5 86 01 00"+signupAddress)
	v2.receive(session, "02 00 7e 04 04 00 a5 86 01 00"+details)

	v3 := newV3Env(t, false)
	expect(v3.service, testV3Taras)
	session = v3.online(testV3Taras, 5)
	v3.receive(session, ICQLegacyCmdWatchSignup, 9, 7, testV3Taras, signupAddress)
	v3.receive(session, ICQLegacyCmdAddMeAtSignup, 10, 8, testV3Taras, details)

	v4 := newV4Env(t)
	expect(v4.service, testV3Taras)
	session = v4.online(testV3Taras, 5)
	v4.receive(session, ICQLegacyCmdWatchSignup, 9, 7, testV3Taras, signupAddress)
	v4.receive(session, ICQLegacyCmdAddMeAtSignup, 10, 8, testV3Taras, details)

	v5 := newV5Env(t)
	expect(v5.service, testV5Petro)
	session = v5.online(testV5Petro, v5Family98a)
	v5.request(session, ICQLegacyCmdWatchSignup, signupAddress)
	v5.request(session, ICQLegacyCmdAddMeAtSignup, details)
	v5.request(session, ICQLegacyCmdAddMeAtSignup, "20 00 61")

	for _, family := range []v5Family{v5Family99a, v5Family99b} {
		v5 := newV5Env(t)
		expect(v5.service, testV5Petro)
		session = v5.online(testV5Petro, family)
		v5.request(session, ICQLegacyCmdMetaUser, "4a 06"+signupAddress, v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, "62 02 0a"))
		v5.request(session, ICQLegacyCmdMetaUser, "40 06"+signupAddress, v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, "58 02 32"))
	}
}

func TestICQLegacyService_SaveSignupWatch(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	store := newMockSignupWatchStore(t)
	svc := &ICQLegacyService{signupWatchStore: store, timeNow: func() time.Time { return now }}
	store.EXPECT().SaveICQSignupWatch(mock.Anything, state.ICQSignupWatch{Watcher: 1, Email: "a@b.c", Notify: true}, now).Return(nil).Once()
	store.EXPECT().SaveICQSignupWatch(mock.Anything, state.ICQSignupWatch{Watcher: 1, Email: "a@b.c", Notify: true, AddMe: true}, now).Return(nil).Once()
	assert.NoError(t, svc.SaveSignupWatch(context.Background(), 1, " a@b.c ", false))
	assert.NoError(t, svc.SaveSignupWatch(context.Background(), 1, "a@b.c", true))
	for _, email := range []string{"", "name", strings.Repeat("a", 255) + "@b"} {
		assert.ErrorIs(t, svc.SaveSignupWatch(context.Background(), 1, email, true), errInvalidEmail)
	}
}

func TestICQLegacyService_SignupNotices(t *testing.T) {
	const watcher, registered = uint32(100001), uint32(100002)
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	info := state.ICQBasicInfo{EmailAddress: "new@test.lan", PublishEmail: true}
	both := state.ICQSignupWatch{Watcher: watcher, Email: "new@test.lan", Notify: true, AddMe: true, Registered: registered}
	part := func(notify, addMe bool) *state.ICQSignupWatch {
		return &state.ICQSignupWatch{Watcher: watcher, Email: "new@test.lan", Notify: notify, AddMe: addMe}
	}
	const (
		toWatcher = "Yura yu\xfeNew\xfe\xfenew@test.lan\xfe0"
		toNewUser = "Old\xfe\xfe\xfe\xfe1"
	)

	tests := []struct {
		name       string
		online     []uint32
		fetches    uint32 // user who requests stored messages; 0 if the new user stores the address
		rel        state.Relationship
		wantOnline map[uint32]string
		wantStored string
		wantDone   *state.ICQSignupWatch
	}{
		{name: "both online", online: []uint32{watcher, registered},
			wantOnline: map[uint32]string{watcher: toWatcher, registered: toNewUser}, wantDone: part(true, true)},
		{name: "watcher offline", online: []uint32{registered},
			wantOnline: map[uint32]string{registered: toNewUser}, wantDone: part(false, true)},
		{name: "no legacy session"},
		{name: "watcher requests stored messages", online: []uint32{watcher}, fetches: watcher,
			wantStored: toWatcher, wantDone: part(true, false)},
		{name: "blocked", online: []uint32{watcher, registered}, rel: state.Relationship{BlocksYou: true}, wantDone: &both},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessions := map[uint32]*LegacySession{}
			for _, uin := range tt.online {
				sessions[uin] = newTestLegacySession(uin, legacySessionOptOSCARSess)
			}
			store := newMockSignupWatchStore(t)
			store.EXPECT().ICQSignupMatches(mock.Anything, mock.Anything).Return([]state.ICQSignupWatch{both}, nil).Once()
			if tt.wantDone != nil {
				store.EXPECT().EndICQSignupWatch(mock.Anything, *tt.wantDone).Return(nil).Once()
			}
			relationships := newMockRelationshipFetcher(t)
			relationships.EXPECT().Relationship(mock.Anything, uinScreenName(watcher), uinScreenName(registered)).Return(tt.rel, nil)
			finder := newMockICQUserFinder(t)
			finder.EXPECT().FindByUIN(mock.Anything, registered).Return(state.User{ICQInfo: state.ICQInfo{
				Basic:       state.ICQBasicInfo{Nickname: "Yura ю", FirstName: "New", EmailAddress: "new@test.lan", PublishEmail: true},
				Permissions: state.ICQPermissions{AuthRequired: true},
			}}, nil).Maybe()
			finder.EXPECT().FindByUIN(mock.Anything, watcher).Return(state.User{ICQInfo: state.ICQInfo{
				Basic: state.ICQBasicInfo{Nickname: "Old", EmailAddress: "hidden@test.lan"},
			}}, nil).Maybe()
			updater := newMockICQUserUpdater(t)
			messages := newMockOfflineMessageManager(t)
			svc := &ICQLegacyService{
				signupWatchStore: store, relationshipFetcher: relationships, userFinder: finder, userUpdater: updater,
				offlineMessageManager: messages, legacySessionManager: &LegacySessionManager{sessions: sessions},
				charset: charmap.Windows1251, logger: slog.Default(), timeNow: func() time.Time { return now },
			}

			if tt.fetches == 0 {
				updater.EXPECT().SetBasicInfo(mock.Anything, uinScreenName(registered), info).Return(nil)
				assert.NoError(t, svc.UpdateBasicInfo(context.Background(), registered, info))
			} else {
				var stored []state.OfflineMessage
				messages.EXPECT().SaveMessage(mock.Anything, mock.Anything).
					Run(func(_ context.Context, msg state.OfflineMessage) { stored = append(stored, msg) }).Return(1, nil).Once()
				messages.EXPECT().RetrieveMessages(mock.Anything, uinScreenName(tt.fetches)).
					RunAndReturn(func(context.Context, state.IdentScreenName) ([]state.OfflineMessage, error) { return stored, nil })
				got, err := svc.GetOfflineMessages(context.Background(), tt.fetches)
				assert.NoError(t, err)
				assert.Equal(t, []LegacyOfflineMessage{{
					FromUIN: registered, ToUIN: watcher, Timestamp: now, MsgType: ICQLegacyMsgRegistered, Message: tt.wantStored,
				}}, got)
			}

			for uin, session := range sessions {
				var got string
				select {
				case msg := <-session.Instance.ReceiveMessage():
					body := msg.Body.(wire.SNAC_0x04_0x07_ICBMChannelMsgToClient)
					payload, _ := body.Bytes(wire.ICBMTLVData)
					msgType, text, err := parseICQMessage(payload)
					assert.NoError(t, err)
					assert.Equal(t, map[uint32]uint16{watcher: ICQLegacyMsgRegistered, registered: ICQLegacyMsgAddMe}[uin], msgType)
					got = text
				default:
				}
				assert.Equal(t, tt.wantOnline[uin], got)
			}
		})
	}
}

func TestICQLegacyService_SignupNotices_errors(t *testing.T) {
	errStore := errors.New("store")
	store := newMockSignupWatchStore(t)
	store.EXPECT().ICQSignupMatches(mock.Anything, uint32(1)).Return([]state.ICQSignupWatch{{Watcher: 1, Registered: 2, Notify: true}}, nil)
	relationships := newMockRelationshipFetcher(t)
	relationships.EXPECT().Relationship(mock.Anything, mock.Anything, mock.Anything).Return(state.Relationship{}, nil)
	finder := newMockICQUserFinder(t)
	finder.EXPECT().FindByUIN(mock.Anything, uint32(2)).Return(state.User{}, nil)
	messages := newMockOfflineMessageManager(t)
	messages.EXPECT().SaveMessage(mock.Anything, mock.Anything).Return(0, errStore)
	users := newMockUserManager(t)
	users.EXPECT().User(mock.Anything, mock.Anything).Return(nil, state.ErrNoUser)
	svc := &ICQLegacyService{
		signupWatchStore: store, relationshipFetcher: relationships, userFinder: finder, offlineMessageManager: messages,
		userManager:          users,
		legacySessionManager: &LegacySessionManager{}, charset: charmap.Windows1251, logger: slog.Default(), timeNow: time.Now,
	}
	svc.deliverSignupNotices(context.Background(), 1, true)
}
