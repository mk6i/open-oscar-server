package icq_legacy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
)

func TestICQLegacyService_GroupwareAccount(t *testing.T) {
	for _, tc := range []struct{ enabled, right, want bool }{{true, true, true}, {true, false, false}, {false, true, false}} {
		user := &state.User{ICQInfo: state.ICQInfo{CanBroadcast: tc.right, MustChangePassword: true}}
		users := newMockUserManager(t)
		users.EXPECT().User(mock.Anything, state.NewIdentScreenName("100001")).Return(user, nil).Once()
		service := &ICQLegacyService{userManager: users, broadcastEnabled: tc.enabled, legacySessionManager: newTestLegacySessionManager()}
		mustChangePassword, canBroadcast, err := service.GroupwareAccount(t.Context(), 100001)
		require.NoError(t, err)
		assert.True(t, mustChangePassword)
		assert.Equal(t, tc.want, canBroadcast)
	}
}

func TestICQLegacyService_BroadcastsAfter(t *testing.T) {
	stored := []state.ICQBroadcast{{ID: 1}}
	store := newMockBroadcastStore(t)
	store.EXPECT().ICQBroadcastsAfter(mock.Anything, uint32(100001), time.Unix(5, 0), 6).Return(stored, nil).Once()
	got, err := (&ICQLegacyService{broadcastStore: store, broadcastEnabled: true}).BroadcastsAfter(t.Context(), 100001, time.Unix(5, 0), 6)
	require.NoError(t, err)
	assert.Equal(t, stored, got)

	got, err = (&ICQLegacyService{broadcastStore: store}).BroadcastsAfter(t.Context(), 100001, time.Unix(5, 0), 6)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestICQLegacyService_BroadcastReceivers(t *testing.T) {
	e := newV3Env(t, true)
	oleh, iryna, held := e.online(testOleh, 0), e.online(testIryna, 0), e.online(testIryna+1, 0)
	held.presenceHeld = true
	store := newMockBroadcastStore(t)
	store.EXPECT().ICQDepartmentMembers(mock.Anything, uint32(2)).Return([]uint32{testIryna, testIryna + 1, 5}, nil).Once()
	service := &ICQLegacyService{broadcastStore: store, legacySessionManager: e.sessions}

	for _, tc := range []struct {
		broadcast state.ICQBroadcast
		want      []*LegacySession
	}{
		{state.ICQBroadcast{Sender: testIryna}, []*LegacySession{oleh}},
		{state.ICQBroadcast{Sender: 1}, []*LegacySession{oleh, iryna}},
		{state.ICQBroadcast{Sender: 1, Department: 2}, []*LegacySession{iryna}},
	} {
		got, err := service.BroadcastReceivers(t.Context(), tc.broadcast)
		require.NoError(t, err)
		assert.ElementsMatch(t, tc.want, got)
	}
}
