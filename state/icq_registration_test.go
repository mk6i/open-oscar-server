package state

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLiteUserStore_ICQRegistrationRequests(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	f, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := t.Context()

	request := ICQRegistrationRequest{
		Received: time.Unix(1700000000, 0).UTC(), Address: "10.0.0.1", Reason: "Прошу додати мене",
		Profile: ICQInfo{Basic: ICQBasicInfo{Nickname: "Olena"}, Work: ICQWorkInfo{DepartmentCode: 2}},
	}
	for range icqRegistrationRequestLimit {
		require.NoError(t, f.SaveICQRegistrationRequest(ctx, request))
	}
	assert.ErrorIs(t, f.SaveICQRegistrationRequest(ctx, request), ErrICQRegistrationRequestsFull)
	stored, err := f.ICQRegistrationRequests(ctx)
	require.NoError(t, err)
	require.Len(t, stored, icqRegistrationRequestLimit)
	request.ID = 1
	assert.Equal(t, request, stored[0])

	require.NoError(t, f.DeleteICQRegistrationRequest(ctx, 1))
	assert.ErrorIs(t, f.DeleteICQRegistrationRequest(ctx, 1), ErrNoICQRegistrationRequest)
	assert.NoError(t, f.SaveICQRegistrationRequest(ctx, request))

	request.Received = request.Received.Add(icqRegistrationRequestRetention + time.Second)
	require.NoError(t, f.SaveICQRegistrationRequest(ctx, request))
	stored, err = f.ICQRegistrationRequests(ctx)
	require.NoError(t, err)
	assert.Len(t, stored, 1)

	name := NewIdentScreenName("100001")
	require.NoError(t, NewAccountCreator(f.InsertUser)(ctx, "100001", "secret"))
	require.NoError(t, f.SetICQInfo(ctx, name, ICQInfo{MustChangePassword: true}))
	user, err := f.User(ctx, name)
	require.NoError(t, err)
	assert.True(t, user.ICQInfo.MustChangePassword)
	require.NoError(t, f.ClearICQPasswordChange(ctx, name))
	user, err = f.User(ctx, name)
	require.NoError(t, err)
	assert.False(t, user.ICQInfo.MustChangePassword)
}
