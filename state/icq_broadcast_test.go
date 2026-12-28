package state

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/wire"
)

func TestSQLiteUserStore_ICQBroadcasts(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	f, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := t.Context()
	for _, name := range []DisplayScreenName{"100001", "100002", "100003"} {
		require.NoError(t, NewAccountCreator(f.InsertUser)(ctx, name, "secret"))
	}
	require.NoError(t, f.SetICQDepartments(ctx, []ICQDepartment{{Code: 1, Name: "Sales"}, {Code: 2, Name: "Support"}}))
	require.NoError(t, f.SetICQDepartment(ctx, NewIdentScreenName("100002"), 1, ""))
	members, err := f.ICQDepartmentMembers(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, []uint32{100002}, members)

	start := time.Now().Add(-time.Second)
	save := func(sender, department uint32, subject string) ICQBroadcast {
		saved, err := f.SaveICQBroadcast(ctx, ICQBroadcast{Sender: sender, Department: department, Subject: subject,
			Text: "Їжа", URL: "http://a.lan", Button: "Go"})
		require.NoError(t, err)
		return saved
	}
	toAll, toSales, toSupport := save(100001, 0, "all"), save(100001, 1, "sales"), save(100001, 2, "support")
	admin, own := save(ICQAdministrator, 0, "admin"), save(100002, 0, "own")
	assert.Equal(t, toAll.Sent.Add(time.Second), toSales.Sent)
	all, err := f.ICQBroadcasts(ctx)
	require.NoError(t, err)
	assert.Equal(t, []ICQBroadcast{toAll, toSales, toSupport, admin, own}, all)

	after := func(uin uint32, after time.Time, limit int) []ICQBroadcast {
		found, err := f.ICQBroadcastsAfter(ctx, uin, after, limit)
		require.NoError(t, err)
		return found
	}
	assert.Equal(t, []ICQBroadcast{toAll, toSales, admin}, after(100002, start, 9))
	assert.Equal(t, []ICQBroadcast{toAll, toSales}, after(100002, start, 2))
	assert.Equal(t, []ICQBroadcast{toSales, admin}, after(100002, toAll.Sent, 9))
	assert.Equal(t, []ICQBroadcast{toAll, admin, own}, after(100003, start, 9))

	require.NoError(t, f.SetICQDepartments(ctx, []ICQDepartment{{Code: 1, Name: "Sales"}}))
	all, err = f.ICQBroadcasts(ctx)
	require.NoError(t, err)
	assert.Equal(t, []ICQBroadcast{toAll, toSales, admin, own}, all)

	deleted := wire.LoginErrDeletedAccount
	require.NoError(t, f.UpdateSuspendedStatus(ctx, deleted, NewIdentScreenName("100001")))
	assert.Equal(t, []ICQBroadcast{admin}, after(100002, start, 9))

	require.NoError(t, f.DeleteICQBroadcast(ctx, admin.ID))
	assert.ErrorIs(t, f.DeleteICQBroadcast(ctx, admin.ID), ErrNoICQBroadcast)

	for _, invalid := range []ICQBroadcast{
		{}, {Text: "a", Department: 2}, {Text: strings.Repeat("a", 2001)}, {Subject: strings.Repeat("a", 129)},
	} {
		_, err := f.SaveICQBroadcast(ctx, invalid)
		assert.ErrorIs(t, err, ErrICQBroadcast)
	}

	user, err := f.User(ctx, NewIdentScreenName("100003"))
	require.NoError(t, err)
	assert.False(t, user.ICQInfo.CanBroadcast)
	user.ICQInfo.CanBroadcast = true
	require.NoError(t, f.SetICQInfo(ctx, user.IdentScreenName, user.ICQInfo))
	user, err = f.User(ctx, user.IdentScreenName)
	require.NoError(t, err)
	assert.True(t, user.ICQInfo.CanBroadcast)
}
