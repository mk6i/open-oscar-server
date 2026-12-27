package state

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/wire"
)

func TestSQLiteUserStore_ICQSignupWatch(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	store, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	for uin := 100001; uin <= 100004; uin++ {
		name := DisplayScreenName(fmt.Sprint(uin))
		require.NoError(t, store.InsertUser(ctx, User{IdentScreenName: name.IdentScreenName(), DisplayScreenName: name, IsICQ: true}))
	}
	publish := func(uin string, email string, public bool) {
		t.Helper()
		require.NoError(t, store.SetBasicInfo(ctx, NewIdentScreenName(uin), ICQBasicInfo{EmailAddress: email, PublishEmail: public}))
	}
	save := func(watch ICQSignupWatch, at time.Time) {
		t.Helper()
		require.NoError(t, store.SaveICQSignupWatch(ctx, watch, at))
	}
	matches := func(uin uint32) []ICQSignupWatch {
		t.Helper()
		got, err := store.ICQSignupMatches(ctx, uin)
		require.NoError(t, err)
		return got
	}

	save(ICQSignupWatch{Watcher: 100001, Email: "old@test.lan", Notify: true}, now.Add(-366*24*time.Hour))
	save(ICQSignupWatch{Watcher: 100001, Email: "New@test.lan", AddMe: true}, now)
	save(ICQSignupWatch{Watcher: 100001, Email: "new@TEST.lan", Notify: true}, now)
	publish("100001", "new@test.lan", true)
	publish("100002", "old@test.lan", true)
	publish("100003", "new@test.lan", false)
	assert.Empty(t, matches(100001))
	assert.Empty(t, matches(100003))

	publish("100003", "NEW@test.lan", true)
	want := ICQSignupWatch{Watcher: 100001, Email: "New@test.lan", Notify: true, AddMe: true, Registered: 100003}
	assert.Equal(t, []ICQSignupWatch{want}, matches(100001))
	assert.Equal(t, []ICQSignupWatch{want}, matches(100003))
	assert.Empty(t, matches(100002))

	require.NoError(t, store.UpdateSuspendedStatus(ctx, wire.LoginErrDeletedAccount, NewIdentScreenName("100003")))
	assert.Empty(t, matches(100001))
	require.NoError(t, store.UpdateSuspendedStatus(ctx, 0, NewIdentScreenName("100003")))

	require.NoError(t, store.EndICQSignupWatch(ctx, ICQSignupWatch{Watcher: 100001, Email: "new@test.lan", Notify: true}))
	want.Notify = false
	assert.Equal(t, []ICQSignupWatch{want}, matches(100001))
	require.NoError(t, store.EndICQSignupWatch(ctx, want))
	assert.Empty(t, matches(100001))

	for i := range icqSignupWatchLimit + 1 {
		save(ICQSignupWatch{Watcher: 100004, Email: fmt.Sprintf("%d@test.lan", i), Notify: true}, now)
	}
	var kept, first int
	require.NoError(t, store.db.QueryRow(`SELECT COUNT(*), SUM(email = '0@test.lan') FROM icqSignupWatch`).Scan(&kept, &first))
	assert.Equal(t, icqSignupWatchLimit, kept)
	assert.Zero(t, first)
}
