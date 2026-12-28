package state

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLiteUserStore_ICQActiveList(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	store, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()
	created := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	require.NoError(t, store.CreateICQActiveList(ctx, 100101, 100001, "secret1", "a", created))
	require.NoError(t, store.CreateICQActiveList(ctx, 100102, 100001, "secret2", "b", created))
	require.Error(t, store.CreateICQActiveList(ctx, 100102, 100001, "secret2", "c", created))

	registration := func(key string) uint32 {
		t.Helper()
		uin, err := store.ICQActiveListByRegistration(ctx, key)
		require.NoError(t, err)
		return uin
	}
	assert.Equal(t, uint32(100101), registration("a"))
	require.NoError(t, store.ICQActiveListRegistered(ctx, 100101))
	assert.Zero(t, registration("a"))
	assert.Zero(t, registration(""))

	accepts := func(uin uint32, password string) bool {
		t.Helper()
		ok, err := store.CheckICQActiveListPassword(ctx, uin, password)
		require.NoError(t, err)
		return ok
	}
	assert.True(t, accepts(100101, "secret1"))
	assert.False(t, accepts(100101, "secret2"))
	assert.False(t, accepts(100001, "secret1"))
	require.NoError(t, store.SetICQActiveListPassword(ctx, 100101, "new"))
	assert.True(t, accepts(100101, "new"))
	assert.False(t, accepts(100101, "secret1"))

	friends := ICQActiveList{
		UIN: 100101, Owner: 100002, Title: "Friends of 100%", Homepage: "http://list.lan", ShortDescription: "short",
		Description: "long", Requirements: "none", Language1: 12, Language2: 36, Category: 101, Keywords: "old cars",
		Security: ICQActiveListJoin | ICQActiveListAuth, Members: 7, MembersOnline: 3, Created: created,
	}
	require.NoError(t, store.SaveICQActiveList(ctx, friends))
	got, err := store.ICQActiveList(ctx, 100101)
	require.NoError(t, err)
	assert.Equal(t, friends, got)

	hidden := ICQActiveList{UIN: 100102, Owner: 100001, Title: "Friends in secret", Category: 101, Hidden: true, Created: created}
	require.NoError(t, store.SaveICQActiveList(ctx, hidden))

	tests := []struct {
		name   string
		search ICQActiveListSearch
		found  bool
	}{
		{"nothing", ICQActiveListSearch{}, false},
		{"whole title", ICQActiveListSearch{Title: "friends OF 100%"}, true},
		{"start of the title", ICQActiveListSearch{Title: "Friends"}, false},
		{"wildcard", ICQActiveListSearch{Title: "friends*"}, true},
		{"percent sign is no wildcard", ICQActiveListSearch{Title: "%"}, false},
		{"category", ICQActiveListSearch{Category: 101}, true},
		{"category and keyword", ICQActiveListSearch{Category: 101, Keywords: "CARS"}, true},
		{"other keyword", ICQActiveListSearch{Category: 101, Keywords: "boats"}, false},
		{"second language", ICQActiveListSearch{Language: 36}, true},
		{"other language", ICQActiveListSearch{Category: 101, Language: 1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lists, err := store.SearchICQActiveLists(ctx, tt.search)
			require.NoError(t, err)
			if tt.found {
				assert.Equal(t, []ICQActiveList{friends}, lists)
			} else {
				assert.Empty(t, lists)
			}
		})
	}

	require.NoError(t, store.DeleteICQActiveList(ctx, 100101))
	_, err = store.ICQActiveList(ctx, 100101)
	assert.ErrorIs(t, err, ErrNoICQActiveList)
	assert.ErrorIs(t, store.SaveICQActiveList(ctx, friends), ErrNoICQActiveList)
	assert.ErrorIs(t, store.DeleteICQActiveList(ctx, 100101), ErrNoICQActiveList)
	assert.False(t, accepts(100101, "new"))
	lists, err := store.ICQActiveLists(ctx)
	require.NoError(t, err)
	assert.Equal(t, []ICQActiveList{hidden}, lists)
	for uin, want := range map[uint32]bool{100101: true, 100102: true, 100001: false} {
		used, err := store.IsICQActiveListNumber(ctx, uin)
		require.NoError(t, err)
		assert.Equal(t, want, used, uin)
	}
}
