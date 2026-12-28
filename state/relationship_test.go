package state

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/wire"
)

// storeFactory returns a function that creates a store with an empty database.
// The migrations run only once, and every store gets a copy of the result.
func storeFactory(t *testing.T) func(t *testing.T) *SQLiteUserStore {
	open := func(t *testing.T, path string) *SQLiteUserStore {
		store, err := NewSQLiteUserStore(path)
		require.NoError(t, err)
		return store
	}
	path := filepath.Join(t.TempDir(), "migrated.db")
	require.NoError(t, open(t, path).db.Close())
	migrated, err := os.ReadFile(path)
	require.NoError(t, err)

	return func(t *testing.T) *SQLiteUserStore {
		path := filepath.Join(t.TempDir(), "test.db")
		require.NoError(t, os.WriteFile(path, migrated, 0o600))
		store := open(t, path)
		t.Cleanup(func() { assert.NoError(t, store.db.Close()) })
		return store
	}
}

func TestSQLiteUserStore_AllRelationships(t *testing.T) {
	// buddyList represents the contents of a client-side or server-side buddy list
	type buddyList struct {
		// privacyMode is your current privacy mode.
		privacyMode wire.FeedbagPDMode
		// buddyList is the list of users on the buddy list. only active for wire.FeedbagPDModePermitAll and wire.FeedbagPDModePermitOnList
		buddyList []IdentScreenName
		// buddyList is the list of users on the permit list. only active when wire.FeedbagPDModePermitSome is set.
		permitList []IdentScreenName
		// buddyList is the list of users on the deny list. only active when wire.FeedbagPDModeDenySome is set.
		denyList []IdentScreenName
		// buddyPendingAuth lists buddies (subset of buddyList) whose server-side feedbag buddy row
		// is written with TLV FeedbagAttributesPending / authPending.
		buddyPendingAuth []IdentScreenName
		// ignoreList is the list of users on the server-side ignore list. always active.
		ignoreList []IdentScreenName
		// noPDInfo leaves the privacy item out of the server-side list.
		noPDInfo bool
		// noPDMode writes the server-side privacy item without a privacy mode.
		noPDMode bool
		// notInUse stores the server-side list without activating it, as for a
		// user who is offline or signed on with a client-side list.
		notInUse bool
	}

	tests := []struct {
		name            string
		me              IdentScreenName
		clientSideLists map[IdentScreenName]buddyList
		serverSideLists map[IdentScreenName]buddyList
		tempBuddyList   map[IdentScreenName][]IdentScreenName
		expect          []Relationship
		filter          []IdentScreenName
	}{
		{
			name: "[me, client-side]: Allow all users to contact me [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, server-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, server-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, server-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, server-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow all users to contact me [them, server-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow all users to contact me [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow all users to contact me [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow all users to contact me [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow all users to contact me [them, server-side]: Allow only users on my Buddy List",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow all users to contact me [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow all users to contact me [them, server-side]: Allow only the users below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow all users to contact me [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow all users to contact me [them, server-side]: Block all users",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow all users to contact me [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow all users to contact me [them, server-side]: Block the users Below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, server-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, server-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, server-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, server-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List [them, server-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only users on my Buddy List [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only users on my Buddy List [them, server-side]: Allow only users on my Buddy List",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only users on my Buddy List [them, server-side]: Allow only the users below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only users on my Buddy List [them, server-side]: Block all users",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only users on my Buddy List [them, server-side]: Block the users Below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, server-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, server-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, server-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, server-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Allow only the users below [them, server-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only the users below [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only the users below [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only the users below [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only the users below [them, server-side]: Allow only users on my Buddy List",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only the users below [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only the users below [them, server-side]: Allow only the users below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only the users below [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only the users below [them, server-side]: Block all users",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only the users below [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Allow only the users below [them, server-side]: Block the users Below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{NewIdentScreenName("them")},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, server-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, server-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, server-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, server-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block all users [them, server-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block all users [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block all users [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block all users [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block all users [them, server-side]: Allow only users on my Buddy List",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block all users [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block all users [them, server-side]: Allow only the users below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block all users [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block all users [them, server-side]: Block all users",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block all users [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block all users [them, server-side]: Block the users Below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, server-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, server-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, server-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, server-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, client-side]: Block the users Below [them, server-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block the users Below [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block the users Below [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block the users Below [them, client-side]: Allow only users on my Buddy List",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block the users Below [them, server-side]: Allow only users on my Buddy List",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block the users Below [them, client-side]: Allow only the users below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block the users Below [them, server-side]: Allow only the users below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block the users Below [them, client-side]: Block all users",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block the users Below [them, server-side]: Block all users",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "[me, server-side]: Block the users Below [them, client-side]: Block the users Below",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "[me, server-side]: Block the users Below [them, server-side]: Block the users Below",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "(with filter) [me, client-side]: Allow all users to contact me [them, client-side]: Allow all users to contact me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList: []IdentScreenName{
						NewIdentScreenName("them-1"),
						NewIdentScreenName("them-2"),
					},
					permitList: []IdentScreenName{},
					denyList:   []IdentScreenName{},
				},
				NewIdentScreenName("them-1"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them-2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them-3"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			filter: []IdentScreenName{
				NewIdentScreenName("them-3"),
				NewIdentScreenName("them-1"),
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them-1"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  true,
				},
				{
					User:          NewIdentScreenName("them-3"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  false,
				},
			},
		},
		{
			name:            "(filtered) [me, server-side]: Allow all users to contact me [them, server-side]: Allow all users to contact me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList: []IdentScreenName{
						NewIdentScreenName("them-1"),
						NewIdentScreenName("them-2"),
					},
					permitList: []IdentScreenName{},
					denyList:   []IdentScreenName{},
				},
				NewIdentScreenName("them-1"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them-2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("them-3"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			filter: []IdentScreenName{
				NewIdentScreenName("them-1"),
				NewIdentScreenName("them-3"),
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them-1"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  true,
				},
				{
					User:          NewIdentScreenName("them-3"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  false,
				},
			},
		},
		{
			name: "i have a temp buddy, they don't have me",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("friend1"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("friend1")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("friend2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			tempBuddyList: map[IdentScreenName][]IdentScreenName{
				NewIdentScreenName("me"): {
					NewIdentScreenName("friend2"),
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("friend1"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
				{
					User:          NewIdentScreenName("friend2"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "someone has me as a temp buddy, I don't have them",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("friend1"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("friend1")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
				NewIdentScreenName("friend2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			tempBuddyList: map[IdentScreenName][]IdentScreenName{
				NewIdentScreenName("friend2"): {
					NewIdentScreenName("me"),
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("friend1"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
				{
					User:          NewIdentScreenName("friend2"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  false,
				},
			},
		},
		{
			name: "I have a temp buddy that I've blocked",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("friend1"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("friend1")},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{NewIdentScreenName("friend2")},
				},
				NewIdentScreenName("friend2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			tempBuddyList: map[IdentScreenName][]IdentScreenName{
				NewIdentScreenName("me"): {
					NewIdentScreenName("friend2"),
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("friend1"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
				{
					User:          NewIdentScreenName("friend2"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: false,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "feedbag server-side: I have a buddy that I have not yet authorized, don't show on list",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode:      wire.FeedbagPDModePermitAll,
					buddyList:        []IdentScreenName{NewIdentScreenName("them")},
					buddyPendingAuth: []IdentScreenName{NewIdentScreenName("them")},
					permitList:       []IdentScreenName{},
					denyList:         []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{},
					permitList:  []IdentScreenName{},
					denyList:    []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  false,
				},
			},
		},
		{
			name:            "feedbag server-side: A user has me on their list and I have not yet authorized them, don't show on list",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode:      wire.FeedbagPDModePermitAll,
					buddyList:        []IdentScreenName{},
					buddyPendingAuth: []IdentScreenName{},
					permitList:       []IdentScreenName{},
					denyList:         []IdentScreenName{},
				},
				NewIdentScreenName("them"): {
					privacyMode:      wire.FeedbagPDModePermitAll,
					buddyList:        []IdentScreenName{NewIdentScreenName("me")},
					buddyPendingAuth: []IdentScreenName{NewIdentScreenName("me")},
					permitList:       []IdentScreenName{},
					denyList:         []IdentScreenName{},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  false,
				},
			},
		},
		{
			name:            "feedbag server-side: I ignore them while allowing all, block them",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					ignoreList:  []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: false,
					IsOnYourList:  false,
				},
			},
		},
		{
			name:            "feedbag server-side: they ignore me while allowing all, they block me",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					ignoreList:  []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					YouBlock:      false,
					IsOnTheirList: false,
					IsOnYourList:  true,
				},
			},
		},
		{
			name:            "feedbag server-side: I have them on buddy and ignore lists, block them",
			me:              NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
					ignoreList:  []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     false,
					YouBlock:      true,
					IsOnTheirList: true,
					IsOnYourList:  true,
				},
			},
		},
		{
			name: "users who share no list with me are not returned without a filter",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
				NewIdentScreenName("them-1"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them-2"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
				},
			},
			expect: []Relationship{},
		},
		{
			name: "(filtered) users who share no list with me are returned with their privacy modes applied",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
				NewIdentScreenName("them-1"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
				},
				NewIdentScreenName("them-2"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
				NewIdentScreenName("them-4"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them-3"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
				},
			},
			filter: []IdentScreenName{
				NewIdentScreenName("them-1"),
				NewIdentScreenName("them-2"),
				NewIdentScreenName("them-3"),
				NewIdentScreenName("has-no-buddy-list"),
			},
			expect: []Relationship{
				{
					User:      NewIdentScreenName("them-1"),
					BlocksYou: true,
				},
				{
					User: NewIdentScreenName("them-2"),
				},
				{
					User:      NewIdentScreenName("them-3"),
					BlocksYou: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow only users on my Buddy List, they are on my buddy list, I am not on theirs",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
				},
			},
			expect: []Relationship{
				{
					User:         NewIdentScreenName("them"),
					BlocksYou:    true,
					IsOnYourList: true,
				},
			},
		},
		{
			name: "[them, client-side]: Allow only users on my Buddy List, they are on my buddy list, I am not on theirs",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("them")},
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect: []Relationship{
				{
					User:         NewIdentScreenName("them"),
					BlocksYou:    true,
					IsOnYourList: true,
				},
			},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List, I am on their buddy list, they are not on mine",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					YouBlock:      true,
					IsOnTheirList: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow only the users below, I am on their buddy list but not their permit list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					permitList:  []IdentScreenName{NewIdentScreenName("someone-else")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					BlocksYou:     true,
					IsOnTheirList: true,
				},
			},
		},
		{
			name: "[them, server-side]: Block the users Below, I am on their buddy list but not their deny list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{NewIdentScreenName("someone-else")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					IsOnTheirList: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow all users to contact me, I am on their deny list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User: NewIdentScreenName("them"),
				},
			},
		},
		{
			name: "[them, server-side]: Allow only users on my Buddy List, I am on their buddy list and their deny list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					IsOnTheirList: true,
				},
			},
		},
		{
			name: "[them, server-side]: Block all users, I am on their permit list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenyAll,
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:      NewIdentScreenName("them"),
					BlocksYou: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow only users on my Buddy List, I am on their buddy list pending authorization",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode:      wire.FeedbagPDModePermitOnList,
					buddyList:        []IdentScreenName{NewIdentScreenName("me")},
					buddyPendingAuth: []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:      NewIdentScreenName("them"),
					BlocksYou: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow only the users below, I am on their permit list and their ignore list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitSome,
					permitList:  []IdentScreenName{NewIdentScreenName("me")},
					ignoreList:  []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			expect: []Relationship{
				{
					User:      NewIdentScreenName("them"),
					BlocksYou: true,
				},
			},
		},
		{
			name: "[them, server-side]: Allow only users on my Buddy List, they have me as a temp buddy",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitOnList,
				},
			},
			tempBuddyList: map[IdentScreenName][]IdentScreenName{
				NewIdentScreenName("them"): {NewIdentScreenName("me")},
			},
			expect: []Relationship{
				{
					User:          NewIdentScreenName("them"),
					IsOnTheirList: true,
				},
			},
		},
		{
			name: "[them, server-side]: no privacy item, I am on their deny list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					denyList: []IdentScreenName{NewIdentScreenName("me")},
					noPDInfo: true,
				},
			},
			expect: []Relationship{
				{
					User: NewIdentScreenName("them"),
				},
			},
		},
		{
			name: "[them, server-side]: privacy item without a mode, I am on their deny list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					denyList: []IdentScreenName{NewIdentScreenName("me")},
					noPDMode: true,
				},
			},
			expect: []Relationship{
				{
					User: NewIdentScreenName("them"),
				},
			},
		},
		{
			name: "they are signed on client-side, I am on the deny list of their unused server-side list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
					notInUse:    true,
				},
			},
			expect: []Relationship{},
		},
		{
			name: "they denied me client-side and then switched to a server-side list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
				},
			},
			expect: []Relationship{
				{
					User:      NewIdentScreenName("them"),
					BlocksYou: true,
				},
			},
		},
		{
			name: "they are offline, I am on the deny list of their server-side list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("me"): {
					privacyMode: wire.FeedbagPDModePermitAll,
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModeDenySome,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
					denyList:    []IdentScreenName{NewIdentScreenName("me")},
					notInUse:    true,
				},
			},
			expect: []Relationship{},
		},
		{
			name: "I have no active buddy list, I am on their buddy list",
			me:   NewIdentScreenName("me"),
			clientSideLists: map[IdentScreenName]buddyList{
				NewIdentScreenName("them"): {
					privacyMode: wire.FeedbagPDModePermitAll,
					buddyList:   []IdentScreenName{NewIdentScreenName("me")},
				},
			},
			serverSideLists: map[IdentScreenName]buddyList{},
			expect:          []Relationship{},
		},
	}
	newStore := storeFactory(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			feedbagStore := newStore(t)

			for sn, list := range tt.clientSideLists {
				assert.NoError(t, feedbagStore.SetPDMode(context.Background(), sn, list.privacyMode))
				for _, buddy := range list.buddyList {
					assert.NoError(t, feedbagStore.AddBuddy(context.Background(), sn, buddy))
				}
				for _, buddy := range list.permitList {
					assert.NoError(t, feedbagStore.PermitBuddy(context.Background(), sn, buddy))
				}
				for _, buddy := range list.denyList {
					assert.NoError(t, feedbagStore.DenyBuddy(context.Background(), sn, buddy))
				}
			}

			for sn, list := range tt.serverSideLists {
				insertTestUsers(t, feedbagStore, sn)
				if !list.notInUse {
					assert.NoError(t, feedbagStore.UseFeedbag(context.Background(), sn))
				}
				itemID := uint16(1)
				var items []wire.FeedbagItem
				switch {
				case list.noPDInfo:
				case list.noPDMode:
					items = append(items, wire.FeedbagItem{ClassID: wire.FeedbagClassIdPdinfo, ItemID: itemID})
				default:
					items = append(items, pdInfoItem(itemID, list.privacyMode))
				}
				itemID++
				for _, buddy := range list.buddyList {
					items = append(items, newFeedbagItem(
						wire.FeedbagClassIdBuddy,
						itemID,
						buddy.String(),
						slices.Contains(list.buddyPendingAuth, buddy),
					))
					itemID++
				}
				for _, buddy := range list.permitList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIDPermit, itemID, buddy.String(), false))
					itemID++
				}
				for _, buddy := range list.denyList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIDDeny, itemID, buddy.String(), false))
					itemID++
				}
				for _, buddy := range list.ignoreList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIdIgnoreList, itemID, buddy.String(), false))
					itemID++
				}
				assert.NoError(t, feedbagStore.FeedbagUpsert(context.Background(), sn, items))
			}

			for sn, list := range tt.tempBuddyList {
				for _, buddy := range list {
					assert.NoError(t, feedbagStore.AddBuddy(context.Background(), sn, buddy))
				}
			}

			have, err := feedbagStore.AllRelationships(context.Background(), tt.me, tt.filter)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tt.expect, have)
		})
	}
}

func TestSQLiteUserStore_AllRelationships_IgnoreListNormalizesScreenName(t *testing.T) {
	defer func() {
		_ = os.Remove(testFile)
	}()

	store, err := NewSQLiteUserStore(testFile)
	assert.NoError(t, err)

	me := NewIdentScreenName("me")
	them := NewIdentScreenName("them")
	for _, sn := range []IdentScreenName{me, them} {
		insertTestUsers(t, store, sn)
		assert.NoError(t, store.UseFeedbag(context.Background(), sn))
		assert.NoError(t, store.FeedbagUpsert(context.Background(), sn, []wire.FeedbagItem{
			pdInfoItem(1, wire.FeedbagPDModePermitAll),
		}))
	}
	assert.NoError(t, store.FeedbagUpsert(context.Background(), me, []wire.FeedbagItem{
		newFeedbagItem(wire.FeedbagClassIdIgnoreList, 2, "The M", false),
	}))

	have, err := store.AllRelationships(context.Background(), me, []IdentScreenName{them})
	assert.NoError(t, err)
	assert.Equal(t, []Relationship{{User: them, YouBlock: true}}, have)
}

func TestSQLiteUserStore_Relationship(t *testing.T) {
	me := NewIdentScreenName("me")
	them := NewIdentScreenName("them")

	// user is a signed-on user and their buddy list
	type user struct {
		sn IdentScreenName
		// useFeedbag indicates a server-side buddy list. the buddy list is
		// client-side otherwise.
		useFeedbag bool
		pdMode     wire.FeedbagPDMode
		buddyList  []IdentScreenName
		permitList []IdentScreenName
		denyList   []IdentScreenName
	}

	tests := []struct {
		name  string
		users []user
		me    IdentScreenName
		them  IdentScreenName
		want  Relationship
	}{
		{
			name: "[them, client-side]: Allow all users to contact me, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[them, client-side]: Allow only users on my Buddy List, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitOnList},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, client-side]: Allow only the users below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitSome},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, client-side]: Block all users, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModeDenyAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, client-side]: Block the users Below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModeDenySome},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[them, server-side]: Allow all users to contact me, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[them, server-side]: Allow only users on my Buddy List, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModePermitOnList},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, server-side]: Allow only the users below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModePermitSome},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, server-side]: Block all users, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModeDenyAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "[them, server-side]: Block the users Below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModeDenySome},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[me, client-side]: Allow all users to contact me, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[me, client-side]: Allow only users on my Buddy List, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitOnList},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, client-side]: Allow only the users below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitSome},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, client-side]: Block all users, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModeDenyAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, client-side]: Block the users Below, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModeDenySome},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[me, server-side]: Allow all users to contact me, neither user lists the other",
			users: []user{
				{sn: me, useFeedbag: true, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[me, server-side]: Allow only users on my Buddy List, neither user lists the other",
			users: []user{
				{sn: me, useFeedbag: true, pdMode: wire.FeedbagPDModePermitOnList},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, server-side]: Allow only the users below, neither user lists the other",
			users: []user{
				{sn: me, useFeedbag: true, pdMode: wire.FeedbagPDModePermitSome},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, server-side]: Block all users, neither user lists the other",
			users: []user{
				{sn: me, useFeedbag: true, pdMode: wire.FeedbagPDModeDenyAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, YouBlock: true},
		},
		{
			name: "[me, server-side]: Block the users Below, neither user lists the other",
			users: []user{
				{sn: me, useFeedbag: true, pdMode: wire.FeedbagPDModeDenySome},
				{sn: them, pdMode: wire.FeedbagPDModePermitAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "both users block all users, neither user lists the other",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModeDenyAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModeDenyAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true, YouBlock: true},
		},
		{
			name: "[them, client-side]: Allow only users on my Buddy List, I'm on their buddy list",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, pdMode: wire.FeedbagPDModePermitOnList, buddyList: []IdentScreenName{me}},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, IsOnTheirList: true},
		},
		{
			name: "[them, server-side]: Allow only the users below, I'm on their permit list",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModePermitSome, permitList: []IdentScreenName{me}},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "[them, server-side]: Block the users Below, I'm on their deny list",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModePermitAll},
				{sn: them, useFeedbag: true, pdMode: wire.FeedbagPDModeDenySome, denyList: []IdentScreenName{me}},
			},
			me:   me,
			them: them,
			want: Relationship{User: them, BlocksYou: true},
		},
		{
			name: "they have no active buddy list",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModeDenyAll},
			},
			me:   me,
			them: them,
			want: Relationship{User: them},
		},
		{
			name: "I block all users, relationship with myself",
			users: []user{
				{sn: me, pdMode: wire.FeedbagPDModeDenyAll},
			},
			me:   me,
			them: me,
			want: Relationship{User: me},
		},
	}
	newStore := storeFactory(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newStore(t)

			for _, u := range tt.users {
				if !u.useFeedbag {
					assert.NoError(t, store.SetPDMode(context.Background(), u.sn, u.pdMode))
					for _, buddy := range u.buddyList {
						assert.NoError(t, store.AddBuddy(context.Background(), u.sn, buddy))
					}
					for _, buddy := range u.permitList {
						assert.NoError(t, store.PermitBuddy(context.Background(), u.sn, buddy))
					}
					for _, buddy := range u.denyList {
						assert.NoError(t, store.DenyBuddy(context.Background(), u.sn, buddy))
					}
					continue
				}

				insertTestUsers(t, store, u.sn)
				assert.NoError(t, store.UseFeedbag(context.Background(), u.sn))
				items := []wire.FeedbagItem{
					pdInfoItem(1, u.pdMode),
				}
				for _, buddy := range u.buddyList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIdBuddy, uint16(len(items)+1), buddy.String(), false))
				}
				for _, buddy := range u.permitList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIDPermit, uint16(len(items)+1), buddy.String(), false))
				}
				for _, buddy := range u.denyList {
					items = append(items, newFeedbagItem(wire.FeedbagClassIDDeny, uint16(len(items)+1), buddy.String(), false))
				}
				assert.NoError(t, store.FeedbagUpsert(context.Background(), u.sn, items))
			}

			have, err := store.Relationship(context.Background(), tt.me, tt.them)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, have)
		})
	}
}
