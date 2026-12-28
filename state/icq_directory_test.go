package state

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/wire"
)

func newDirectoryStore(t *testing.T) *SQLiteUserStore {
	t.Cleanup(func() { assert.NoError(t, os.Remove(testFile)) })
	f, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	for _, name := range []DisplayScreenName{"1001", "1002", "1003"} {
		require.NoError(t, f.InsertUser(context.Background(), User{
			IdentScreenName: name.IdentScreenName(), DisplayScreenName: name, IsICQ: true, AuthKey: "key",
		}))
	}
	return f
}

func TestSQLiteUserStore_SearchICQDirectory(t *testing.T) {
	ctx := context.Background()
	f := newDirectoryStore(t)
	oleh, iryna := NewIdentScreenName("1001"), NewIdentScreenName("1002")
	require.NoError(t, f.SetBasicInfo(ctx, oleh, ICQBasicInfo{
		Nickname: "Oleh_B", City: "Kyiv", CountryCode: 380, EmailAddress: "oleh@corp.lan", PublishEmail: true,
	}))
	require.NoError(t, f.SetBasicInfo(ctx, iryna, ICQBasicInfo{Nickname: "Iryna", City: "Lviv", EmailAddress: "iryna@corp.lan"}))
	require.NoError(t, f.SetICQOtherEmails(ctx, oleh, "oleh@home.lan", "oleh@old.lan"))
	require.NoError(t, f.SetICQOtherEmails(ctx, iryna, "iryna@home.lan", ""))
	assert.ErrorIs(t, f.SetICQOtherEmails(ctx, NewIdentScreenName("1099"), "", ""), ErrNoUser)
	require.NoError(t, f.SetWorkInfo(ctx, iryna, ICQWorkInfo{Company: "Kyiv Systems", Department: "R_D", OccupationCode: 2}))
	require.NoError(t, f.SetMoreInfo(ctx, oleh, ICQMoreInfo{
		BirthYear: uint16(time.Now().UTC().Year()) - 40, Gender: 2, Lang2: 58,
	}))
	require.NoError(t, f.SetInterests(ctx, oleh, ICQInterests{Code2: 100, Keyword2: "Icons,Painting"}))
	require.NoError(t, f.SetAffiliations(ctx, iryna, ICQAffiliations{
		PastCode1: 300, PastKeyword1: "School 3", CurrentCode3: 201, CurrentKeyword3: "RedCross",
	}))
	require.NoError(t, f.SetHomepageCategory(ctx, iryna, ICQHomepageCategory{Enabled: true, Index: 2, Description: "My page"}))

	one := func(field ICQDirectoryField, match ICQDirectoryMatch, value string) [][]ICQDirectoryCriterion {
		return [][]ICQDirectoryCriterion{{{Field: field, Match: match, Value: value}}}
	}
	category := func(field ICQDirectoryField, number uint16, value string) [][]ICQDirectoryCriterion {
		return [][]ICQDirectoryCriterion{{{Field: field, Category: number, Value: value}}}
	}
	tests := []struct {
		name     string
		criteria [][]ICQDirectoryCriterion
		want     []string
	}{
		{"number", one(ICQDirectoryUIN, ICQDirectoryIs, "1002"), []string{"1002"}},
		{"contains, any case", one(ICQDirectoryNickname, ICQDirectoryContains, "LEH_"), []string{"1001"}},
		{"wildcards are plain text", one(ICQDirectoryNickname, ICQDirectoryContains, "%"), nil},
		{"lacks matches an empty field", one(ICQDirectoryNickname, ICQDirectoryLacks, "oleh"), []string{"1002", "1003"}},
		{"is", one(ICQDirectoryCity, ICQDirectoryIs, "kyiv"), []string{"1001"}},
		{"is not", one(ICQDirectoryCity, ICQDirectoryIsNot, "kyiv"), []string{"1002", "1003"}},
		{"begins with", one(ICQDirectoryCompany, ICQDirectoryBeginsWith, "kyiv"), []string{"1002"}},
		{"ends with", one(ICQDirectoryCity, ICQDirectoryEndsWith, "iv"), []string{"1001", "1002"}},
		{"country", one(ICQDirectoryCountry, ICQDirectoryIs, "380"), []string{"1001"}},
		{"age", one(ICQDirectoryAge, ICQDirectoryIs, "40"), []string{"1001"}},
		{"only published email", one(ICQDirectoryEmail, ICQDirectoryEndsWith, "corp.lan"), []string{"1001"}},
		{"second email", one(ICQDirectoryEmail, ICQDirectoryPattern, "*@home.lan"), []string{"1001"}},
		{"old email", one(ICQDirectoryEmail, ICQDirectoryIs, "OLEH@old.lan"), []string{"1001"}},
		{"lacks compares all emails", one(ICQDirectoryEmail, ICQDirectoryLacks, "old.lan"), []string{"1002", "1003"}},
		{"pattern", one(ICQDirectoryNickname, ICQDirectoryPattern, "ol*_b"), []string{"1001"}},
		{"pattern covers the whole text", one(ICQDirectoryNickname, ICQDirectoryPattern, "oleh"), nil},
		{"other wildcards in a pattern", one(ICQDirectoryNickname, ICQDirectoryPattern, "Ir_n%"), nil},
		{"department", one(ICQDirectoryDepartment, ICQDirectoryPattern, "r_d"), []string{"1002"}},
		{"lowest age", one(ICQDirectoryAge, ICQDirectoryAtLeast, "40"), []string{"1001"}},
		{"highest age", one(ICQDirectoryAge, ICQDirectoryAtMost, "39"), nil},
		{"gender", one(ICQDirectoryGender, ICQDirectoryIs, "2"), []string{"1001"}},
		{"occupation", one(ICQDirectoryOccupation, ICQDirectoryIs, "2"), []string{"1002"}},
		{"language", one(ICQDirectoryLanguage, ICQDirectoryIs, "58"), []string{"1001"}},
		{"interest", category(ICQDirectoryInterest, 100, "paint"), []string{"1001"}},
		{"other interest", category(ICQDirectoryInterest, 101, ""), nil},
		{"past affiliation of any category", category(ICQDirectoryPastAffiliation, 0, "school"), []string{"1002"}},
		{"affiliation without a text", category(ICQDirectoryAffiliation, 201, ""), []string{"1002"}},
		{"homepage", category(ICQDirectoryHomepage, 2, "my*page"), []string{"1002"}},
		{"field that nobody has", one(ICQDirectoryNothing, ICQDirectoryIs, "0"), nil},
		{"all of one alternative", [][]ICQDirectoryCriterion{
			{
				{Field: ICQDirectoryCity, Match: ICQDirectoryIs, Value: "Kyiv"},
				{Field: ICQDirectoryNickname, Match: ICQDirectoryIs, Value: "Iryna"},
			},
			{{Field: ICQDirectoryUIN, Match: ICQDirectoryIs, Value: "1003"}},
		}, []string{"1003"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			users, err := f.SearchICQDirectory(ctx, tt.criteria, 10)
			require.NoError(t, err)
			var got []string
			for _, user := range users {
				got = append(got, user.IdentScreenName.String())
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}

	t.Run("limit", func(t *testing.T) {
		users, err := f.SearchICQDirectory(ctx, one(ICQDirectoryNickname, ICQDirectoryLacks, "x"), 2)
		require.NoError(t, err)
		assert.Len(t, users, 2)
	})
	t.Run("no criteria", func(t *testing.T) {
		_, err := f.SearchICQDirectory(ctx, nil, 10)
		assert.ErrorIs(t, err, ErrICQSearchEmptyCriteria)
	})
	t.Run("invalid number", func(t *testing.T) {
		_, err := f.SearchICQDirectory(ctx, one(ICQDirectoryUIN, ICQDirectoryIs, "abc"), 10)
		assert.Error(t, err)
	})
}

func TestSQLiteUserStore_DeleteMessagesUntil(t *testing.T) {
	ctx := context.Background()
	f := newDirectoryStore(t)
	oleh, iryna := NewIdentScreenName("1001"), NewIdentScreenName("1002")
	confirmed := time.Date(2026, 12, 26, 18, 34, 5, 0, time.UTC)
	for i, sent := range []time.Time{
		confirmed.Add(-time.Hour), confirmed.Add(900 * time.Millisecond), confirmed.Add(time.Second), confirmed.Add(1500 * time.Millisecond),
	} {
		_, err := f.SaveMessage(ctx, OfflineMessage{Sender: oleh, Recipient: iryna, Sent: sent,
			Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{Cookie: uint64(i)}})
		require.NoError(t, err)
	}
	_, err := f.SaveMessage(ctx, OfflineMessage{Sender: iryna, Recipient: oleh, Sent: confirmed.Add(-time.Hour)})
	require.NoError(t, err)

	require.NoError(t, f.DeleteMessagesUntil(ctx, iryna, confirmed.In(time.FixedZone("", 7200))))

	left, err := f.RetrieveMessages(ctx, iryna)
	require.NoError(t, err)
	var cookies []uint64
	for _, msg := range left {
		cookies = append(cookies, msg.Message.Cookie)
	}
	assert.ElementsMatch(t, []uint64{2, 3}, cookies)
	other, err := f.RetrieveMessages(ctx, oleh)
	require.NoError(t, err)
	assert.Len(t, other, 1)
}
