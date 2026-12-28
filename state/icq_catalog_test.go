package state

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestICQCatalogEntry_Validate(t *testing.T) {
	program := func(change func(*ICQProgram)) ICQCatalogEntry {
		p := ICQProgram{
			Name: "Chess", Kind: ICQProgramServerPlain, Executable: "chess.exe", Command: "%h",
			HomePage: "http://www.test.lan/", Servers: []string{"play.test.lan"},
			Params: []ICQProgramParam{{Name: "Level", Values: []string{"Easy", "Hard"}}},
		}
		change(&p)
		return ICQCatalogEntry{Program: &p}
	}
	long := strings.Repeat("a", 260)

	tests := []struct {
		name    string
		catalog ICQCatalog
		entry   ICQCatalogEntry
		valid   bool
	}{
		{"server", ICQCatalogServers, ICQCatalogEntry{Host: "icq.test.lan", Port: 4000}, true},
		{"server without port", ICQCatalogServers, ICQCatalogEntry{Host: "icq.test.lan"}, false},
		{"server with a space", ICQCatalogServers, ICQCatalogEntry{Host: "icq test", Port: 4000}, false},
		{"server name not ASCII", ICQCatalogServers, ICQCatalogEntry{Host: "сервер", Port: 4000}, false},
		{"server name too long", ICQCatalogServers, ICQCatalogEntry{Host: long, Port: 4000}, false},
		{"server name of the greatest length", ICQCatalogServers, ICQCatalogEntry{Host: long[1:], Port: 4000}, true},
		{"tip", ICQCatalogTips, ICQCatalogEntry{Text: "Порада\r\nдня"}, true},
		{"empty tip", ICQCatalogTips, ICQCatalogEntry{Text: " "}, false},
		{"tip too long", ICQCatalogTips, ICQCatalogEntry{Text: strings.Repeat("a", 512)}, false},
		{"tip with a NUL", ICQCatalogTips, ICQCatalogEntry{Text: "a\x00b"}, false},
		{"announcement", ICQCatalogAnnouncements, ICQCatalogEntry{Text: "News", Link: "http://a.lan/", LinkName: "Read", Date: "1 May"}, true},
		{"empty announcement", ICQCatalogAnnouncements, ICQCatalogEntry{Link: "http://a.lan/"}, false},
		{"announcement too long", ICQCatalogAnnouncements, ICQCatalogEntry{Text: strings.Repeat("a", 451)}, false},
		{"link too long", ICQCatalogAnnouncements, ICQCatalogEntry{Text: "a", Link: strings.Repeat("a", 101)}, false},
		{"announcement too long in total", ICQCatalogAnnouncements,
			ICQCatalogEntry{Text: strings.Repeat("a", 450), Link: strings.Repeat("a", 100), LinkName: strings.Repeat("a", 100)}, false},
		{"chat group", ICQCatalogChatGroups, ICQCatalogEntry{Group: 20, Name: "Music"}, true},
		{"chat group without name", ICQCatalogChatGroups, ICQCatalogEntry{Group: 20}, false},
		{"chat group without number", ICQCatalogChatGroups, ICQCatalogEntry{Name: "Music"}, false},
		{"chat group with a tab", ICQCatalogChatGroups, ICQCatalogEntry{Group: 20, Name: "a\tb"}, false},
		{"program", ICQCatalogPrograms, program(func(p *ICQProgram) {}), true},
		{"preinstalled chat group", ICQCatalogChatGroups, ICQCatalogEntry{Group: 1, Name: "General Chat", Preinstalled: true}, true},
		{"preinstalled tip", ICQCatalogTips, ICQCatalogEntry{Text: "a", Preinstalled: true}, false},
		{"program missing", ICQCatalogPrograms, ICQCatalogEntry{}, false},
		{"program of an unknown kind", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Kind = 5 }), false},
		{"program without name", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Name = "" }), false},
		{"program extension too long", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Extension = long[:20] }), false},
		{"program without server", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Servers = nil }), false},
		{"program with a separator in a server", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Servers = []string{"a|b"} }), false},
		{"program with an empty server", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Servers = []string{""} }), false},
		{"program with a parameter without value", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Params[0].Values = nil }), false},
		{"program with four parameters", ICQCatalogPrograms, program(func(p *ICQProgram) {
			p.Params = append(p.Params, p.Params[0], p.Params[0], p.Params[0])
		}), false},
		{"plain program with servers", ICQCatalogPrograms, program(func(p *ICQProgram) { p.Kind, p.Params = ICQProgramPlain, nil }), false},
		{"client and server program without list", ICQCatalogPrograms, program(func(p *ICQProgram) {
			p.Kind, p.Params, p.Servers, p.ServerExecutable = ICQProgramClientServer, nil, nil, "server.exe"
		}), true},
		{"server program of another kind", ICQCatalogPrograms, program(func(p *ICQProgram) { p.ServerExecutable = "a.exe" }), false},
		{"program too large for a datagram", ICQCatalogPrograms, program(func(p *ICQProgram) {
			p.Executable, p.HomePage, p.Command = long[1:], long[1:], long[1:]
		}), false},
		{"unknown catalog", "games", ICQCatalogEntry{Host: "icq.test.lan", Port: 4000}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.entry.Validate(tc.catalog)
			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrICQCatalogEntryInvalid)
			}
		})
	}
}

func TestICQProgram_ServerList(t *testing.T) {
	p := ICQProgram{Kind: ICQProgramServerDocument, Servers: []string{"a.lan", "b.lan"}, Params: []ICQProgramParam{
		{Name: "Level", Values: []string{"Easy", "Hard"}}, {Name: "Color", Changeable: true, Values: []string{"Red"}},
	}}
	assert.Equal(t, "2|a.lan|b.lan|2|Level|0|2|Easy|Hard|Color|1|1|Red|", p.ServerList())
	assert.Equal(t, "a.lan|b.lan|", ICQProgram{Kind: ICQProgramClientServer, Servers: p.Servers}.ServerList())
	assert.Empty(t, ICQProgram{Kind: ICQProgramClientServer}.ServerList())
}

func TestSQLiteUserStore_ICQCatalog(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	store, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()

	plain := ICQCatalogEntry{Program: &ICQProgram{Name: "Chess", Kind: ICQProgramPlain, Executable: "chess.exe"}}
	twoParts := ICQCatalogEntry{Program: &ICQProgram{
		Name: "Maze", Kind: ICQProgramServerPlain, Servers: []string{"play.test.lan"},
		Params: []ICQProgramParam{{Name: "Level", Changeable: true, Values: []string{"Easy"}}},
	}}
	ids := func(catalog ICQCatalog) (ids [][3]uint16) {
		entries, err := store.ICQCatalogEntries(ctx, catalog)
		require.NoError(t, err)
		for _, e := range entries {
			ids = append(ids, [3]uint16{e.ID, e.LastID, e.DeletedID})
		}
		return ids
	}

	added, err := store.AddICQCatalogEntry(ctx, ICQCatalogPrograms, twoParts)
	require.NoError(t, err)
	assert.Equal(t, uint16(24), added.ID)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogPrograms, plain)
	require.NoError(t, err)
	assert.Equal(t, [][3]uint16{{24, 25, 0}, {26, 26, 0}}, ids(ICQCatalogPrograms))

	assert.NoError(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogPrograms, 24))
	assert.ErrorIs(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogPrograms, 24), ErrICQCatalogEntryNotFound)
	assert.ErrorIs(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogPrograms, 25), ErrICQCatalogEntryNotFound)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogPrograms, plain)
	require.NoError(t, err)
	assert.Equal(t, [][3]uint16{{24, 25, 27}, {26, 26, 0}, {28, 28, 0}}, ids(ICQCatalogPrograms))

	entries, err := store.ICQCatalogEntries(ctx, ICQCatalogPrograms)
	require.NoError(t, err)
	assert.Equal(t, twoParts.Program, entries[0].Program)

	music := ICQCatalogEntry{Group: 20, Name: "Music"}
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogChatGroups, music)
	require.NoError(t, err)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogChatGroups, music)
	assert.ErrorIs(t, err, ErrICQChatGroupExists)
	assert.NoError(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogChatGroups, 10))
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogChatGroups, music)
	assert.NoError(t, err)
	assert.Equal(t, [][3]uint16{{10, 10, 11}, {12, 12, 0}}, ids(ICQCatalogChatGroups))

	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogTips, ICQCatalogEntry{})
	assert.ErrorIs(t, err, ErrICQCatalogEntryInvalid)

	_, err = store.db.Exec(`UPDATE icqCatalog SET deletedID = 0x7FFD WHERE catalog = 'programs' AND id = 24`)
	require.NoError(t, err)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogPrograms, twoParts)
	assert.ErrorIs(t, err, ErrICQCatalogFull)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogPrograms, plain)
	assert.NoError(t, err)
	assert.NoError(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogPrograms, 26))
	assert.ErrorIs(t, store.DeleteICQCatalogEntry(ctx, ICQCatalogPrograms, 28), ErrICQCatalogFull)
}

func TestSQLiteUserStore_AddOriginalICQCatalog(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	store, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()

	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogPrograms,
		ICQCatalogEntry{Program: &ICQProgram{Name: "Quake", Kind: ICQProgramPlain}})
	require.NoError(t, err)
	_, err = store.AddICQCatalogEntry(ctx, ICQCatalogChatGroups, ICQCatalogEntry{Group: 3, Name: "Board Games"})
	require.NoError(t, err)

	for catalog, want := range map[ICQCatalog]int{ICQCatalogPrograms: 22, ICQCatalogChatGroups: 8, ICQCatalogTips: 0} {
		original, err := OriginalICQCatalog(catalog)
		require.NoError(t, err)
		require.Len(t, original, want)
		for _, entry := range original {
			assert.NoError(t, entry.Validate(catalog))
			assert.True(t, entry.Preinstalled || entry.Program != nil && entry.Program.Preinstalled)
		}
		if want == 0 {
			continue
		}

		added, err := store.AddOriginalICQCatalog(ctx, catalog)
		require.NoError(t, err)
		assert.Len(t, added, want-1)
		again, err := store.AddOriginalICQCatalog(ctx, catalog)
		require.NoError(t, err)
		assert.Empty(t, again)

		stored, err := store.ICQCatalogEntries(ctx, catalog)
		require.NoError(t, err)
		assert.Equal(t, added, stored[1:])

		require.NoError(t, store.DeleteICQCatalogEntry(ctx, catalog, added[0].ID))
		again, err = store.AddOriginalICQCatalog(ctx, catalog)
		require.NoError(t, err)
		assert.Len(t, again, 1)
	}
}
