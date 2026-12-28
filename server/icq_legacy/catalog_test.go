package icq_legacy

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
)

// testCatalog holds the entries that a mock service returns.
type testCatalog map[state.ICQCatalog][]state.ICQCatalogEntry

func expectCatalog(service *mockLegacyService, catalog *testCatalog) {
	service.EXPECT().CatalogEntries(mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, name state.ICQCatalog) ([]state.ICQCatalogEntry, error) {
			return (*catalog)[name], nil
		}).Maybe()
}

// testCatalogs has an entry of each sort: programs in one and in two parts, a
// preinstalled one, and deleted ones.
var testCatalogs = testCatalog{
	state.ICQCatalogServers: {
		{ID: 1, LastID: 1, DeletedID: 3, Host: "old.lan", Port: 4000},
		{ID: 2, LastID: 2, Host: "a.lan", Port: 4000},
	},
	state.ICQCatalogTips: {
		{ID: 1, LastID: 1, DeletedID: 2, Text: "old"},
		{ID: 3, LastID: 3, Text: "Так"},
	},
	state.ICQCatalogChatGroups: {
		{ID: 1, LastID: 1, DeletedID: 2, Group: 3, Name: "Old"},
		{ID: 3, LastID: 3, Group: 20, Name: "Music"},
	},
	state.ICQCatalogPrograms: {
		{ID: 24, LastID: 24, Program: &state.ICQProgram{Name: "P", Kind: 2, Executable: "p.exe", Preinstalled: true}},
		{ID: 25, LastID: 26, DeletedID: 32, Program: &state.ICQProgram{Name: "D", Kind: 4}},
		{ID: 27, LastID: 28, Program: &state.ICQProgram{Name: "S", Kind: 6, Extension: "s", Command: "%h", Servers: []string{"s.lan"}}},
		{ID: 29, LastID: 30, Program: &state.ICQProgram{Name: "M", Kind: 8, Executable: "m", Servers: []string{"m.lan"},
			Params: []state.ICQProgramParam{{Name: "L", Changeable: true, Values: []string{"1", "2"}}}}},
		{ID: 31, LastID: 31, Program: &state.ICQProgram{Name: "C", Kind: 1, Extension: "c", Command: "x", HomePage: "h"}},
	},
}

func TestCatalogClient_records_originalEntries(t *testing.T) {
	for _, catalog := range []state.ICQCatalog{state.ICQCatalogPrograms, state.ICQCatalogChatGroups} {
		entries, err := state.OriginalICQCatalog(catalog)
		assert.NoError(t, err)
		for i := range entries {
			entries[i].ID, entries[i].LastID = uint16(i+1), uint16(i+1)
		}
		assert.Len(t, v3CatalogClient.records(catalog, entries), len(entries))
		for _, client := range []catalogClient{v4CatalogClient, v5CatalogClient98a, v5CatalogClient99a} {
			assert.Empty(t, client.records(catalog, entries))
		}
		entries[0].DeletedID = 100
		assert.Empty(t, v4CatalogClient.records(catalog, entries))
	}
	entries, err := state.OriginalICQCatalog(state.ICQCatalogChatGroups)
	assert.NoError(t, err)
	assert.Empty(t, v5GroupRecords(entries))
}

func TestCatalogClient_records(t *testing.T) {
	tests := []struct {
		name    string
		client  catalogClient
		catalog state.ICQCatalog
		version uint32
		want    []uint32
	}{
		{"V1 programs in one part, no deletion", v1CatalogClient, state.ICQCatalogPrograms, 0, []uint32{24, 31}},
		{"V1 is up to date", v1CatalogClient, state.ICQCatalogPrograms, 31, nil},
		{"V1 gets no deleted server", v1CatalogClient, state.ICQCatalogServers, 0, []uint32{2}},
		{"V2 without kind 8", v2CatalogClient, state.ICQCatalogPrograms, 0, []uint32{24, 27, 28, 31, 32}},
		{"V2 with the first part of a program", v2CatalogClient, state.ICQCatalogPrograms, 27, []uint32{28, 31, 32}},
		{"V3 has all kinds", v3CatalogClient, state.ICQCatalogPrograms, 0, []uint32{24, 27, 28, 29, 30, 31, 32}},
		{"V4 brings programs", v4CatalogClient, state.ICQCatalogPrograms, 23, []uint32{27, 28, 29, 30, 31, 32}},
		{"99a has programs in one part", v5CatalogClient99a, state.ICQCatalogPrograms, 23, []uint32{28, 30, 31, 32}},
		{"tips have no deletion", v3CatalogClient, state.ICQCatalogTips, 0, []uint32{3}},
		{"server deletion", v3CatalogClient, state.ICQCatalogServers, 0, []uint32{2, 3}},
		{"chat group that replaced an installed one", v4CatalogClient, state.ICQCatalogChatGroups, 0, []uint32{1, 2, 3}},
		{"empty catalog", v3CatalogClient, "none", 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records := tt.client.records(tt.catalog, testCatalogs[tt.catalog])
			version, ids := tt.version, []uint32(nil)
			for record := nextCatalogRecord(records, version); record != nil; record = nextCatalogRecord(records, version) {
				version = record.id
				ids = append(ids, version)
			}
			assert.Equal(t, tt.want, ids)
			assert.Equal(t, version, max(tt.version, newestCatalogRecord(records)))
		})
	}
}

// catalogHex returns a catalog body: the kind, the id and the rest in hex.
func catalogHex(kind uint16, id uint32, rest string) string {
	body := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint16(nil, kind), id)
	return hex.EncodeToString(body) + strings.ReplaceAll(rest, " ", "")
}

func TestCatalogBody(t *testing.T) {
	tests := []struct {
		catalog state.ICQCatalog
		version uint32
		want    string
	}{
		{state.ICQCatalogServers, 0, catalogHex(10, 2, "06 00 61 2e 6c 61 6e 00 a0 0f 00 00")},
		{state.ICQCatalogServers, 2, catalogHex(30, 3, "01 00 00 00")},
		{state.ICQCatalogTips, 0, catalogHex(25, 3, "04 00 d2 e0 ea 00")},
		{state.ICQCatalogChatGroups, 1, catalogHex(100, 2, "04 00 44 20 31 00")},
		{state.ICQCatalogChatGroups, 2, catalogHex(100, 3, "0d 00 41 20 32 30 09 5b 4d 75 73 69 63 5d 00")},
		{state.ICQCatalogPrograms, 26, catalogHex(20, 27, "02 00 53 00 06 00 00 00 02 00 73 00 01 00 00 01 00 00 03 00 25 68 00")},
		{state.ICQCatalogPrograms, 27, catalogHex(20, 28, "01 00 00 07 00 00 00 01 00 00 01 00 00"+
			hex.EncodeToString([]byte("\x0b\x001|s.lan|0|\x00"))+"01 00 00")},
		{state.ICQCatalogPrograms, 31, catalogHex(40, 32, "1a 00 00 00")},
	}
	for _, tt := range tests {
		record := nextCatalogRecord(v3CatalogClient.records(tt.catalog, testCatalogs[tt.catalog]), tt.version)
		assert.Equal(t, tt.want, hex.EncodeToString(catalogBody(tt.catalog, record, charmap.Windows1251)))
	}
}

func TestV1Handler_Catalog(t *testing.T) {
	e := newV1Env(t)
	e.catalog = testCatalogs
	session := e.online(100001, 5)
	e.receive(session, "01 00 ba 04 09 00 a1 86 01 00 00 00 00 00")
	e.receive(session, "01 00 ba 04 0a 00 a1 86 01 00 02 00 00 00")
	e.assertSent(session.Addr, "01 00 0a 00 09 00",
		"01 00 82 00 05 00"+catalogHex(10, 2, "06 00 61 2e 6c 61 6e 00 a0 0f 00 00"), "01 00 0a 00 0a 00")
}

func TestV2Handler_Catalog(t *testing.T) {
	e := newV2Env(t)
	e.catalog = testCatalogs
	session := e.online(testV2Dave, 5)
	e.receive(session, "02 00 c4 04 09 00 a5 86 01 00 1f 00 00 00")
	e.assertSent(session.Addr, "02 00 0a 00 09 00", "02 00 82 00 05 00"+catalogHex(40, 32, "1a 00 00 00"))

	session.ClientBuild = v2ClientTypeMac << 16
	e.receive(session, "02 00 c4 04 0a 00 a5 86 01 00 1f 00 00 00")
	assert.Len(t, e.sent[session.Addr.String()], 3)
}

func TestV3Handler_Catalog(t *testing.T) {
	for _, groupware := range []bool{false, true} {
		e := newV3Env(t, groupware)
		e.catalog = testCatalogs
		session := e.online(testV3Taras, 5)
		e.request(session, ICQLegacyCmdGetPrograms, "1f 00 00 00",
			v3Hex(ICQLegacySrvCatalog, 5, 0, testV3Taras, catalogHex(40, 32, "1a 00 00 00")))
	}
	e := newV3Env(t, false)
	e.catalog = testCatalogs
	session := e.online(testV3Taras, 5)
	e.request(session, ICQLegacyCmdGetChatGroups, "64 00 01 00 00 00",
		v3Hex(ICQLegacySrvCatalog, 5, 0, testV3Taras, catalogHex(100, 2, "04 00 44 20 31 00")))
}

func TestV4Handler_Catalog(t *testing.T) {
	e := newV4Env(t)
	e.catalog = testCatalogs
	session := e.online(testV3Taras, 5)
	e.request(session, ICQLegacyCmdGetPrograms, "1f 00 00 00",
		v3Hex(ICQLegacySrvCatalog, 5, 0, testV3Taras, catalogHex(40, 32, "1a 00 00 00")))
	delete(e.sent, session.Addr.String())
	session.seen = nil
	session.ClientBuild = uint32(v4BuildCE)
	e.request(session, ICQLegacyCmdGetPrograms, "1f 00 00 00")
}

func TestV5Handler_Catalog(t *testing.T) {
	t.Run("98a", func(t *testing.T) {
		e := newV5Env(t)
		e.catalog = testCatalogs
		session := e.online(testV5Petro, v5Family98a)
		e.request(session, ICQLegacyCmdGetPrograms, "1f 00 00 00",
			v5Hex(ICQLegacySrvCatalog, 0, 0, testV5Petro, catalogHex(40, 32, "1a 00 00 00")))
		e.request(session, ICQLegacyCmdGetPrograms, "20 00 00 00")
		e.request(session, ICQLegacyCmdGetChatGroups, "64 00 01 00 00 00",
			v5Hex(ICQLegacySrvCatalog, 0, 0, testV5Petro, catalogHex(100, 2, "04 00 44 20 31 00")))
		assert.Equal(t, "ac1c002d"+"0300"+"0000"+"2000"+"0300"+"780000002d0005000a000500"+"0300",
			hex.EncodeToString(e.v5.loginReplyBody(v5Family98a, testV5ClientAddr.IP)))
	})
	t.Run("clients without lists", func(t *testing.T) {
		e := newV5Env(t)
		e.catalog = testCatalogs
		palm := e.online(testV5Petro, v5FamilyPalm)
		e.request(palm, ICQLegacyCmdGetPrograms, "00 00 00 00")
		b := e.online(testV5Olena, v5Family99b)
		e.request(b, ICQLegacyCmdMetaUser, "dc 05 d2 00 00 01 00 00 00",
			v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Olena, "f4 01 32"))
		assert.Equal(t, "040000"+"08", hex.EncodeToString(e.v5.loginReplyBody(v5Family99b, testV5ClientAddr.IP))[40:])
	})
	t.Run("99a", func(t *testing.T) {
		e := newV5Env(t)
		e.catalog = testCatalogs
		session := e.online(testV5Petro, v5Family99a)
		reply := func(body string) string {
			return v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, "f4 01 "+body)
		}
		// programs
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 0a 00 00 18 00 00 00",
			reply("0a 0a 00 03 1c 00 00 00 02 00 53 00 06 00 02 00 73 00 03 00 25 68 00 01 00 06 00 73 2e 6c 61 6e 00 00 00 01 00 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 0a 00 00 1d 00 00 00",
			reply("0a 0a 00 03 1e 00 00 00 02 00 4d 00 08 00 02 00 6d 00 01 00 00 01 00 06 00 6d 2e 6c 61 6e 00 "+
				"01 00 02 00 4c 00 01 00 00 00 02 00 02 00 31 00 02 00 32 00 01 00 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 0a 00 00 20 00 00 00", reply("0a 0a 00 01 20 00 00 00 1a 00 00 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 0a 00 00 21 00 00 00", reply("32"))
		// servers, whose versions start at 0x386D4380
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 14 00 00 01 00 00 36",
			reply("0a 14 00 03 82 43 6d 38 a0 0f 06 00 61 2e 6c 61 6e 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 14 00 00 83 43 6d 38", reply("0a 14 00 01 83 43 6d 38 81 43 6d 38"))
		// groups: entry 1 replaces the installed group 3, entry 2 deletes it, entry 3 is new
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 28 00 00 01 00 00 36", reply("0a 28 00 01 82 43 6d 38 02 00 00 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 28 00 00 83 43 6d 38", reply("0a 28 00 03 83 43 6d 38 03 00 04 00 4f 6c 64 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 28 00 00 84 43 6d 38", reply("0a 28 00 01 85 43 6d 38 83 43 6d 38"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 28 00 00 86 43 6d 38", reply("0a 28 00 03 87 43 6d 38 14 00 06 00 4d 75 73 69 63 00"))
		e.request(session, ICQLegacyCmdMetaUser, "dc 05 32 00 00 01 00 00 00", reply("32"))

		assert.Equal(t, "1300"+"03"+"0a20000000"+"1483436d38"+"2887436d38"+"08",
			hex.EncodeToString(e.v5.loginReplyBody(v5Family99a, testV5ClientAddr.IP))[40:])
	})
}
