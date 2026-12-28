package icq_legacy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
)

func TestAnnouncementBody(t *testing.T) {
	record := func(id uint32, entry state.ICQCatalogEntry) catalogRecord { return catalogRecord{id: id, entry: entry} }
	assert.Equal(t, v3Bytes(t, "01 00 00 00 11 00 41 41 41 20 66 69 72 73 74 20 73 74 72 69 6e 67 00 0b 00 42 42 42 20 73 65 63 "+
		"6f 6e 64 00 15 00 68 74 74 70 3a 2f 2f 63 63 63 2e 74 65 73 74 2e 6c 61 6e 2f 00"),
		announcementBody(record(1, state.ICQCatalogEntry{Text: "AAA first string", Link: "BBB second", LinkName: "http://ccc.test.lan/"}),
			charmap.Windows1251))
	assert.Equal(t, v3Bytes(t, "03 00 00 00 1c 00 54 68 69 72 64 20 73 79 73 74 65 6d 20 6d 65 73 73 61 67 65 20 74 65 78 74 20 "+
		"41 00 1d 00 68 74 74 70 3a 2f 2f 62 62 62 2e 74 65 73 74 2e 6c 61 6e 2f 62 2d 73 74 72 69 6e 67 "+
		"00 1d 00 68 74 74 70 3a 2f 2f 63 63 63 2e 74 65 73 74 2e 6c 61 6e 2f 63 2d 73 74 72 69 6e 67 00 "+
		"01 00 00"),
		announcementBody98a(record(3, state.ICQCatalogEntry{
			Text: "Third system message text A", LinkName: "http://bbb.test.lan/b-string", Link: "http://ccc.test.lan/c-string",
		}), charmap.Windows1251))
}

func TestHandlers_Announcements(t *testing.T) {
	entries := testCatalog{state.ICQCatalogAnnouncements: {
		{ID: 1, LastID: 1, Text: "a", Link: "b", LinkName: "c", Date: "d"},
		{ID: 2, LastID: 2, DeletedID: 4, Text: "deleted"},
		{ID: 3, LastID: 3, Text: "e"},
	}}
	const (
		first     = "01 00 00 00 02 00 61 00 02 00 62 00 02 00 63 00"
		second    = "03 00 00 00 02 00 65 00 01 00 00 01 00 00"
		first98a  = "01 00 00 00 02 00 61 00 02 00 63 00 02 00 62 00 02 00 64 00"
		second98a = "03 00 00 00 02 00 65 00 01 00 00 01 00 00 01 00 00"
	)

	v2 := newV2Env(t)
	v2.catalog = entries
	dave := v2.online(testV2Dave, 5)
	v2.receive(dave, "02 00 f6 04 03 00 a5 86 01 00 00 00 00 00")
	v2.receive(dave, "02 00 f6 04 04 00 a5 86 01 00 03 00 00 00")
	v2.assertSent(dave.Addr, "02 00 0a 00 03 00", "02 00 c2 01 05 00"+first, "02 00 c2 01 06 00"+second, "02 00 0a 00 04 00")

	groupware := newV3Env(t, true)
	groupware.catalog = entries
	session := groupware.online(testOleh, 0)
	groupware.request(session, ICQLegacyCmdGetAnnounce, "00 00 00 00",
		v3Hex(ICQLegacySrvAnnouncement, 0, 0, testOleh, first), v3Hex(ICQLegacySrvAnnouncement, 1, 0, testOleh, second))

	v3 := newV3Env(t, false)
	v3.catalog = entries
	session = v3.online(testV3Taras, 0)
	v3.request(session, ICQLegacyCmdGetAnnounce, "00 00 00 00", v3Hex(ICQLegacySrvAnnouncement, 0, 0, testV3Taras, first98a))

	v4 := newV4Env(t)
	v4.catalog = entries
	session = v4.online(testV3Taras, 0)
	v4.request(session, ICQLegacyCmdGetAnnounce, "01 00 00 00", v3Hex(ICQLegacySrvAnnouncement, 0, 0, testV3Taras, second98a))

	v5 := newV5Env(t)
	v5.catalog = entries
	session = v5.online(testV5Petro, v5Family98a)
	v5.request(session, ICQLegacyCmdGetAnnounce, "00 00 00 00", v5Hex(ICQLegacySrvAnnouncement, 0, 0, testV5Petro, first98a))
	v5.request(session, ICQLegacyCmdGetAnnounce, "03 00 00 00")
}

func TestAnnouncementsAfter_limit(t *testing.T) {
	e := newV2Env(t)
	for id := uint16(1); id <= 12; id++ {
		if e.catalog == nil {
			e.catalog = testCatalog{}
		}
		e.catalog[state.ICQCatalogAnnouncements] = append(e.catalog[state.ICQCatalogAnnouncements], state.ICQCatalogEntry{ID: id, LastID: id})
	}
	h := &e.handler.BaseHandler
	assert.Len(t, h.announcementsAfter(0), maxAnnouncements)
	assert.Equal(t, uint32(3), h.announcementsAfter(0)[0].id)
	assert.Len(t, h.announcementsAfter(11), 1)
	assert.Empty(t, h.announcementsAfter(12))
	assert.Equal(t, uint16(12), h.newestCatalogID(state.ICQCatalogAnnouncements, v2CatalogClient))
}
