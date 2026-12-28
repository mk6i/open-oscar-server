package icq_legacy

import (
	"encoding/binary"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

// maxAnnouncements is the number of announcements that a client gets. ICQ 98a
// keeps no more than the last ten.
const maxAnnouncements = 10

// announcementsAfter returns the announcements after the last one that a client
// has, the oldest first.
func (h *BaseHandler) announcementsAfter(last uint32) []catalogRecord {
	records := h.catalogRecords(state.ICQCatalogAnnouncements, catalogClient{})
	records = records[max(0, len(records)-maxAnnouncements):]
	for len(records) > 0 && records[0].id <= last {
		records = records[1:]
	}
	return records
}

// announcementBody returns the body of an announcement (0x01C2) for ICQ 1.x and
// Groupware: its id, the text, the link and the caption of the button.
func announcementBody(record catalogRecord, charset encoding.Encoding) []byte {
	entry := record.entry
	return appendTexts(binary.LittleEndian.AppendUint32(nil, record.id), charset, entry.Text, entry.Link, entry.LinkName)
}

// announcementBody98a returns the body of an announcement (0x01C2) for ICQ 98a:
// its id, the text, the name of the link, the link and the date.
func announcementBody98a(record catalogRecord, charset encoding.Encoding) []byte {
	entry := record.entry
	return appendTexts(binary.LittleEndian.AppendUint32(nil, record.id), charset,
		entry.Text, entry.LinkName, entry.Link, entry.Date)
}

// appendTexts appends strings in the code page of a client to a packet body.
func appendTexts(body []byte, charset encoding.Encoding, texts ...string) []byte {
	for _, text := range texts {
		body = appendString(body, encodeLegacyText(charset, text))
	}
	return body
}
