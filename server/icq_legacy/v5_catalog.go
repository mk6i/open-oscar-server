package icq_legacy

import (
	"encoding/binary"
	"maps"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	// v5ReplyList is the reply to v5ReqListUpdate.
	v5ReplyList uint16 = 0x01F4

	// Operations of a list record.
	v5ListDelete uint8 = 1
	v5ListAdd    uint8 = 3

	// v5ListStart is added to the ids of lists that the 99a client installs as
	// files. The versions of these files are Unix times up to August 1999, and the
	// client requests only a higher version. The value is 1 January 2000.
	v5ListStart uint32 = 946684800
)

// v5Lists are the lists that the 99a client loads record by record, in the order
// of the login reply.
var v5Lists = []struct {
	number  uint8
	catalog state.ICQCatalog
	start   uint32
}{
	{10, state.ICQCatalogPrograms, 0},
	{20, state.ICQCatalogServers, v5ListStart},
	{40, state.ICQCatalogChatGroups, v5ListStart},
}

// v5CatalogClient98a describes the catalogs of the 98a client.
var v5CatalogClient98a = catalogClient{maxProgramKind: state.ICQProgramServerPlain, deletes: true, hasInstalled: true}

// v5CatalogClient99a describes the catalogs of the 99a client.
var v5CatalogClient99a = catalogClient{
	maxProgramKind: state.ICQProgramServerPlain, deletes: true, hasInstalled: true, wholePrograms: true,
}

// v5InstalledGroups maps the chat groups in the installation of the 99a client
// to the ids of their elements. Group 5 does not exist.
var v5InstalledGroups = map[uint16]uint32{1: 0, 2: 1, 3: 2, 4: 3, 6: 4, 7: 5, 8: 6, 9: 7, 10: 8, 11: 9}

// handleCatalogReq sends the 98a client the record after its version from the
// server list (0x04BA), the external programs (0x04C4), the tips (0x04CE) or the
// random chat groups (0x0640). The client asks again after each record.
func (h *V5Handler) handleCatalogReq(session *LegacySession, pkt *v5Packet) error {
	if session.v5Client().family != v5Family98a {
		return nil
	}
	r := bodyReader{data: pkt.Data}
	if pkt.Command == ICQLegacyCmdGetChatGroups {
		r.uint16() // kind of the list
	}
	body := h.nextCatalogPacket(pkt.Command, r.uint32(), v5CatalogClient98a, h.charsetOf(session))
	if r.failed || body == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvCatalog, body)
}

// v5ListRecord is a record of a list for the 99a client.
type v5ListRecord struct {
	version uint32
	deletes *uint32 // id of the element to delete, or nil
	entry   state.ICQCatalogEntry
}

// v5GroupRecords returns the changes of the chat groups for a client that has
// groups of its own. The client keeps two groups with the same number, so an
// entry gives two steps: 2n deletes the group with this number, 2n+1 adds the
// new one. The deletion of an entry has only the step 2n+1.
func v5GroupRecords(entries []state.ICQCatalogEntry) []v5ListRecord {
	elements := make(map[uint16]uint32, len(v5InstalledGroups))
	maps.Copy(elements, v5InstalledGroups)
	var records []v5ListRecord
	for _, record := range v5CatalogClient99a.records(state.ICQCatalogChatGroups, entries) {
		group := record.entry.Group
		step := 2 * record.id
		if record.deletes != 0 {
			step++
		}
		if element, ok := elements[group]; ok {
			records = append(records, v5ListRecord{version: v5ListStart + step, deletes: &element})
			delete(elements, group)
		}
		if record.deletes == 0 {
			elements[group] = v5ListStart + step + 1
			records = append(records, v5ListRecord{version: v5ListStart + step + 1, entry: record.entry})
		}
	}
	return records
}

// listRecords returns the records of a list for the 99a client.
func (h *V5Handler) listRecords(catalog state.ICQCatalog, start uint32) []v5ListRecord {
	if catalog == state.ICQCatalogChatGroups {
		return v5GroupRecords(h.catalogEntries(catalog))
	}
	var records []v5ListRecord
	for _, record := range h.catalogRecords(catalog, v5CatalogClient99a) {
		listRecord := v5ListRecord{version: start + record.id, entry: record.entry}
		if record.deletes != 0 {
			element := start + record.deletes
			listRecord.deletes = &element
		}
		records = append(records, listRecord)
	}
	return records
}

// appendListVersions appends the newest versions of the lists to a login reply:
// their count, then the number and the version of each. Lists without records are
// left out.
func (h *V5Handler) appendListVersions(body []byte) []byte {
	count := len(body)
	body = append(body, 0)
	for _, list := range v5Lists {
		if records := h.listRecords(list.catalog, list.start); len(records) > 0 {
			body[count]++
			body = binary.LittleEndian.AppendUint32(append(body, list.number), records[len(records)-1].version)
		}
	}
	return body
}

// handleListUpdate sends the next record of a list (0x05DC). The client names the
// first version that it doesn't have, and asks again until it has the newest one.
func (h *V5Handler) handleListUpdate(session *LegacySession, req *v5Request) error {
	number := req.body.uint16()
	req.body.uint8() // version of Windows
	version := req.body.uint32()
	if !req.is99a || req.body.failed {
		return h.sendReply(session, req, v5ReplyList, v5ResultFail, nil)
	}
	for _, list := range v5Lists {
		if uint16(list.number) != number {
			continue
		}
		for _, record := range h.listRecords(list.catalog, list.start) {
			if record.version >= version {
				return h.sendReply(session, req, v5ReplyList, v5ResultOK, v5ListBody(number, list.catalog, record, req.charset))
			}
		}
	}
	return h.sendReply(session, req, v5ReplyList, v5ResultFail, nil)
}

// v5ListBody returns the number of a list, the operation, the version of the
// record and the element, or the id of the element to delete.
func v5ListBody(number uint16, catalog state.ICQCatalog, record v5ListRecord, charset encoding.Encoding) []byte {
	operation := v5ListAdd
	if record.deletes != nil {
		operation = v5ListDelete
	}
	body := append(binary.LittleEndian.AppendUint16(nil, number), operation)
	body = binary.LittleEndian.AppendUint32(body, record.version)
	if record.deletes != nil {
		return binary.LittleEndian.AppendUint32(body, *record.deletes)
	}

	text := func(items ...string) {
		for _, item := range items {
			body = appendString(body, encodeLegacyText(charset, item))
		}
	}
	list := func(items []string) {
		body = binary.LittleEndian.AppendUint16(body, uint16(len(items)))
		text(items...)
	}
	switch catalog {
	case state.ICQCatalogServers:
		body = binary.LittleEndian.AppendUint16(body, record.entry.Port)
		text(record.entry.Host)
		return body
	case state.ICQCatalogChatGroups:
		body = binary.LittleEndian.AppendUint16(body, record.entry.Group)
		text(record.entry.Name)
		return body
	}

	program := record.entry.Program
	text(program.Name)
	body = binary.LittleEndian.AppendUint16(body, uint16(program.Kind))
	switch program.Kind {
	case state.ICQProgramDocument, state.ICQProgramServerDocument:
		text(program.Extension, program.Command)
	case state.ICQProgramPlain, state.ICQProgramServerPlain:
		text(program.Executable, program.Command)
	case state.ICQProgramGeneratedFile:
		text(program.Extension, program.Executable, program.Command)
	case state.ICQProgramClientServer:
		text(program.Executable, program.ServerExecutable, program.Command, program.ServerCommand)
	}
	if program.Kind.HasServers() {
		list(program.Servers)
	}
	if program.Kind == state.ICQProgramServerDocument || program.Kind == state.ICQProgramServerPlain {
		body = binary.LittleEndian.AppendUint16(body, uint16(len(program.Params)))
		for _, param := range program.Params {
			text(param.Name)
			var changeable uint32
			if param.Changeable {
				changeable = 1
			}
			body = binary.LittleEndian.AppendUint32(body, changeable)
			list(param.Values)
		}
	}
	text(program.HomePage)
	return body
}
