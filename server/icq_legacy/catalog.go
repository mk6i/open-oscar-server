package icq_legacy

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"slices"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

// Kinds of records in a catalog packet (0x0082).
const (
	catalogAddServer     uint16 = 10
	catalogAddProgram    uint16 = 20
	catalogAddTip        uint16 = 25
	catalogDeleteServer  uint16 = 30
	catalogDeleteProgram uint16 = 40
	catalogChatGroup     uint16 = 100
)

// catalogClient describes which records of the catalogs a client can load.
type catalogClient struct {
	// maxProgramKind is the highest kind of program that the client stores.
	maxProgramKind state.ICQProgramKind
	// deletes is set if the client removes entries on request.
	deletes bool
	// hasInstalled is set if the installation of the client brings programs and
	// chat groups.
	hasInstalled bool
	// wholePrograms is set if a program with servers is one record and not two.
	wholePrograms bool
}

// catalogRecord is one step of a catalog: a new entry or the deletion of one.
type catalogRecord struct {
	id         uint32
	deletes    uint32 // id of the entry to delete, or 0
	secondPart bool   // the servers and parameters of the program in the record before
	entry      state.ICQCatalogEntry
}

// records returns the records that the client can load, in the order of their
// ids. Deleted entries are left out. Their deletions are not, because a client may
// have loaded the entry before. A deleted chat group is not left out, because it
// also removes the installed group with the same number.
func (c catalogClient) records(catalog state.ICQCatalog, entries []state.ICQCatalogEntry) []catalogRecord {
	var records []catalogRecord
	for _, entry := range entries {
		program := entry.Program
		if program != nil && program.Kind > c.maxProgramKind {
			continue
		}
		if c.hasInstalled && (entry.Preinstalled || program != nil && program.Preinstalled) {
			continue
		}
		first, last := uint32(entry.ID), uint32(entry.LastID)
		switch {
		case entry.DeletedID != 0:
			if c.deletes && catalog != state.ICQCatalogTips && catalog != state.ICQCatalogAnnouncements {
				records = append(records, catalogRecord{id: uint32(entry.DeletedID), deletes: last, entry: entry})
			}
			if catalog == state.ICQCatalogChatGroups {
				records = append(records, catalogRecord{id: first, entry: entry})
			}
		case first == last || c.wholePrograms:
			records = append(records, catalogRecord{id: last, entry: entry})
		default:
			records = append(records, catalogRecord{id: first, entry: entry},
				catalogRecord{id: last, secondPart: true, entry: entry})
		}
	}
	slices.SortFunc(records, func(a, b catalogRecord) int { return cmp.Compare(a.id, b.id) })
	return records
}

// nextCatalogRecord returns the first record after the version of the client,
// or nil.
func nextCatalogRecord(records []catalogRecord, version uint32) *catalogRecord {
	for i, record := range records {
		if record.id > version {
			return &records[i]
		}
	}
	return nil
}

// newestCatalogRecord returns the id of the last record, or 0.
func newestCatalogRecord(records []catalogRecord) uint32 {
	if len(records) == 0 {
		return 0
	}
	return records[len(records)-1].id
}

// catalogRecords returns the records of a catalog that a client can load.
func (h *BaseHandler) catalogRecords(catalog state.ICQCatalog, client catalogClient) []catalogRecord {
	return client.records(catalog, h.catalogEntries(catalog))
}

// catalogEntries returns the entries of a catalog, or none after an error.
func (h *BaseHandler) catalogEntries(catalog state.ICQCatalog) []state.ICQCatalogEntry {
	entries, err := h.service.CatalogEntries(context.Background(), catalog)
	if err != nil {
		h.logger.Error("failed to load catalog", "catalog", catalog, "err", err)
	}
	return entries
}

// newestCatalogID returns the id of the newest record for the login reply.
func (h *BaseHandler) newestCatalogID(catalog state.ICQCatalog, client catalogClient) uint16 {
	return uint16(newestCatalogRecord(h.catalogRecords(catalog, client)))
}

// setNewestCatalogIDs sets the ids of the newest records in the login reply of the
// clients that call themselves ICQ 98a: servers, announcements, programs, tips and
// chat groups.
// The client requests the lists that are newer than its own.
func (h *BaseHandler) setNewestCatalogIDs(words *[11]uint16, client catalogClient) {
	words[0] = h.newestCatalogID(state.ICQCatalogServers, client)
	words[1] = h.newestCatalogID(state.ICQCatalogAnnouncements, client)
	words[2] = h.newestCatalogID(state.ICQCatalogPrograms, client)
	words[3] = h.newestCatalogID(state.ICQCatalogTips, client)
	words[10] = h.newestCatalogID(state.ICQCatalogChatGroups, client)
}

// nextCatalogPacket returns the body of the packet with the record after the
// version of the client, or nil if the client has all records.
func (h *BaseHandler) nextCatalogPacket(
	command uint16, version uint32, client catalogClient, charset encoding.Encoding,
) []byte {
	catalog := catalogOf(command)
	record := nextCatalogRecord(h.catalogRecords(catalog, client), version)
	if record == nil {
		return nil
	}
	h.logger.Debug("sending catalog record", "catalog", catalog, "version", version, "id", record.id)
	return catalogBody(catalog, record, charset)
}

// catalogOf returns the catalog that a command requests.
func catalogOf(command uint16) state.ICQCatalog {
	switch command {
	case ICQLegacyCmdGetServers:
		return state.ICQCatalogServers
	case ICQLegacyCmdGetPrograms:
		return state.ICQCatalogPrograms
	case ICQLegacyCmdGetTips:
		return state.ICQCatalogTips
	}
	return state.ICQCatalogChatGroups
}

// catalogBody returns the body of a catalog packet: the kind of the record, its
// id and its fields.
func catalogBody(catalog state.ICQCatalog, record *catalogRecord, charset encoding.Encoding) []byte {
	entry := record.entry
	header := func(kind uint16) []byte {
		return binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint16(nil, kind), record.id)
	}
	text := func(body []byte, s string) []byte {
		return appendString(body, encodeLegacyText(charset, s))
	}

	switch catalog {
	case state.ICQCatalogServers:
		if record.deletes != 0 {
			return binary.LittleEndian.AppendUint32(header(catalogDeleteServer), record.deletes)
		}
		return binary.LittleEndian.AppendUint32(text(header(catalogAddServer), entry.Host), uint32(entry.Port))
	case state.ICQCatalogTips:
		return text(header(catalogAddTip), entry.Text)
	case state.ICQCatalogChatGroups:
		if record.deletes != 0 {
			return text(header(catalogChatGroup), fmt.Sprintf("D %d", record.deletes))
		}
		return text(header(catalogChatGroup), fmt.Sprintf("A %d\t[%s]", entry.Group, entry.Name))
	}

	if record.deletes != 0 {
		return binary.LittleEndian.AppendUint32(header(catalogDeleteProgram), record.deletes)
	}
	program := entry.Program
	name, kind, extension := program.Name, uint32(program.Kind), program.Extension
	executable, homePage, command := program.Executable, program.HomePage, program.Command
	if record.secondPart {
		// the kind of a second part follows the kind of the first
		name, kind, extension = "", kind+1, ""
		executable, homePage, command = program.ServerExecutable, program.ServerList(), program.ServerCommand
	}
	body := binary.LittleEndian.AppendUint32(text(header(catalogAddProgram), name), kind)
	for _, s := range []string{extension, executable, homePage, command} {
		body = text(body, s)
	}
	return body
}
