package state

import (
	"context"
	"database/sql"
	_ "embed" // for the original catalogs
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

var (
	// ErrICQCatalogEntryNotFound is returned for a catalog entry that does not
	// exist or is deleted.
	ErrICQCatalogEntryNotFound = errors.New("ICQ catalog entry not found")
	// ErrICQCatalogEntryInvalid is returned for an entry that clients can't load.
	ErrICQCatalogEntryInvalid = errors.New("invalid ICQ catalog entry")
	// ErrICQChatGroupExists is returned for a chat group number that is in use.
	ErrICQChatGroupExists = errors.New("ICQ chat group already exists")
	// ErrICQCatalogFull is returned when a catalog has no ids left.
	ErrICQCatalogFull = errors.New("ICQ catalog has no ids left")
)

// ICQCatalog names a list that legacy ICQ clients load from the server.
type ICQCatalog string

const (
	ICQCatalogServers       ICQCatalog = "servers"       // servers that the client may connect to
	ICQCatalogPrograms      ICQCatalog = "programs"      // external programs in the menu of a contact
	ICQCatalogTips          ICQCatalog = "tips"          // texts of the tip window
	ICQCatalogChatGroups    ICQCatalog = "chat-groups"   // groups of the random chat
	ICQCatalogAnnouncements ICQCatalog = "announcements" // messages of the server to all users
)

const (
	// maxICQCatalogID is the highest id, because clients compare the ids as
	// signed 16-bit values.
	maxICQCatalogID = 0x7FFF
	// firstICQProgramID follows the ids of the programs that ICQ 98a and 99a
	// install, which end at 23. These clients request only higher ids.
	firstICQProgramID = 24
	// firstICQChatGroupID follows the ids of the nine chat groups that ICQ 98a
	// installs from version 1.07 on.
	firstICQChatGroupID = 10
	// maxICQCatalogText is the longest text field of an entry in bytes.
	maxICQCatalogText = 259
	// maxICQTipText is the longest tip in bytes.
	maxICQTipText = 511
	// maxICQAnnouncementText and maxICQAnnouncementLink are the longest text and
	// the longest link, link name or date of an announcement in bytes.
	maxICQAnnouncementText = 450
	maxICQAnnouncementLink = 100
	// maxICQProgramExtension is the longest file extension in bytes.
	maxICQProgramExtension = 19
	// maxICQProgramSize limits the texts of a program in bytes, with the length
	// and the NUL of each, so that it fits into a datagram of 690 bytes.
	maxICQProgramSize = 620
	// icqTextOverhead is the length of a text (16 bits) and its NUL in a packet.
	icqTextOverhead = 3
	// maxICQProgramParams is the number of parameters that the client can show.
	maxICQProgramParams = 3
)

// ICQProgramKind says how an ICQ client starts an external program.
type ICQProgramKind uint8

const (
	ICQProgramDocument       ICQProgramKind = 1 // opens a generated file by its extension
	ICQProgramPlain          ICQProgramKind = 2 // runs the executable with the command line
	ICQProgramGeneratedFile  ICQProgramKind = 3 // runs the executable with a generated file
	ICQProgramClientServer   ICQProgramKind = 4 // one user runs a client, the other a server
	ICQProgramServerDocument ICQProgramKind = 6 // like ICQProgramDocument with a server to choose
	ICQProgramServerPlain    ICQProgramKind = 8 // like ICQProgramPlain with a server to choose
)

// HasServers reports whether programs of this kind have a list of servers.
func (k ICQProgramKind) HasServers() bool {
	return k == ICQProgramClientServer || k == ICQProgramServerDocument || k == ICQProgramServerPlain
}

// ICQProgramParam is a parameter that the user chooses when starting a program.
type ICQProgramParam struct {
	Name string `json:"name"`
	// Changeable lets the invited user choose another value.
	Changeable bool `json:"changeable"`
	// Values are the choices. The first one is the default.
	Values []string `json:"values"`
}

// ICQProgram is an external program that users start together from ICQ.
type ICQProgram struct {
	Name       string         `json:"name"`
	Kind       ICQProgramKind `json:"kind"`
	Extension  string         `json:"extension,omitempty"`
	Executable string         `json:"executable,omitempty"`
	HomePage   string         `json:"home_page,omitempty"`
	// Command is the command line or the template of the generated file.
	Command string `json:"command,omitempty"`
	// ServerExecutable and ServerCommand belong to ICQProgramClientServer.
	ServerExecutable string            `json:"server_executable,omitempty"`
	ServerCommand    string            `json:"server_command,omitempty"`
	Servers          []string          `json:"servers,omitempty"`
	Params           []ICQProgramParam `json:"params,omitempty"`
	// Preinstalled hides the program from clients whose installation brings it.
	Preinstalled bool `json:"preinstalled,omitempty"`
}

// ICQCatalogEntry is an entry of a list for legacy ICQ clients. The catalog
// decides which of the fields are used.
type ICQCatalogEntry struct {
	// ID is the number of the entry. LastID is greater by 1 for a program with a
	// list of servers, which some clients load in two parts, and equal otherwise.
	ID     uint16 `json:"-"`
	LastID uint16 `json:"-"`
	// DeletedID is the number of the deletion, or 0 for an existing entry.
	DeletedID uint16 `json:"-"`

	Host    string      `json:"host,omitempty"`    // ICQCatalogServers
	Port    uint16      `json:"port,omitempty"`    // ICQCatalogServers
	Text    string      `json:"text,omitempty"`    // ICQCatalogTips, ICQCatalogAnnouncements
	Group   uint16      `json:"group,omitempty"`   // number in ICQCatalogChatGroups
	Name    string      `json:"name,omitempty"`    // ICQCatalogChatGroups
	Program *ICQProgram `json:"program,omitempty"` // ICQCatalogPrograms
	// Preinstalled hides a chat group from clients whose installation brings it.
	// Programs have a field of their own.
	Preinstalled bool `json:"preinstalled,omitempty"`

	// These fields belong to ICQCatalogAnnouncements.
	Link     string `json:"link,omitempty"`      // address that the button opens
	LinkName string `json:"link_name,omitempty"` // caption of the button
	Date     string `json:"date,omitempty"`      // shown as it is, from ICQ 98a on
}

// checkICQCatalogText checks a text that clients copy to a buffer of fixed size.
// The length in UTF-8 is never shorter than in the code page of a client.
func checkICQCatalogText(field string, text string, maxLen int) error {
	if len(text) > maxLen {
		return fmt.Errorf("%w: %s is longer than %d bytes", ErrICQCatalogEntryInvalid, field, maxLen)
	}
	if strings.ContainsRune(text, 0) {
		return fmt.Errorf("%w: %s contains a NUL", ErrICQCatalogEntryInvalid, field)
	}
	return nil
}

// checkICQCatalogToken checks a required text without line breaks and tabs.
func checkICQCatalogToken(field string, text string) error {
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("%w: %s is empty", ErrICQCatalogEntryInvalid, field)
	}
	if strings.ContainsFunc(text, unicode.IsControl) {
		return fmt.Errorf("%w: %s contains a control character", ErrICQCatalogEntryInvalid, field)
	}
	return checkICQCatalogText(field, text, maxICQCatalogText)
}

// ServerList returns the servers and the parameters in the form in which clients
// store them: fields that end with '|'. The kinds with a server to choose have
// the number of items before each list.
func (p ICQProgram) ServerList() string {
	var sb strings.Builder
	add := func(items ...string) {
		for _, item := range items {
			sb.WriteString(item)
			sb.WriteByte('|')
		}
	}
	if p.Kind == ICQProgramClientServer {
		add(p.Servers...)
		return sb.String()
	}
	add(fmt.Sprint(len(p.Servers)))
	add(p.Servers...)
	add(fmt.Sprint(len(p.Params)))
	for _, param := range p.Params {
		changeable := "0"
		if param.Changeable {
			changeable = "1"
		}
		add(param.Name, changeable, fmt.Sprint(len(param.Values)))
		add(param.Values...)
	}
	return sb.String()
}

func (p ICQProgram) validate() error {
	switch p.Kind {
	case ICQProgramDocument, ICQProgramPlain, ICQProgramGeneratedFile,
		ICQProgramClientServer, ICQProgramServerDocument, ICQProgramServerPlain:
	default:
		return fmt.Errorf("%w: unknown program kind %d", ErrICQCatalogEntryInvalid, p.Kind)
	}
	if err := checkICQCatalogToken("name", p.Name); err != nil {
		return err
	}
	size := len(p.Name) + icqTextOverhead
	for _, field := range []struct {
		name, text string
		maxLen     int
	}{
		{"extension", p.Extension, maxICQProgramExtension},
		{"executable", p.Executable, maxICQCatalogText},
		{"home page", p.HomePage, maxICQCatalogText},
		{"command", p.Command, maxICQCatalogText},
		{"server executable", p.ServerExecutable, maxICQCatalogText},
		{"server command", p.ServerCommand, maxICQCatalogText},
	} {
		if err := checkICQCatalogText(field.name, field.text, field.maxLen); err != nil {
			return err
		}
		size += len(field.text) + icqTextOverhead
	}

	if p.Kind != ICQProgramClientServer && (p.ServerExecutable != "" || p.ServerCommand != "") {
		return fmt.Errorf("%w: only programs of kind %d have a server program", ErrICQCatalogEntryInvalid, ICQProgramClientServer)
	}
	if !p.Kind.HasServers() && len(p.Servers) > 0 {
		return fmt.Errorf("%w: programs of kind %d have no servers", ErrICQCatalogEntryInvalid, p.Kind)
	}
	choosesServer := p.Kind == ICQProgramServerDocument || p.Kind == ICQProgramServerPlain
	if choosesServer && len(p.Servers) == 0 {
		return fmt.Errorf("%w: programs of kind %d need a server", ErrICQCatalogEntryInvalid, p.Kind)
	}
	if !choosesServer && len(p.Params) > 0 {
		return fmt.Errorf("%w: programs of kind %d have no parameters", ErrICQCatalogEntryInvalid, p.Kind)
	}
	if len(p.Params) > maxICQProgramParams {
		return fmt.Errorf("%w: more than %d parameters", ErrICQCatalogEntryInvalid, maxICQProgramParams)
	}
	items := append([]string(nil), p.Servers...)
	for _, param := range p.Params {
		if len(param.Values) == 0 {
			return fmt.Errorf("%w: a parameter needs a value", ErrICQCatalogEntryInvalid)
		}
		items = append(append(items, param.Name), param.Values...)
	}
	for _, item := range items {
		size += len(item) + icqTextOverhead
		if err := checkICQCatalogToken("server or parameter", item); err != nil {
			return err
		}
		if strings.Contains(item, "|") {
			return fmt.Errorf("%w: a server or parameter contains '|'", ErrICQCatalogEntryInvalid)
		}
	}
	if p.Kind.HasServers() {
		if err := checkICQCatalogText("list of servers and parameters", p.ServerList(), maxICQCatalogText); err != nil {
			return err
		}
	}
	if size > maxICQProgramSize {
		return fmt.Errorf("%w: the texts are longer than %d bytes", ErrICQCatalogEntryInvalid, maxICQProgramSize)
	}
	return nil
}

// Validate reports whether clients can load the entry as part of a catalog. An
// entry that breaks a limit can stop a client.
func (e ICQCatalogEntry) Validate(catalog ICQCatalog) error {
	if e.Preinstalled && catalog != ICQCatalogChatGroups {
		return fmt.Errorf("%w: only chat groups can be marked as preinstalled here", ErrICQCatalogEntryInvalid)
	}
	switch catalog {
	case ICQCatalogServers:
		if e.Port == 0 {
			return fmt.Errorf("%w: port is missing", ErrICQCatalogEntryInvalid)
		}
		if strings.ContainsFunc(e.Host, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return fmt.Errorf("%w: host is not a name or an address", ErrICQCatalogEntryInvalid)
		}
		return checkICQCatalogToken("host", e.Host)
	case ICQCatalogTips:
		if strings.TrimSpace(e.Text) == "" {
			return fmt.Errorf("%w: text is empty", ErrICQCatalogEntryInvalid)
		}
		return checkICQCatalogText("text", e.Text, maxICQTipText)
	case ICQCatalogAnnouncements:
		if strings.TrimSpace(e.Text) == "" {
			return fmt.Errorf("%w: text is empty", ErrICQCatalogEntryInvalid)
		}
		size := len(e.Text) + icqTextOverhead
		for _, field := range []struct{ name, text string }{{"link", e.Link}, {"link name", e.LinkName}, {"date", e.Date}} {
			if err := checkICQCatalogText(field.name, field.text, maxICQAnnouncementLink); err != nil {
				return err
			}
			size += len(field.text) + icqTextOverhead
		}
		if size > maxICQProgramSize {
			return fmt.Errorf("%w: the texts are longer than %d bytes", ErrICQCatalogEntryInvalid, maxICQProgramSize)
		}
		return checkICQCatalogText("text", e.Text, maxICQAnnouncementText)
	case ICQCatalogChatGroups:
		if e.Group == 0 || e.Group > 0x7FFF {
			return fmt.Errorf("%w: group number is not between 1 and 32767", ErrICQCatalogEntryInvalid)
		}
		return checkICQCatalogToken("name", e.Name)
	case ICQCatalogPrograms:
		if e.Program == nil {
			return fmt.Errorf("%w: program is missing", ErrICQCatalogEntryInvalid)
		}
		return e.Program.validate()
	}
	return fmt.Errorf("%w: unknown catalog %q", ErrICQCatalogEntryInvalid, catalog)
}

// ICQCatalogEntries returns all entries of a catalog with the deleted ones, in
// the order of their ids.
func (f SQLiteUserStore) ICQCatalogEntries(ctx context.Context, catalog ICQCatalog) ([]ICQCatalogEntry, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT id, lastID, deletedID, entry FROM icqCatalog WHERE catalog = ? ORDER BY id`, string(catalog))
	if err != nil {
		return nil, fmt.Errorf("querying ICQ catalog: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var entries []ICQCatalogEntry
	for rows.Next() {
		var entry ICQCatalogEntry
		var data []byte
		if err := rows.Scan(&entry.ID, &entry.LastID, &entry.DeletedID, &data); err != nil {
			return nil, fmt.Errorf("scanning ICQ catalog entry: %w", err)
		}
		if err := json.Unmarshal(data, &entry); err != nil {
			return nil, fmt.Errorf("decoding ICQ catalog entry: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// nextICQCatalogID is the SQL expression of the next free id of a catalog.
const nextICQCatalogID = `(SELECT COALESCE(MAX(MAX(lastID, deletedID)) + 1, ?) FROM icqCatalog WHERE catalog = ?)`

// AddICQCatalogEntry validates and stores an entry and returns it with its id.
func (f SQLiteUserStore) AddICQCatalogEntry(ctx context.Context, catalog ICQCatalog, entry ICQCatalogEntry) (ICQCatalogEntry, error) {
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return ICQCatalogEntry{}, err
	}
	defer func() { _ = tx.Rollback() }()

	entry, err = addICQCatalogEntry(ctx, tx, catalog, entry)
	if err != nil {
		return ICQCatalogEntry{}, err
	}
	return entry, tx.Commit()
}

func addICQCatalogEntry(ctx context.Context, tx *sql.Tx, catalog ICQCatalog, entry ICQCatalogEntry) (ICQCatalogEntry, error) {
	if err := entry.Validate(catalog); err != nil {
		return ICQCatalogEntry{}, err
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return ICQCatalogEntry{}, fmt.Errorf("encoding ICQ catalog entry: %w", err)
	}
	firstID, extraIDs := 1, 0
	switch catalog {
	case ICQCatalogChatGroups:
		firstID = firstICQChatGroupID
	case ICQCatalogPrograms:
		firstID = firstICQProgramID
		if entry.Program.Kind.HasServers() {
			extraIDs = 1
		}
	}

	row := tx.QueryRowContext(ctx, `
		INSERT INTO icqCatalog (catalog, id, lastID, entry)
		SELECT ?, next, next + ?, ? FROM (SELECT `+nextICQCatalogID+` AS next)
		RETURNING id, lastID
	`, string(catalog), extraIDs, string(data), firstID, string(catalog))
	var id, lastID int
	if err := row.Scan(&id, &lastID); err != nil {
		return ICQCatalogEntry{}, fmt.Errorf("inserting ICQ catalog entry: %w", err)
	}
	// the last id stays free for a deletion
	if lastID >= maxICQCatalogID {
		return ICQCatalogEntry{}, ErrICQCatalogFull
	}
	if catalog == ICQCatalogChatGroups {
		var count int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM icqCatalog
			WHERE catalog = ? AND deletedID = 0 AND json_extract(entry, '$.group') = ?
		`, string(catalog), entry.Group).Scan(&count); err != nil {
			return ICQCatalogEntry{}, fmt.Errorf("querying ICQ chat group: %w", err)
		}
		if count > 1 {
			return ICQCatalogEntry{}, ErrICQChatGroupExists
		}
	}
	entry.ID, entry.LastID = uint16(id), uint16(lastID)
	return entry, nil
}

//go:embed icq_catalog_original.json
var originalICQCatalogs []byte

// OriginalICQCatalog returns the entries that the first ICQ servers and the
// installation of ICQ 98a had in a catalog, with example addresses. Only programs
// and chat groups have some.
func OriginalICQCatalog(catalog ICQCatalog) ([]ICQCatalogEntry, error) {
	var catalogs map[ICQCatalog][]ICQCatalogEntry
	if err := json.Unmarshal(originalICQCatalogs, &catalogs); err != nil {
		return nil, fmt.Errorf("decoding original ICQ catalogs: %w", err)
	}
	return catalogs[catalog], nil
}

// AddOriginalICQCatalog stores the entries of OriginalICQCatalog and returns them
// with their ids. It leaves out programs whose name and chat groups whose number
// is already in the catalog.
func (f SQLiteUserStore) AddOriginalICQCatalog(ctx context.Context, catalog ICQCatalog) ([]ICQCatalogEntry, error) {
	entries, err := OriginalICQCatalog(catalog)
	if err != nil {
		return nil, err
	}
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var added []ICQCatalogEntry
	for _, entry := range entries {
		var name string
		if entry.Program != nil {
			name = entry.Program.Name
		}
		var exists bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM icqCatalog
				WHERE catalog = ? AND deletedID = 0
					AND (json_extract(entry, '$.group') = ? OR json_extract(entry, '$.program.name') = ?)
			)
		`, string(catalog), entry.Group, name).Scan(&exists); err != nil {
			return nil, fmt.Errorf("querying ICQ catalog: %w", err)
		}
		if exists {
			continue
		}
		entry, err := addICQCatalogEntry(ctx, tx, catalog, entry)
		if err != nil {
			return nil, err
		}
		added = append(added, entry)
	}
	return added, tx.Commit()
}

// DeleteICQCatalogEntry marks an entry as deleted. It stays stored, so that
// clients that have loaded it learn of the deletion.
func (f SQLiteUserStore) DeleteICQCatalogEntry(ctx context.Context, catalog ICQCatalog, id uint16) error {
	res, err := f.db.ExecContext(ctx, `
		UPDATE icqCatalog SET deletedID = `+nextICQCatalogID+`
		WHERE catalog = ? AND id = ? AND deletedID = 0
			AND `+nextICQCatalogID+` <= ?
	`, 1, string(catalog), string(catalog), id, 1, string(catalog), maxICQCatalogID)
	if err != nil {
		return fmt.Errorf("deleting ICQ catalog entry: %w", err)
	}
	if count, err := res.RowsAffected(); err != nil {
		return err
	} else if count > 0 {
		return nil
	}
	var exists bool
	if err := f.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM icqCatalog WHERE catalog = ? AND id = ? AND deletedID = 0)`,
		string(catalog), id).Scan(&exists); err != nil {
		return fmt.Errorf("querying ICQ catalog entry: %w", err)
	}
	if exists {
		return ErrICQCatalogFull
	}
	return ErrICQCatalogEntryNotFound
}
