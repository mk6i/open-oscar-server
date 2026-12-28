package state

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mk6i/open-oscar-server/wire"
)

// ErrNoICQActiveList is returned for a number that is not that of an ActiveList,
// or of one that was removed.
var ErrNoICQActiveList = errors.New("ICQ ActiveList does not exist")

// Bits of ICQActiveList.Security.
const (
	ICQActiveListJoin  uint8 = 1 // users may ask for membership
	ICQActiveListGuest uint8 = 2 // users may log in as guests
	ICQActiveListAuth  uint8 = 4 // membership needs an authorization
)

// ICQActiveList is the directory entry of an ActiveList, a moderated list that a
// program of its owner runs. The program logs in with the number of the list.
type ICQActiveList struct {
	UIN              uint32 `json:"uin"`
	Owner            uint32 `json:"owner"`
	Title            string `json:"title"`
	Homepage         string `json:"homepage"`
	ShortDescription string `json:"short_description"`
	Description      string `json:"description"`
	Requirements     string `json:"requirements"`
	Language1        uint8  `json:"language1"`
	Language2        uint8  `json:"language2"`
	Category         uint16 `json:"category"` // code of an interest, or 0
	Keywords         string `json:"keywords"`
	Security         uint8  `json:"security"`
	// Hidden means that the directory shows only the number and the online state.
	Hidden        bool      `json:"hidden"`
	Members       uint32    `json:"members"`
	MembersOnline uint32    `json:"members_online"`
	Created       time.Time `json:"created"`
}

// ICQActiveListSearch has the conditions of a search. Conditions with a zero
// value are not used.
type ICQActiveListSearch struct {
	Title    string // * stands for any characters
	Category uint16
	Keywords string
	Language uint8
}

const icqActiveListColumns = `uin, owner, title, homepage, shortDescription, description, requirements, language1,
	language2, category, keywords, security, hidden, members, membersOnline, created`

func scanICQActiveList(scan func(...any) error) (ICQActiveList, error) {
	var list ICQActiveList
	var created int64
	err := scan(&list.UIN, &list.Owner, &list.Title, &list.Homepage, &list.ShortDescription, &list.Description,
		&list.Requirements, &list.Language1, &list.Language2, &list.Category, &list.Keywords, &list.Security,
		&list.Hidden, &list.Members, &list.MembersOnline, &created)
	list.Created = time.Unix(created, 0).UTC()
	return list, err
}

// CreateICQActiveList stores a new list without directory data. The registration
// identifies the request until ICQActiveListRegistered is called.
func (f SQLiteUserStore) CreateICQActiveList(ctx context.Context, uin, owner uint32, password, registration string, now time.Time) error {
	authKey := uuid.New().String()
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO icqActiveList (uin, owner, authKey, passHash, registration, created) VALUES (?, ?, ?, ?, ?, ?)
	`, uin, owner, authKey, wire.StrongMD5PasswordHash(password, authKey), registration, now.Unix()); err != nil {
		return fmt.Errorf("inserting ICQ ActiveList: %w", err)
	}
	return nil
}

// ICQActiveListByRegistration returns the number of the list that a request has
// created, or 0 when there is none or its host has logged in.
func (f SQLiteUserStore) ICQActiveListByRegistration(ctx context.Context, registration string) (uint32, error) {
	var uin uint32
	err := f.db.QueryRowContext(ctx,
		`SELECT uin FROM icqActiveList WHERE registration = ? AND registration != '' AND deleted = 0`, registration).Scan(&uin)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("querying ICQ ActiveList registration: %w", err)
	}
	return uin, nil
}

// ICQActiveListRegistered ends the registration of a list.
func (f SQLiteUserStore) ICQActiveListRegistered(ctx context.Context, uin uint32) error {
	return f.updateICQActiveList(ctx, uin, `registration = ''`)
}

// ICQActiveList returns a list.
func (f SQLiteUserStore) ICQActiveList(ctx context.Context, uin uint32) (ICQActiveList, error) {
	row := f.db.QueryRowContext(ctx, `SELECT `+icqActiveListColumns+` FROM icqActiveList WHERE uin = ? AND deleted = 0`, uin)
	list, err := scanICQActiveList(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ICQActiveList{}, ErrNoICQActiveList
	}
	if err != nil {
		return ICQActiveList{}, fmt.Errorf("querying ICQ ActiveList: %w", err)
	}
	return list, nil
}

// ICQActiveLists returns all lists in the order of their numbers.
func (f SQLiteUserStore) ICQActiveLists(ctx context.Context) ([]ICQActiveList, error) {
	return f.queryICQActiveLists(ctx, ``)
}

// SearchICQActiveLists returns the lists that meet all conditions, without those
// that hide their directory data. A search without conditions finds nothing.
func (f SQLiteUserStore) SearchICQActiveLists(ctx context.Context, search ICQActiveListSearch) ([]ICQActiveList, error) {
	var where strings.Builder
	var args []any
	if search.Title != "" {
		where.WriteString(` AND LOWER(title) LIKE LOWER(?) ESCAPE '\'`)
		args = append(args, likePattern(search.Title))
	}
	if search.Category != 0 {
		where.WriteString(` AND category = ?`)
		args = append(args, search.Category)
	}
	if search.Keywords != "" {
		where.WriteString(` AND LOWER(keywords) LIKE LOWER(?) ESCAPE '\'`)
		args = append(args, "%"+likePattern(search.Keywords)+"%")
	}
	if search.Language != 0 {
		where.WriteString(` AND ? IN (language1, language2)`)
		args = append(args, search.Language)
	}
	if len(args) == 0 {
		return nil, nil
	}
	return f.queryICQActiveLists(ctx, ` AND hidden = 0`+where.String(), args...)
}

func (f SQLiteUserStore) queryICQActiveLists(ctx context.Context, where string, args ...any) ([]ICQActiveList, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT `+icqActiveListColumns+` FROM icqActiveList WHERE deleted = 0`+where+` ORDER BY uin`, args...)
	if err != nil {
		return nil, fmt.Errorf("querying ICQ ActiveLists: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var lists []ICQActiveList
	for rows.Next() {
		list, err := scanICQActiveList(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("scanning ICQ ActiveList: %w", err)
		}
		lists = append(lists, list)
	}
	return lists, rows.Err()
}

// IsICQActiveListNumber reports whether a number belongs to a list, also to one
// that was removed.
func (f SQLiteUserStore) IsICQActiveListNumber(ctx context.Context, uin uint32) (bool, error) {
	var found bool
	err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM icqActiveList WHERE uin = ?)`, uin).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("querying ICQ ActiveList number: %w", err)
	}
	return found, nil
}

// CheckICQActiveListPassword reports whether a password is that of the list.
func (f SQLiteUserStore) CheckICQActiveListPassword(ctx context.Context, uin uint32, password string) (bool, error) {
	var authKey string
	var hash []byte
	err := f.db.QueryRowContext(ctx,
		`SELECT authKey, passHash FROM icqActiveList WHERE uin = ? AND deleted = 0`, uin).Scan(&authKey, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("querying ICQ ActiveList password: %w", err)
	}
	return bytes.Equal(hash, wire.StrongMD5PasswordHash(password, authKey)), nil
}

// SetICQActiveListPassword changes the password of a list.
func (f SQLiteUserStore) SetICQActiveListPassword(ctx context.Context, uin uint32, password string) error {
	authKey := uuid.New().String()
	return f.updateICQActiveList(ctx, uin, `authKey = ?, passHash = ?`,
		authKey, wire.StrongMD5PasswordHash(password, authKey))
}

// SaveICQActiveList stores the owner and the directory data of a list.
func (f SQLiteUserStore) SaveICQActiveList(ctx context.Context, list ICQActiveList) error {
	return f.updateICQActiveList(ctx, list.UIN, `owner = ?, title = ?, homepage = ?, shortDescription = ?,
		description = ?, requirements = ?, language1 = ?, language2 = ?, category = ?, keywords = ?, security = ?,
		hidden = ?, members = ?, membersOnline = ?`,
		list.Owner, list.Title, list.Homepage, list.ShortDescription, list.Description, list.Requirements,
		list.Language1, list.Language2, list.Category, list.Keywords, list.Security, list.Hidden, list.Members,
		list.MembersOnline)
}

// DeleteICQActiveList removes a list. Its number is not used again.
func (f SQLiteUserStore) DeleteICQActiveList(ctx context.Context, uin uint32) error {
	return f.updateICQActiveList(ctx, uin, `deleted = 1, registration = ''`)
}

func (f SQLiteUserStore) updateICQActiveList(ctx context.Context, uin uint32, set string, args ...any) error {
	result, err := f.db.ExecContext(ctx,
		`UPDATE icqActiveList SET `+set+` WHERE uin = ? AND deleted = 0`, append(args, uin)...)
	if err != nil {
		return fmt.Errorf("updating ICQ ActiveList: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("updating ICQ ActiveList: %w", err)
	} else if changed == 0 {
		return ErrNoICQActiveList
	}
	return nil
}
