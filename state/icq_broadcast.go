package state

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/mk6i/open-oscar-server/wire"
)

var (
	// ErrICQBroadcast is returned for a broadcast that is not valid.
	ErrICQBroadcast = errors.New("invalid broadcast")
	// ErrNoICQBroadcast is returned when a broadcast does not exist.
	ErrNoICQBroadcast = errors.New("ICQ broadcast does not exist")
)

// ICQAdministrator is the UIN of the administrator as the sender of a broadcast.
const ICQAdministrator uint32 = 1

// icqBroadcastRetention is the age at which broadcasts are deleted.
const icqBroadcastRetention = 365 * 24 * time.Hour

// ICQBroadcast is a message to all users or to a department.
type ICQBroadcast struct {
	ID         int64     `json:"id"`
	Sender     uint32    `json:"sender"`     // UIN
	Department uint32    `json:"department"` // 0 = all users
	Subject    string    `json:"subject"`
	Text       string    `json:"text"`
	URL        string    `json:"url"`
	Button     string    `json:"button"` // label of the button that opens the URL
	Sent       time.Time `json:"sent"`
}

// validate checks the lengths of the texts, which have to fit into the message of
// a client.
func (b ICQBroadcast) validate() error {
	for _, field := range []struct {
		name, value string
		limit       int
	}{
		{"subject", b.Subject, 128}, {"text", b.Text, 2000}, {"url", b.URL, 256}, {"button", b.Button, 128},
	} {
		if utf8.RuneCountInString(field.value) > field.limit {
			return fmt.Errorf("%w: %s must have at most %d characters", ErrICQBroadcast, field.name, field.limit)
		}
	}
	if b.Subject == "" && b.Text == "" {
		return fmt.Errorf("%w: subject and text are empty", ErrICQBroadcast)
	}
	return nil
}

// SaveICQBroadcast stores a broadcast and returns it with its ID and its time,
// which is later than that of all others. Broadcasts that are too old are deleted.
func (f SQLiteUserStore) SaveICQBroadcast(ctx context.Context, broadcast ICQBroadcast) (ICQBroadcast, error) {
	if err := broadcast.validate(); err != nil {
		return ICQBroadcast{}, err
	}
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return ICQBroadcast{}, fmt.Errorf("saving broadcast: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if broadcast.Department != 0 {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM icqDepartment WHERE code = ?)`,
			broadcast.Department).Scan(&exists); err != nil {
			return ICQBroadcast{}, fmt.Errorf("saving broadcast: %w", err)
		}
		if !exists {
			return ICQBroadcast{}, fmt.Errorf("%w: no such department", ErrICQBroadcast)
		}
	}
	now := time.Now()
	var sent int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO icqBroadcast (sender, department, subject, text, url, button, sent)
		VALUES (?, ?, ?, ?, ?, ?, MAX(?, (SELECT IFNULL(MAX(sent), 0) + 1 FROM icqBroadcast)))
		RETURNING id, sent
	`, broadcast.Sender, broadcast.Department, broadcast.Subject, broadcast.Text, broadcast.URL, broadcast.Button,
		now.Unix()).Scan(&broadcast.ID, &sent); err != nil {
		return ICQBroadcast{}, fmt.Errorf("saving broadcast: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM icqBroadcast WHERE sent < ?`,
		now.Add(-icqBroadcastRetention).Unix()); err != nil {
		return ICQBroadcast{}, fmt.Errorf("deleting old broadcasts: %w", err)
	}
	broadcast.Sent = time.Unix(sent, 0).UTC()
	return broadcast, tx.Commit()
}

// ICQBroadcasts returns all stored broadcasts in the order of their times.
func (f SQLiteUserStore) ICQBroadcasts(ctx context.Context) ([]ICQBroadcast, error) {
	return f.queryICQBroadcasts(ctx, `TRUE ORDER BY sent`)
}

// ICQBroadcastsAfter returns the oldest broadcasts after a time that a user gets,
// at most limit: those to all users and to the department of the user, without the
// user's own and those of deleted accounts.
func (f SQLiteUserStore) ICQBroadcastsAfter(ctx context.Context, uin uint32, after time.Time, limit int) ([]ICQBroadcast, error) {
	return f.queryICQBroadcasts(ctx, `
		sent > ? AND sender != ?
		AND (department = 0 OR department =
			(SELECT icq_workInfo_departmentCode FROM users WHERE identScreenName = CAST(? AS TEXT)))
		AND (sender = ? OR EXISTS (SELECT 1 FROM users
			WHERE identScreenName = CAST(sender AS TEXT) AND IFNULL(suspendedStatus, 0) != ?))
		ORDER BY sent LIMIT ?
	`, after.Unix(), uin, uin, ICQAdministrator, wire.LoginErrDeletedAccount, limit)
}

func (f SQLiteUserStore) queryICQBroadcasts(ctx context.Context, where string, params ...any) ([]ICQBroadcast, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT id, sender, department, subject, text, url, button, sent FROM icqBroadcast WHERE `+where, params...)
	if err != nil {
		return nil, fmt.Errorf("querying broadcasts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	broadcasts := []ICQBroadcast{}
	for rows.Next() {
		var b ICQBroadcast
		var sent int64
		if err := rows.Scan(&b.ID, &b.Sender, &b.Department, &b.Subject, &b.Text, &b.URL, &b.Button, &sent); err != nil {
			return nil, fmt.Errorf("scanning broadcast: %w", err)
		}
		b.Sent = time.Unix(sent, 0).UTC()
		broadcasts = append(broadcasts, b)
	}
	return broadcasts, rows.Err()
}

// DeleteICQBroadcast removes a stored broadcast.
func (f SQLiteUserStore) DeleteICQBroadcast(ctx context.Context, id int64) error {
	res, err := f.db.ExecContext(ctx, `DELETE FROM icqBroadcast WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("deleting broadcast: %w", err)
	}
	c, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("deleting broadcast: %w", err)
	}
	if c == 0 {
		return ErrNoICQBroadcast
	}
	return nil
}

// ICQDepartmentMembers returns the UINs of the members of a department.
func (f SQLiteUserStore) ICQDepartmentMembers(ctx context.Context, code uint32) ([]uint32, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT identScreenName FROM users WHERE icq_workInfo_departmentCode = ? AND isICQ`, code)
	if err != nil {
		return nil, fmt.Errorf("querying the members of a department: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var members []uint32
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scanning a member of a department: %w", err)
		}
		members = append(members, NewIdentScreenName(name).UIN())
	}
	return members, rows.Err()
}
