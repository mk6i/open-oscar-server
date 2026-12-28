package state

import (
	"context"
	"fmt"
	"time"

	"github.com/mk6i/open-oscar-server/wire"
)

const (
	// icqSignupWatchRetention is the age at which signup watches are deleted.
	icqSignupWatchRetention = 365 * 24 * time.Hour
	// icqSignupWatchLimit is the number of signup watches kept for one user.
	icqSignupWatchLimit = 50
)

// ICQSignupWatch is the request of a legacy ICQ user about the person with an
// email address that no user has published yet.
type ICQSignupWatch struct {
	Watcher uint32
	Email   string
	Notify  bool // tell the watcher when the person has registered
	AddMe   bool // ask the person to add the watcher
	// Registered is the user who published the address, or 0.
	Registered uint32
}

// SaveICQSignupWatch stores a request made at the time now, or adds it to the
// earlier one for the same address. It deletes requests that are too old, and
// the oldest ones of a user who has too many.
func (f SQLiteUserStore) SaveICQSignupWatch(ctx context.Context, watch ICQSignupWatch, now time.Time) error {
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO icqSignupWatch (watcher, email, notify, addMe, created) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (watcher, email) DO UPDATE
			SET notify = notify OR excluded.notify, addMe = addMe OR excluded.addMe, created = excluded.created
	`, watch.Watcher, watch.Email, watch.Notify, watch.AddMe, now.Unix()); err != nil {
		return fmt.Errorf("inserting ICQ signup watch: %w", err)
	}
	if _, err := f.db.ExecContext(ctx, `
		DELETE FROM icqSignupWatch
		WHERE created < ? OR rowid IN (
			SELECT rowid FROM icqSignupWatch WHERE watcher = ? ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?
		)
	`, now.Add(-icqSignupWatchRetention).Unix(), watch.Watcher, icqSignupWatchLimit); err != nil {
		return fmt.Errorf("deleting old ICQ signup watches: %w", err)
	}
	return nil
}

// ICQSignupMatches returns the requests whose address a user has published and
// that were made by uin or are about uin.
func (f SQLiteUserStore) ICQSignupMatches(ctx context.Context, uin uint32) ([]ICQSignupWatch, error) {
	rows, err := f.db.QueryContext(ctx, `
		SELECT watcher, email, notify, addMe, MAX(CAST(registered AS INTEGER))
		FROM (
			SELECT w.*, u.identScreenName AS registered, u.icq_basicInfo_publishEmail AS published, u.suspendedStatus AS status
			FROM icqSignupWatch w JOIN users u ON u.icq_basicInfo_emailAddress = w.email COLLATE NOCASE
			WHERE w.watcher = ? AND u.isICQ = 1
			UNION ALL
			SELECT w.*, u.identScreenName, u.icq_basicInfo_publishEmail, u.suspendedStatus
			FROM users u JOIN icqSignupWatch w ON w.email = u.icq_basicInfo_emailAddress
			WHERE u.identScreenName = CAST(? AS TEXT) AND u.isICQ = 1
		)
		JOIN users asker ON asker.identScreenName = CAST(watcher AS TEXT)
		WHERE published = 1 AND registered != asker.identScreenName
			AND IFNULL(status, 0) != ? AND IFNULL(asker.suspendedStatus, 0) != ?
		GROUP BY watcher, email
		ORDER BY created, watcher
	`, uin, uin, wire.LoginErrDeletedAccount, wire.LoginErrDeletedAccount)
	if err != nil {
		return nil, fmt.Errorf("querying ICQ signup watches: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var matches []ICQSignupWatch
	for rows.Next() {
		var m ICQSignupWatch
		if err := rows.Scan(&m.Watcher, &m.Email, &m.Notify, &m.AddMe, &m.Registered); err != nil {
			return nil, fmt.Errorf("scanning ICQ signup watch: %w", err)
		}
		matches = append(matches, m)
	}
	return matches, rows.Err()
}

// EndICQSignupWatch removes the parts of a request that are set in done, and the
// request itself when no part is left.
func (f SQLiteUserStore) EndICQSignupWatch(ctx context.Context, done ICQSignupWatch) error {
	if _, err := f.db.ExecContext(ctx, `
		UPDATE icqSignupWatch SET notify = notify AND NOT ?, addMe = addMe AND NOT ? WHERE watcher = ? AND email = ?
	`, done.Notify, done.AddMe, done.Watcher, done.Email); err != nil {
		return fmt.Errorf("updating ICQ signup watch: %w", err)
	}
	if _, err := f.db.ExecContext(ctx, `
		DELETE FROM icqSignupWatch WHERE watcher = ? AND email = ? AND NOT notify AND NOT addMe
	`, done.Watcher, done.Email); err != nil {
		return fmt.Errorf("deleting ICQ signup watch: %w", err)
	}
	return nil
}
