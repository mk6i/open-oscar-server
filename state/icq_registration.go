package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrNoICQRegistrationRequest is returned when a request does not exist.
	ErrNoICQRegistrationRequest = errors.New("ICQ registration request does not exist")
	// ErrICQRegistrationRequestsFull is returned when too many requests wait for
	// the administrator.
	ErrICQRegistrationRequestsFull = errors.New("too many ICQ registration requests")
)

const (
	// icqRegistrationRequestLimit is the largest number of stored requests.
	icqRegistrationRequestLimit = 1000
	// icqRegistrationRequestRetention is the age at which requests are deleted.
	icqRegistrationRequestRetention = 30 * 24 * time.Hour
)

// ICQRegistrationRequest is a request for an account that waits for the
// administrator.
type ICQRegistrationRequest struct {
	ID       int64
	Received time.Time
	Address  string // IP address of the client
	Reason   string // text to the administrator
	Profile  ICQInfo
}

// SaveICQRegistrationRequest stores a request and deletes the expired ones.
func (f SQLiteUserStore) SaveICQRegistrationRequest(ctx context.Context, request ICQRegistrationRequest) error {
	profile, err := json.Marshal(request.Profile)
	if err != nil {
		return fmt.Errorf("encoding ICQ registration request: %w", err)
	}
	if _, err := f.db.ExecContext(ctx, `DELETE FROM icqRegistrationRequest WHERE received < ?`,
		request.Received.Add(-icqRegistrationRequestRetention).Unix()); err != nil {
		return fmt.Errorf("deleting expired ICQ registration requests: %w", err)
	}
	res, err := f.db.ExecContext(ctx, `
		INSERT INTO icqRegistrationRequest (received, address, reason, profile)
		SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM icqRegistrationRequest) < ?
	`, request.Received.Unix(), request.Address, request.Reason, string(profile), icqRegistrationRequestLimit)
	if err != nil {
		return fmt.Errorf("saving ICQ registration request: %w", err)
	}
	c, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("saving ICQ registration request: %w", err)
	}
	if c == 0 {
		return ErrICQRegistrationRequestsFull
	}
	return nil
}

// ICQRegistrationRequests returns the stored requests in the order of their
// arrival.
func (f SQLiteUserStore) ICQRegistrationRequests(ctx context.Context) ([]ICQRegistrationRequest, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT id, received, address, reason, profile FROM icqRegistrationRequest ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("querying ICQ registration requests: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var requests []ICQRegistrationRequest
	for rows.Next() {
		var request ICQRegistrationRequest
		var received int64
		var profile []byte
		if err := rows.Scan(&request.ID, &received, &request.Address, &request.Reason, &profile); err != nil {
			return nil, fmt.Errorf("scanning ICQ registration request: %w", err)
		}
		if err := json.Unmarshal(profile, &request.Profile); err != nil {
			return nil, fmt.Errorf("decoding ICQ registration request: %w", err)
		}
		request.Received = time.Unix(received, 0).UTC()
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// DeleteICQRegistrationRequest removes a request.
func (f SQLiteUserStore) DeleteICQRegistrationRequest(ctx context.Context, id int64) error {
	res, err := f.db.ExecContext(ctx, `DELETE FROM icqRegistrationRequest WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("deleting ICQ registration request: %w", err)
	}
	c, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("deleting ICQ registration request: %w", err)
	}
	if c == 0 {
		return ErrNoICQRegistrationRequest
	}
	return nil
}

// ClearICQPasswordChange notes that a user has changed the password, so that the
// client no longer asks for it.
func (f SQLiteUserStore) ClearICQPasswordChange(ctx context.Context, name IdentScreenName) error {
	if _, err := f.db.ExecContext(ctx, `UPDATE users SET icq_mustChangePassword = FALSE WHERE identScreenName = ?`,
		name.String()); err != nil {
		return fmt.Errorf("clearing the change of the password: %w", err)
	}
	return nil
}
