package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// ErrNoFreeICQNumber is returned when all numbers of a range are in use.
var ErrNoFreeICQNumber = errors.New("no free ICQ number")

// ICQScreenNameNumbers returns the numbers under which legacy ICQ clients see
// users who have a screen name.
func (f SQLiteUserStore) ICQScreenNameNumbers(ctx context.Context) (map[uint32]IdentScreenName, error) {
	rows, err := f.db.QueryContext(ctx, `SELECT uin, screenName FROM icqScreenNameNumber`)
	if err != nil {
		return nil, fmt.Errorf("getting numbers of screen names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	numbers := make(map[uint32]IdentScreenName)
	for rows.Next() {
		var uin uint32
		var screenName string
		if err := rows.Scan(&uin, &screenName); err != nil {
			return nil, fmt.Errorf("scanning number of a screen name: %w", err)
		}
		numbers[uin] = NewIdentScreenName(screenName)
	}
	return numbers, rows.Err()
}

// AssignICQNumber gives a screen name a number from first to last that no user,
// no ActiveList and no other screen name has. It returns the number that the
// screen name already has, if any, and ErrNoUser for a name without an account.
func (f SQLiteUserStore) AssignICQNumber(ctx context.Context, screenName IdentScreenName, first, last uint32) (uint32, error) {
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("assigning an ICQ number: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var uin uint32
	err = tx.QueryRowContext(ctx, `SELECT uin FROM icqScreenNameNumber WHERE screenName = ?`, screenName.String()).Scan(&uin)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return uin, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE identScreenName = ?)`,
		screenName.String()).Scan(&exists); err != nil {
		return 0, fmt.Errorf("assigning an ICQ number: %w", err)
	}
	if !exists {
		return 0, ErrNoUser
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(uin) + 1, ?) FROM icqScreenNameNumber WHERE uin BETWEEN ? AND ?`,
		first, first, last).Scan(&uin); err != nil {
		return 0, fmt.Errorf("assigning an ICQ number: %w", err)
	}
	for ; uin <= last; uin++ {
		var used bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM users WHERE identScreenName = ?)
				OR EXISTS (SELECT 1 FROM icqActiveList WHERE uin = ?)
		`, strconv.FormatUint(uint64(uin), 10), uin).Scan(&used); err != nil {
			return 0, fmt.Errorf("assigning an ICQ number: %w", err)
		}
		if used {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO icqScreenNameNumber (uin, screenName) VALUES (?, ?)`,
			uin, screenName.String()); err != nil {
			return 0, fmt.Errorf("assigning an ICQ number: %w", err)
		}
		return uin, tx.Commit()
	}
	return 0, ErrNoFreeICQNumber
}
