package state

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrICQDepartments is returned for a list of departments that is not valid.
var ErrICQDepartments = errors.New("invalid list of departments")

const (
	icqDepartmentNameMax = 40 // characters
	// icqDepartmentsMaxSize is the space in bytes for the departments in the one
	// packet that has to hold the list. A department takes 7 bytes and one for
	// each character of its name.
	icqDepartmentsMaxSize = 670
)

// ICQDepartment is a department of the organization that runs the server.
type ICQDepartment struct {
	Code uint32 `json:"code"`
	Name string `json:"name"`
}

// ICQDepartmentList is the list of departments that ICQ Groupware clients offer.
type ICQDepartmentList struct {
	Version     uint32          `json:"version"` // grows with every change
	Departments []ICQDepartment `json:"departments"`
}

// Name returns the name of a department, and whether the list has it.
func (l ICQDepartmentList) Name(code uint32) (string, bool) {
	for _, department := range l.Departments {
		if department.Code == code {
			return department.Name, true
		}
	}
	return "", false
}

// ICQDepartments returns the departments in the order of their codes.
func (f SQLiteUserStore) ICQDepartments(ctx context.Context) (ICQDepartmentList, error) {
	list := ICQDepartmentList{Departments: []ICQDepartment{}}
	if err := f.db.QueryRowContext(ctx, `SELECT version FROM icqDepartmentVersion`).Scan(&list.Version); err != nil {
		return list, fmt.Errorf("getting the version of the departments: %w", err)
	}
	rows, err := f.db.QueryContext(ctx, `SELECT code, name FROM icqDepartment ORDER BY code`)
	if err != nil {
		return list, fmt.Errorf("getting departments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var department ICQDepartment
		if err := rows.Scan(&department.Code, &department.Name); err != nil {
			return list, fmt.Errorf("scanning department: %w", err)
		}
		list.Departments = append(list.Departments, department)
	}
	return list, rows.Err()
}

// SetICQDepartments replaces the list of departments. The profiles of the members
// get the new name of their department, and none when it is not on the list.
// Broadcasts to departments that are no longer on the list are deleted.
func (f SQLiteUserStore) SetICQDepartments(ctx context.Context, departments []ICQDepartment) error {
	codes, size := map[uint32]bool{}, 0
	for _, department := range departments {
		length := utf8.RuneCountInString(department.Name)
		switch {
		case department.Code == 0 || department.Code > 65535 || codes[department.Code]:
			return fmt.Errorf("%w: codes must be different numbers from 1 to 65535", ErrICQDepartments)
		case length == 0 || length > icqDepartmentNameMax:
			return fmt.Errorf("%w: names must have 1 to %d characters", ErrICQDepartments, icqDepartmentNameMax)
		}
		codes[department.Code] = true
		size += 7 + length
	}
	if size > icqDepartmentsMaxSize {
		return fmt.Errorf("%w: the list is too long for the clients", ErrICQDepartments)
	}

	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("setting departments: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM icqDepartment`); err != nil {
		return fmt.Errorf("setting departments: %w", err)
	}
	for _, department := range departments {
		if _, err := tx.ExecContext(ctx, `INSERT INTO icqDepartment (code, name) VALUES (?, ?)`,
			department.Code, department.Name); err != nil {
			return fmt.Errorf("setting departments: %w", err)
		}
	}
	for _, statement := range []string{
		`UPDATE icqDepartmentVersion SET version = version + 1`,
		`UPDATE users SET icq_workInfo_department =
			IFNULL((SELECT name FROM icqDepartment WHERE code = icq_workInfo_departmentCode), '')
		WHERE icq_workInfo_departmentCode != 0`,
		`UPDATE users SET icq_workInfo_departmentCode = 0
		WHERE icq_workInfo_departmentCode NOT IN (SELECT code FROM icqDepartment)`,
		`DELETE FROM icqBroadcast WHERE department != 0 AND department NOT IN (SELECT code FROM icqDepartment)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("setting departments: %w", err)
		}
	}
	return tx.Commit()
}

// SetICQDepartment sets the code of the department of a user, 0 for none, and the
// number of the pager at work.
func (f SQLiteUserStore) SetICQDepartment(ctx context.Context, name IdentScreenName, code uint32, pager string) error {
	res, err := f.db.ExecContext(ctx, `
		UPDATE users SET icq_workInfo_departmentCode = ?, icq_workInfo_pager = ?
		WHERE identScreenName = ?
	`, code, pager, name.String())
	if err != nil {
		return fmt.Errorf("setting department: %w", err)
	}
	c, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("setting department: %w", err)
	}
	if c == 0 {
		return ErrNoUser
	}
	return nil
}
