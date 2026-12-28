package state

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// icqUsageRetention is the age at which usage reports are deleted.
const icqUsageRetention = 365 * 24 * time.Hour

// ICQUsageCounts counts the events of one type that a client reported.
type ICQUsageCounts struct {
	Opened   int `json:"opened"`   // send windows opened
	Sent     int `json:"sent"`     // events sent
	Received int `json:"received"` // events received
	Seconds  int `json:"seconds"`  // time for which the send windows were open
}

// ICQUsageReport is what a legacy ICQ client reports about its use, at most once
// a day.
type ICQUsageReport struct {
	UIN         uint32    `json:"-"`
	Received    time.Time `json:"-"`
	PeriodStart time.Time `json:"-"` // time of the report before, or 1 January 1970
	Build       uint16    `json:"build"`
	// Events holds the counts by type of event, such as "message" or "url".
	Events           map[string]ICQUsageCounts `json:"events"`
	ChatWindows      int                       `json:"chat_windows"`
	ChatSeconds      int                       `json:"chat_seconds"`
	WindowSeconds    int                       `json:"window_seconds"` // time online with an open window
	Contacts         int                       `json:"contacts"`
	ConnectedSeconds int                       `json:"connected_seconds"`
	// Occupation and UsedAt are answers from the survey of the installation.
	Occupation string `json:"occupation,omitempty"`
	UsedAt     string `json:"used_at,omitempty"`
}

// SaveICQUsageReport stores a report. It replaces an earlier report of the same
// user and period, and deletes the reports of all users that are too old.
func (f SQLiteUserStore) SaveICQUsageReport(ctx context.Context, report ICQUsageReport) error {
	data, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("encoding ICQ usage report: %w", err)
	}
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO icqUsageReport (uin, periodStart, received, report) VALUES (?, ?, ?, ?)
		ON CONFLICT (uin, periodStart) DO UPDATE SET received = excluded.received, report = excluded.report
	`, report.UIN, report.PeriodStart.Unix(), report.Received.Unix(), string(data)); err != nil {
		return fmt.Errorf("inserting ICQ usage report: %w", err)
	}
	if _, err := f.db.ExecContext(ctx, `DELETE FROM icqUsageReport WHERE received < ?`,
		report.Received.Add(-icqUsageRetention).Unix()); err != nil {
		return fmt.Errorf("deleting old ICQ usage reports: %w", err)
	}
	return nil
}

// ICQUsageReports returns the stored reports in the order of their arrival.
func (f SQLiteUserStore) ICQUsageReports(ctx context.Context) ([]ICQUsageReport, error) {
	rows, err := f.db.QueryContext(ctx,
		`SELECT uin, periodStart, received, report FROM icqUsageReport ORDER BY received, uin`)
	if err != nil {
		return nil, fmt.Errorf("querying ICQ usage reports: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var reports []ICQUsageReport
	for rows.Next() {
		var report ICQUsageReport
		var periodStart, received int64
		var data []byte
		if err := rows.Scan(&report.UIN, &periodStart, &received, &data); err != nil {
			return nil, fmt.Errorf("scanning ICQ usage report: %w", err)
		}
		if err := json.Unmarshal(data, &report); err != nil {
			return nil, fmt.Errorf("decoding ICQ usage report: %w", err)
		}
		report.PeriodStart, report.Received = time.Unix(periodStart, 0).UTC(), time.Unix(received, 0).UTC()
		reports = append(reports, report)
	}
	return reports, rows.Err()
}

// DeleteICQUsageReports deletes all stored reports.
func (f SQLiteUserStore) DeleteICQUsageReports(ctx context.Context) error {
	if _, err := f.db.ExecContext(ctx, `DELETE FROM icqUsageReport`); err != nil {
		return fmt.Errorf("deleting ICQ usage reports: %w", err)
	}
	return nil
}
