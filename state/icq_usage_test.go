package state

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLiteUserStore_ICQUsageReports(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	store, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	report := func(uin uint32, period, received time.Time, sent int) ICQUsageReport {
		return ICQUsageReport{UIN: uin, PeriodStart: period, Received: received, Build: 0x73,
			Events: map[string]ICQUsageCounts{"message": {Sent: sent}}}
	}
	epoch := time.Unix(0, 0).UTC()
	old := report(100001, epoch, now.Add(-366*24*time.Hour), 1)
	repeated := report(100002, epoch, now.Add(-time.Hour), 2)
	last := report(100002, epoch, now, 3)
	next := report(100003, now.Add(-24*time.Hour), now, 4)

	for _, r := range []ICQUsageReport{old, repeated, next, last} {
		require.NoError(t, store.SaveICQUsageReport(ctx, r))
	}
	got, err := store.ICQUsageReports(ctx)
	require.NoError(t, err)
	assert.Equal(t, []ICQUsageReport{last, next}, got)

	require.NoError(t, store.DeleteICQUsageReports(ctx))
	got, err = store.ICQUsageReports(ctx)
	require.NoError(t, err)
	assert.Empty(t, got)
}
