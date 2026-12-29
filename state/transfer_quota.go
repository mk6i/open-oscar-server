package state

import (
	"sync"
	"time"
)

// TransferQuota counts the bytes each user sends through the server's Direct
// IM and file transfer proxies in the current UTC day, against a daily limit
// that the proxies share.
type TransferQuota struct {
	// limit is the most bytes a user sends in a day. 0 means no limit.
	limit int64
	now   func() time.Time

	mu sync.Mutex
	// day is the day bytes counts, in days since the Unix epoch.
	day   int64
	bytes map[IdentScreenName]int64
}

// NewTransferQuota returns a quota of limit bytes a day per user, with days
// read from now. A limit of 0 means no limit.
func NewTransferQuota(limit int64, now func() time.Time) *TransferQuota {
	return &TransferQuota{
		limit: limit,
		now:   now,
		bytes: make(map[IdentScreenName]int64),
	}
}

// Charge counts n more bytes for user. If they would take the user's total
// for today over the limit, it counts none of them, leaves the user no room
// for the rest of the day and returns false.
func (q *TransferQuota) Charge(user IdentScreenName, n int64) bool {
	if q.limit == 0 {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.rollover()
	if q.bytes[user]+n > q.limit {
		q.bytes[user] = q.limit
		return false
	}
	q.bytes[user] += n
	return true
}

// Exhausted reports whether user has no room left today.
func (q *TransferQuota) Exhausted(user IdentScreenName) bool {
	if q.limit == 0 {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.rollover()
	return q.bytes[user] >= q.limit
}

// rollover starts the counts over when a new UTC day has begun. The caller
// holds q.mu.
func (q *TransferQuota) rollover() {
	day := q.now().Unix() / (24 * 60 * 60)
	if day != q.day {
		q.day = day
		clear(q.bytes)
	}
}
