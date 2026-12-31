package state

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestTransferQuota(t *testing.T) {
	alice, bob := NewIdentScreenName("alice"), NewIdentScreenName("bob")

	t.Run("counts each user's bytes against the limit", func(t *testing.T) {
		q := NewTransferQuota(150, time.Now)

		assert.True(t, q.Charge(alice, 100))
		assert.False(t, q.Exhausted(alice))
		assert.True(t, q.Charge(alice, 50), "the limit itself is allowed")
		assert.True(t, q.Exhausted(alice))
		assert.False(t, q.Charge(alice, 1))

		assert.True(t, q.Charge(bob, 150))
		assert.Equal(t, int64(150), q.bytes[alice], "bytes over the limit aren't counted")
	})

	t.Run("a refused charge leaves no room for the day", func(t *testing.T) {
		q := NewTransferQuota(150, time.Now)

		assert.True(t, q.Charge(alice, 100))
		assert.False(t, q.Charge(alice, 60))
		assert.True(t, q.Exhausted(alice))
		assert.False(t, q.Charge(alice, 1))
	})

	t.Run("the counts start over at midnight UTC", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 23, 59, 0, 0, time.UTC)
		q := NewTransferQuota(150, func() time.Time { return now })

		assert.False(t, q.Charge(alice, 151))
		assert.True(t, q.Charge(bob, 10))

		now = now.Add(2 * time.Minute)
		assert.False(t, q.Exhausted(alice))
		assert.Empty(t, q.bytes, "yesterday's users aren't kept")
		assert.True(t, q.Charge(alice, 150))
		assert.False(t, q.Charge(alice, 1))
	})

	t.Run("0 means no limit and records nothing", func(t *testing.T) {
		q := NewTransferQuota(0, time.Now)

		assert.True(t, q.Charge(alice, 1<<40))
		assert.True(t, q.Charge(alice, 1<<40))
		assert.False(t, q.Exhausted(alice))
		assert.Empty(t, q.bytes)
	})
}
