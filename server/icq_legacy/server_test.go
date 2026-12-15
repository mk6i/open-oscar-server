package icq_legacy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/time/rate"
)

func TestIPRateLimiter_Allow(t *testing.T) {
	tests := []struct {
		name  string
		calls []string
		want  []bool
	}{
		{
			name:  "an IP gets its burst, then is refused",
			calls: []string{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
			want:  []bool{true, true, false},
		},
		{
			name:  "each IP has its own bucket",
			calls: []string{"203.0.113.7", "203.0.113.7", "203.0.113.8", "203.0.113.7"},
			want:  []bool{true, true, true, false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewIPRateLimiter(rate.Every(time.Hour), 2)
			for i, ip := range tt.calls {
				assert.Equal(t, tt.want[i], l.Allow(ip), "call %d from %s", i, ip)
			}
		})
	}
}

// An IP's bucket is kept until it would be full again, counted from the IP's
// last event, so waiting out the entry never refills the bucket early.
func TestIPRateLimiter_entryLifetime(t *testing.T) {
	l := NewIPRateLimiter(rate.Every(time.Hour), 2)
	assert.Equal(t, 2*time.Hour, l.ttl)

	l.Allow("203.0.113.7")
	first := l.cache.Items()["203.0.113.7"].Expiration
	time.Sleep(5 * time.Millisecond)
	l.Allow("203.0.113.7")
	second := l.cache.Items()["203.0.113.7"].Expiration
	assert.Greater(t, second, first)
}
