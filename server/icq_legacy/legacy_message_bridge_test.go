package icq_legacy

import (
	"log/slog"
	"testing"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestLegacyMessageBridge_buildLegacyAuthFields(t *testing.T) {
	tests := []struct {
		name         string
		publishEmail bool
		wantEmail    string
	}{
		{
			name:         "published email included",
			publishEmail: true,
			wantEmail:    "john@example.com",
		},
		{
			name:         "unpublished email omitted",
			publishEmail: false,
			wantEmail:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			userFinder.EXPECT().
				FindByUIN(mock.Anything, uint32(12345)).
				Return(state.User{
					IdentScreenName: state.NewIdentScreenName("12345"),
					ICQInfo: state.ICQInfo{
						Basic: state.ICQBasicInfo{
							Nickname:     "JD",
							FirstName:    "John",
							LastName:     "Doe",
							EmailAddress: "john@example.com",
							PublishEmail: tc.publishEmail,
						},
					},
				}, nil)

			b := NewLegacyMessageBridge(nil, nil, userFinder, slog.Default())
			nick, first, last, email := b.buildLegacyAuthFields(11111, 12345)
			assert.Equal(t, "JD", nick)
			assert.Equal(t, "John", first)
			assert.Equal(t, "Doe", last)
			assert.Equal(t, tc.wantEmail, email)
		})
	}
}
