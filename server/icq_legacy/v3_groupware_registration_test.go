package icq_legacy

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/state"
)

const testRegistrationRequest = "7a 00 05 00 4f 6c 65 68 00 05 00 4f 6c 65 68 00 0b 00 42 6f 6e 64 61 72 65 6e 6b 6f 00 0e 00 6f " +
	"6c 65 68 40 63 6f 72 70 2e 6c 61 6e 00 02 01 00 00 01 00 00 01 00 00 ff ff 01 00 00 01 00 00 01 " +
	"00 00 ff ff ff ff 00 ff ff ff ff ff ff 01 00 00 01 00 00 01 00 00 01 00 00 ff ff 01 00 00 01 00 " +
	"00 00 00 00 00 01 00 00 01 00 00 01 00 00 ff ff ff ff 01 00 00 30 00 4e 65 77 20 65 6e 67 69 6e " +
	"65 65 72 20 69 6e 20 74 68 65 20 4b 79 69 76 20 6f 66 66 69 63 65 2c 20 70 6c 65 61 73 65 20 61 " +
	"64 64 20 6d 65 2e 00"

func TestGroupwareHandler_RegistrationInfo(t *testing.T) {
	list := state.ICQDepartmentList{Version: 3, Departments: []state.ICQDepartment{{Code: 2, Name: "Sales"}}}
	for _, tc := range []struct {
		name          string
		takesRequests bool
		departments   state.ICQDepartmentList
		notice        string
		accept        byte
		want          string
	}{
		{"off", false, list, groupwareNoRegistration, 0, "00 00 00 00 00 00 00 00"},
		{"without departments", true, state.ICQDepartmentList{Version: 3}, groupwareRegistration, 1, "00 00 00 00 00 00 00 00"},
		{"on", true, list, groupwareRegistration, 1, "03 00 00 00 01 00 00 00 02 00 00 00 06 00 53 61 6c 65 73 00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newV3Env(t, true)
			e.takesRequests, e.departments = tc.takesRequests, tc.departments
			e.receive(nil, ICQLegacyCmdRegRequestInfo, 2, 3, 0, "")
			packets := e.sent[testV3ClientAddr.String()]
			require.Len(t, packets, 3)
			joiner := newFragmentJoiner()
			var whole *v3Packet
			for i, packet := range packets[1:] {
				part, err := parseV3Packet(v3Bytes(t, packet))
				require.NoError(t, err)
				assert.Equal(t, uint16(i), part.SeqNum)
				whole = joiner.join(testV3ClientAddr, part)
			}
			require.NotNil(t, whole)
			assert.Equal(t, uint16(ICQLegacySrvRegisterInfo), whole.Command)
			want := append(appendString(nil, tc.notice), tc.accept)
			want = append(appendString(want, "*"), v3Bytes(t, tc.want)...)
			want = append(want, v3Bytes(t, "01 00 00 01 00 00 01 00 00 01 00 00 00 00 00 00 00 00 01 00 00")...)
			assert.Equal(t, want, whole.Data)
		})
	}
}

func TestGroupwareHandler_RegistrationInfo_manyDepartments(t *testing.T) {
	e := newV3Env(t, true)
	e.takesRequests = true
	e.gw.charset = charmap.Windows1252
	e.departments = state.ICQDepartmentList{Version: 1}
	want := binary.LittleEndian.AppendUint32(nil, 1)
	want = binary.LittleEndian.AppendUint32(want, 8)
	for code := range uint32(8) {
		e.departments.Departments = append(e.departments.Departments, state.ICQDepartment{Code: code + 1, Name: strings.Repeat("щ", 38)})
		want = appendString(binary.LittleEndian.AppendUint32(want, code+1), strings.Repeat("shch", 38))
	}
	e.receive(nil, ICQLegacyCmdRegRequestInfo, 2, 3, 0, "")
	joiner := newFragmentJoiner()
	var whole *v3Packet
	for _, packet := range e.sent[testV3ClientAddr.String()][1:] {
		part, err := parseV3Packet(v3Bytes(t, packet))
		require.NoError(t, err)
		assert.LessOrEqual(t, len(part.Data), 684)
		whole = joiner.join(testV3ClientAddr, part)
	}
	require.NotNil(t, whole)
	assert.Contains(t, string(whole.Data), string(want))
}

func TestGroupwareHandler_RegistrationRequest(t *testing.T) {
	const ok = "10 00 52 65 67 69 73 74 72 61 74 69 6f 6e 20 4f 4b 00"
	const denied = "14 00 52 65 67 69 73 74 72 61 74 69 6f 6e 20 44 65 6e 69 65 64 00"
	want := state.ICQRegistrationRequest{
		Address: testV3ClientAddr.IP.String(),
		Reason:  "New engineer in the Kyiv office, please add me.",
		Profile: state.ICQInfo{Basic: state.ICQBasicInfo{
			Nickname: "Oleh", FirstName: "Oleh", LastName: "Bondarenko", EmailAddress: "oleh@corp.lan", PublishEmail: true,
		}},
	}

	t.Run("stored once", func(t *testing.T) {
		e := newV3Env(t, true)
		e.service.EXPECT().RequestRegistration(mock.Anything, want).Return(nil).Once()
		packets := []string{v3Hex(ICQLegacySrvAck, 2, 15, 0, ""), v3Hex(ICQLegacySrvRegistrationOK, 2, 15, 0, ok)}
		e.receive(nil, ICQLegacyCmdRegNewUserInfo, 2, 15, 0, testRegistrationRequest)
		e.receive(nil, ICQLegacyCmdRegNewUserInfo, 2, 15, 0, testRegistrationRequest)
		e.assertSent(testV3ClientAddr, append(packets, packets...)...)
	})
	t.Run("in parts, the last one repeated", func(t *testing.T) {
		e := newV3Env(t, true)
		e.service.EXPECT().RequestRegistration(mock.Anything, want).Return(nil).Once()
		header := v3Hex(ICQLegacyCmdRegNewUserInfo, 2, 15, 0, "")
		e.receive(nil, ICQLegacyCmdFragment, 2, 15, 0, "00 02 "+header+testRegistrationRequest[:300])
		e.receive(nil, ICQLegacyCmdFragment, 3, 15, 0, "01 02 "+testRegistrationRequest[300:])
		e.receive(nil, ICQLegacyCmdFragment, 3, 15, 0, "01 02 "+testRegistrationRequest[300:])
		e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvAck, 2, 15, 0, ""), v3Hex(ICQLegacySrvAck, 3, 15, 0, ""),
			v3Hex(ICQLegacySrvRegistrationOK, 2, 15, 0, ok), v3Hex(ICQLegacySrvAck, 3, 15, 0, ""))
	})
	t.Run("not stored", func(t *testing.T) {
		e := newV3Env(t, true)
		e.service.EXPECT().RequestRegistration(mock.Anything, want).Return(errRegistrationDisabled).Once()
		e.receive(nil, ICQLegacyCmdRegNewUserInfo, 2, 15, 0, testRegistrationRequest)
		e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvAck, 2, 15, 0, ""), v3Hex(ICQLegacySrvRegistrationOK, 2, 15, 0, denied))
	})
	t.Run("malformed", func(t *testing.T) {
		e := newV3Env(t, true)
		e.receive(nil, ICQLegacyCmdRegNewUserInfo, 2, 15, 0, "7a 00 05 00")
		e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvAck, 2, 15, 0, ""), v3Hex(ICQLegacySrvRegistrationOK, 2, 15, 0, denied))
	})
}

func TestICQLegacyService_RequestRegistration(t *testing.T) {
	now := time.Unix(1700000000, 0)
	request := state.ICQRegistrationRequest{Address: net.IPv4(10, 0, 0, 1).String(), Reason: "please"}
	stored := request
	stored.Received = now
	store := newMockRegistrationRequestStore(t)
	store.EXPECT().SaveICQRegistrationRequest(mock.Anything, stored).Return(nil).Once()
	service := &ICQLegacyService{
		registrationStore:   store,
		registrationLimiter: NewIPRateLimiter(rate.Every(time.Hour), 1),
		timeNow:             func() time.Time { return now },
	}
	assert.True(t, service.TakesRegistrationRequests())
	assert.NoError(t, service.RequestRegistration(t.Context(), request))
	assert.Error(t, service.RequestRegistration(t.Context(), request))

	service = &ICQLegacyService{}
	assert.False(t, service.TakesRegistrationRequests())
	assert.True(t, errors.Is(service.RequestRegistration(t.Context(), request), errRegistrationDisabled))
}

func TestICQLegacyService_SetPassword_EndsTheRequiredChange(t *testing.T) {
	accounts, updater := newMockAccountManager(t), newMockICQUserUpdater(t)
	name := state.NewIdentScreenName("100001")
	accounts.EXPECT().SetUserPassword(mock.Anything, name, "secret").Return(nil).Once()
	updater.EXPECT().ClearICQPasswordChange(mock.Anything, name).Return(nil).Once()
	service := &ICQLegacyService{accountManager: accounts, userUpdater: updater, logger: slog.Default(),
		legacySessionManager: newTestLegacySessionManager()}
	assert.NoError(t, service.SetPassword(t.Context(), 100001, "", "secret"))
}
