package icq_legacy

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/mk6i/open-oscar-server/state"
)

// Usage reports of the clients: the size, then the block.
const (
	usageReportV2 = "3e 00 73 00 00 00 00 00 01 00 00 00 00 00 09 00 00 00 00 00 00 00 01 00 00 00 00 00 01 00 00 00 " +
		"00 00 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
	usageReportV4 = "da 00 9c 00 00 00 00 00 01 00 01 00 00 00 11 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " +
		"00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " +
		"00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 a0 08 2c 6b 24 00 " +
		"00 00 00 00 00 00 00 00 00 00 ae 00 00 00 00 00 00 00 ae 00 00 00 00 00 00 00 00 00 00 00 00 00 " +
		"00 00 8a 00 00 00 00 00 00 00 8a 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 8a 00 00 00 00 00 " +
		"00 00 8a 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 8a 00 00 00 00 00 00 00 8a 00 00 00 01 00 " +
		"a0 08 2c 6b a0 08 2c 6b 01 00 00 00 00 00 00 84 00 00 00 00 00 00 00 01 b0 00 20 01"
	usageReport98a = "da 00 a0 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " +
		"00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " +
		"00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 a2 51 2c 6b 13 01 " +
		"00 00 00 00 00 00 00 00 00 00 13 01 00 00 00 00 00 00 13 01 00 00 1e 00 00 00 00 00 00 00 00 00 " +
		"00 00 1e 00 00 00 00 00 00 00 1e 00 00 00 1e 00 00 00 00 00 00 00 00 00 00 00 1e 00 00 00 00 00 " +
		"00 00 1e 00 00 00 1e 00 00 00 00 00 00 00 00 00 00 00 1e 00 00 00 00 00 00 00 1e 00 00 00 01 00 " +
		"a2 51 2c 6b a2 51 2c 6b 00 00 1e 00 00 00 00 08 00 00 00 00 00 00 00 03 ae 00 20 01"
	usageReport99b = "b8 06 f2 00 3f 01 de c5 29 6b 18 00 15 00 07 00 83 02 00 00 08 00 07 00 02 00 aa 00 00 00 09 00 " +
		"08 00 01 00 a9 00 00 00 00 00 00 00 01 00 07 00 00 00 04 00 04 00 03 00 7d 00 00 00 00 00 00 00 " +
		"00 00 04 00 0f 02 00 00 00 00 00 00 01 00 09 00 00 00 01 00 00 00 05 00 6b 00 00 00 9b ae 2c 6b " +
		"5a 44 00 00 4e 44 00 00 00 00 00 00 57 44 00 00 04 02 00 00 57 44 00 00 33 43 00 00 33 43 00 00 " +
		"00 00 00 00 31 43 00 00 04 02 00 00 31 43 00 00 2b 43 00 00 2b 43 00 00 00 00 00 00 29 43 00 00 " +
		"04 02 00 00 29 43 00 00 d0 42 00 00 d0 42 00 00 00 00 00 00 ce 42 00 00 04 02 00 00 ce 42 00 00 " +
		"00 00 9b ae 2c 6b 9b ae 2c 6b 04 00 80 40 00 00 00 7a 03 00 00 02 00 00 00 49 ae 00 20 01 00 04 " +
		"12 03 10 00 00 00 00 00 ff ff ff 7f 00 00 00 00 00 00 04 00 00 0d"
)

func TestParseUsageReport(t *testing.T) {
	parse := func(report string) (state.ICQUsageReport, bool) {
		return parseUsageReport(v3Bytes(t, report)[2:])
	}

	got, ok := parse(usageReportV2)
	assert.True(t, ok)
	assert.Equal(t, uint16(0x73), got.Build)
	assert.Equal(t, time.Unix(0, 0).UTC(), got.PeriodStart)
	assert.Equal(t, state.ICQUsageCounts{Opened: 1}, got.Events["message"])
	assert.Equal(t, state.ICQUsageCounts{Received: 1}, got.Events["chat"])
	assert.Equal(t, state.ICQUsageCounts{Opened: 1}, got.Events["file"])

	got, ok = parse(usageReportV4)
	assert.True(t, ok)
	assert.Equal(t, uint16(0x9C), got.Build)
	assert.Equal(t, state.ICQUsageCounts{Opened: 1, Sent: 1, Seconds: 17}, got.Events["message"])
	assert.Len(t, got.Events, 10)
	assert.Equal(t, 1, got.Contacts)

	got, ok = parse(usageReport98a)
	assert.True(t, ok)
	assert.Equal(t, uint16(0xA0), got.Build)
	assert.Equal(t, 30, got.WindowSeconds)
	assert.Equal(t, 30, got.ConnectedSeconds)

	got, ok = parseUsageReport(v3Bytes(t, usageReport99b)[4:])
	assert.True(t, ok)
	assert.Equal(t, uint16(0x13F), got.Build)
	assert.Equal(t, state.ICQUsageCounts{Opened: 24, Sent: 21, Received: 7, Seconds: 643}, got.Events["message"])
	assert.Equal(t, state.ICQUsageCounts{Opened: 8, Sent: 7, Received: 2, Seconds: 170}, got.Events["chat"])

	groupware := make([]byte, 70)
	binary.LittleEndian.PutUint16(groupware[2:], 0x7A)
	groupware[64], groupware[66] = 2, 9
	got, ok = parseUsageReport(groupware[2:])
	assert.True(t, ok)
	assert.Equal(t, 2, got.ChatWindows)
	assert.Equal(t, 9, got.ChatSeconds)

	for name, report := range map[string]string{
		"opted out":    strings.Replace(usageReport98a, "da 00 a0 00", "da 00 60 ff", 1),
		"unknown size": "04 00 73 00 00 00",
	} {
		_, ok := parse(report)
		assert.False(t, ok, name)
	}
}

func TestLogin_Survey(t *testing.T) {
	const (
		answers = 0x10 | 2<<5 | 3<<7
		v5Login = "01 02 03 04 d2 73 00 00 09 00 6e 65 77 73 31 32 33 34 00 a0 00 02 00 ac 1c 00 2e 04 " +
			"00 00 01 00 04 00 00 00 00 00 00 00 13 00 a0 00"
	)
	// The survey answers are in the low word of the last field.
	answered := func(login string) string {
		return login[:len(login)-len("11 00 73 00")] + "d0 01" + login[len(login)-len(" 73 00"):]
	}
	accept := func(service *mockLegacyService) {
		service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).
			Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
		service.EXPECT().NotifyUserOnline(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	}

	v2 := newV2Env(t)
	accept(v2.service)
	v2.receive(nil, answered(v2LoginPacket))
	assert.Equal(t, uint32(0x00730000|answers), v2.sessions.GetSession(testV2Dave).survey())

	v3 := newV3Env(t, false)
	accept(v3.service)
	v3.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, answered(v3LoginBody))
	assert.Equal(t, uint32(0x00970000|answers), v3.sessions.GetSession(testV3Taras).survey())

	groupware := newV3Env(t, true)
	accept(groupware.service)
	groupware.receive(nil, ICQLegacyCmdLogin, 3, 25, testOleh, answered(groupwareLoginBody))
	assert.Equal(t, uint32(0x007A0000|answers), groupware.sessions.GetSession(testOleh).survey())

	v4 := newV4Env(t)
	accept(v4.service)
	v4.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, answered(v3LoginBody))
	assert.Equal(t, uint32(0x00970000|answers), v4.sessions.GetSession(testV3Taras).survey())

	login, ok := parseV5Login(v3Bytes(t, answered(v5Login)))
	assert.True(t, ok)
	assert.Equal(t, uint32(0x00A00000|answers), login.survey)
}

func TestV2Handler_UsageReport(t *testing.T) {
	e := newV2Env(t)
	session := e.online(testV2Dave, 5)
	session.setSurvey(0x00730000 | 0x10 | 2<<5 | 3<<7)
	e.service.EXPECT().SaveUsageReport(mock.Anything, mock.Anything).
		Run(func(_ context.Context, report state.ICQUsageReport) {
			assert.Equal(t, testV2Dave, report.UIN)
			assert.Equal(t, "employed or self employed", report.Occupation)
			assert.Equal(t, "primarily at home", report.UsedAt)
		}).Return(nil).Once()
	e.receive(session, "02 00 32 05 03 00 a5 86 01 00"+usageReportV2)
	e.receive(session, "02 00 32 05 03 00 a5 86 01 00"+usageReportV2)
	e.assertSent(session.Addr, "02 00 0a 00 03 00", "02 00 0a 00 03 00")
}

func TestV3AndV4Handler_UsageReport(t *testing.T) {
	expect := func(service *mockLegacyService) {
		service.EXPECT().SaveUsageReport(mock.Anything, mock.Anything).
			Run(func(_ context.Context, report state.ICQUsageReport) {
				assert.Equal(t, testV3Taras, report.UIN)
				assert.Empty(t, report.Occupation)
			}).Return(nil).Once()
	}
	for _, groupware := range []bool{false, true} {
		e := newV3Env(t, groupware)
		expect(e.service)
		e.request(e.online(testV3Taras, 5), ICQLegacyCmdUsageReport, usageReportV4)
	}
	e := newV4Env(t)
	expect(e.service)
	e.request(e.online(testV3Taras, 5), ICQLegacyCmdUsageReport, usageReportV4)
}

func TestV5Handler_UsageReport(t *testing.T) {
	numbered := "b8 06 e8 00 f1 00 " + strings.Repeat("00 ", 230)
	tests := []struct {
		name    string
		family  v5Family
		survey  uint32
		command uint16
		body    string
		saved   bool
	}{
		{"98a", v5Family98a, 0, ICQLegacyCmdUsageReport, usageReport98a, true},
		{"99a with consent", v5Family99a, 0x00F10010, ICQLegacyCmdMetaUser, numbered, true},
		{"99a without consent", v5Family99a, 0x00F10000, ICQLegacyCmdMetaUser, numbered, false},
		{"99b", v5Family99b, 0x013F0010, ICQLegacyCmdMetaUser, usageReport99b, true},
		{"truncated", v5Family98a, 0, ICQLegacyCmdUsageReport, "da 00 a0 00", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			session := e.online(testV5Petro, tt.family)
			session.setSurvey(tt.survey)
			if tt.saved {
				e.service.EXPECT().SaveUsageReport(mock.Anything, mock.Anything).Return(nil).Once()
			}
			e.request(session, tt.command, tt.body)
		})
	}
}

func TestICQLegacyService_SaveUsageReport(t *testing.T) {
	assert.NoError(t, (&ICQLegacyService{}).SaveUsageReport(context.Background(), state.ICQUsageReport{UIN: 1}))

	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	store := newMockUsageReportStore(t)
	store.EXPECT().SaveICQUsageReport(mock.Anything, state.ICQUsageReport{UIN: 1, Received: now}).Return(nil).Once()
	svc := &ICQLegacyService{usageReportStore: store, timeNow: func() time.Time { return now }}
	assert.NoError(t, svc.SaveUsageReport(context.Background(), state.ICQUsageReport{UIN: 1}))
}
