package icq_legacy

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	testOleh  = uint32(1001)
	testIryna = uint32(1002)
)

// Captured Groupware packets, as hexadecimal bytes.
const (
	groupwareLoginBody = "31 8f 00 00 09 00 6f 6c 65 68 31 32 33 34 00 7a 00 02 00 ac 1c 00 1c 04 00 00 00 00 02 00 00 00 " +
		"00 00 00 00 1b 00 7a 00"
	groupwareOlehNames = "06 00 4f 6c 65 68 42 00 05 00 4f 6c 65 68 00 0b 00 42 6f 6e 64 61 72 65 6e 6b 6f 00 " +
		"0e 00 6f 6c 65 68 40 63 6f 72 70 2e 6c 61 6e 00"
	groupwareOlehHomePlace = "10 00 4b 68 72 65 73 68 63 68 61 74 79 6b 20 31 30 00 05 00 4b 79 69 76 00 04 00 4b 79 69 00 " +
		"7c 01 08 00 30 34 34 31 31 31 31 00 08 00 30 34 34 32 32 32 32 00 08 00 30 36 37 33 33 33 33 00 e9 03 00 00 02"
	groupwareOlehWork = "0f 00 56 6f 6c 6f 64 79 6d 79 72 73 6b 61 20 35 00 05 00 4c 76 69 76 00 04 00 4c 76 69 00 7c 01 " +
		"0d 00 4b 79 69 76 20 53 79 73 74 65 6d 73 00 09 00 45 6e 67 69 6e 65 65 72 00 00 00 00 00 " +
		"08 00 30 33 32 34 34 34 34 00 08 00 30 33 32 35 35 35 35 00 "
	groupwareOlehWorkZIP = " 98 34 01 00"
	groupwareOlehHomeWeb = "15 00 68 74 74 70 3a 2f 2f 68 6f 6d 65 2e 6c 61 6e 2f 6f 6c 65 68 00"
	groupwareOlehWorkWeb = "15 00 68 74 74 70 3a 2f 2f 77 6f 72 6b 2e 6c 61 6e 2f 6f 6c 65 68 00"
)

func groupwareTestUser() *state.User {
	user := &state.User{}
	user.ICQInfo.Basic = state.ICQBasicInfo{
		Nickname: "OlehB", FirstName: "Oleh", LastName: "Bondarenko", EmailAddress: "oleh@corp.lan",
		Address: "Khreshchatyk 10", City: "Kyiv", State: "Kyi", CountryCode: 380,
		Phone: "0441111", Fax: "0442222", CellPhone: "0673333", ZIPCode: "01001",
	}
	user.ICQInfo.More = state.ICQMoreInfo{Gender: 2, HomePageAddr: "http://home.lan/oleh"}
	user.ICQInfo.Work = state.ICQWorkInfo{
		Address: "Volodymyrska 5", City: "Lviv", State: "Lvi", CountryCode: 380, Company: "Kyiv Systems",
		Position: "Engineer", Phone: "0324444", Fax: "0325555", ZIPCode: "79000", WebPage: "http://work.lan/oleh",
	}
	return user
}

func TestIsGroupwarePacket(t *testing.T) {
	groupware := buildV3Packet(ICQLegacyCmdLogin, 3, 25, testOleh, v3Bytes(t, groupwareLoginBody))
	other := v3Bytes(t, v3LoginHeader+v3LoginBody)
	assert.True(t, isGroupwarePacket(nil, groupware))
	assert.False(t, isGroupwarePacket(nil, other))
	assert.True(t, isGroupwarePacket(&LegacySession{Version: 3, Groupware: true}, other))
	assert.False(t, isGroupwarePacket(&LegacySession{Version: 3}, groupware))
}

func TestGroupwareHandler_Login(t *testing.T) {
	const loginReply = "ac 1c 00 1f 00 00 00 00 00 00 00 00 01 00 00 00 00 00 fa 00 00 00 2d 00 05 00 0a 00 05 00"
	ack := v3Hex(ICQLegacySrvAck, 3, 25, testOleh, "")

	t.Run("announced with the first contact list", func(t *testing.T) {
		e := newV3Env(t, true)
		e.service.EXPECT().AuthenticateUser(mock.Anything, testV3ClientAddr, AuthRequest{
			UIN: testOleh, Password: "oleh1234", TCPPort: 36657, Version: 3,
		}).Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
		e.service.EXPECT().NotifyUserOnline(mock.Anything, testOleh, ICQLegacyStatusInvisible).Return(nil).Once()
		e.receive(nil, ICQLegacyCmdLogin, 3, 25, testOleh, groupwareLoginBody)
		e.receive(nil, ICQLegacyCmdLogin, 3, 25, testOleh, groupwareLoginBody)
		e.assertSent(testV3ClientAddr, ack, v3Hex(ICQLegacySrvHello, 0, 25, testOleh, loginReply), ack)

		session := e.sessions.GetSession(testOleh)
		assert.True(t, session.Groupware)
		assert.True(t, session.isPresenceHeld())

		e.service.EXPECT().NotifyUserOnline(mock.Anything, testOleh, uint32(0)).Return(nil).Once()
		e.service.EXPECT().ProcessContactList(mock.Anything, mock.Anything, mock.Anything).Return(&ContactListResult{}, nil).Once()
		e.receive(nil, ICQLegacyCmdContactList, 4, 26, testOleh, "00")
		assert.False(t, session.isPresenceHeld())
	})
	for _, tt := range []struct {
		name string
		code uint16
		want string
	}{
		{"wrong password", 1, v3Hex(ICQLegacySrvWrongPasswd, 0, 25, testOleh, "")},
		{"suspended account", authErrorSuspended, v3Hex(ICQLegacySrvLoginErr, 0, 25, testOleh, "01 00 00")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newV3Env(t, true)
			e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).
				Return(&AuthResult{ErrorCode: tt.code}, nil).Once()
			e.receive(nil, ICQLegacyCmdLogin, 3, 25, testOleh, groupwareLoginBody)
			e.assertSent(testV3ClientAddr, ack, tt.want)
		})
	}
	t.Run("old build", func(t *testing.T) {
		e := newV3Env(t, true)
		e.receive(nil, ICQLegacyCmdLogin, 3, 25, testOleh, strings.Replace(groupwareLoginBody, "7a 00 02", "78 00 02", 1))
		e.assertSent(testV3ClientAddr, ack, v3Hex(ICQLegacySrvLoginErr, 0, 25, testOleh,
			hex.EncodeToString(appendString(nil, groupwareOldBuild))))
	})
}

func TestGroupwareHandler_PasswordCheck(t *testing.T) {
	e := newV3Env(t, true)
	e.service.EXPECT().ValidateCredentials(mock.Anything, testV3ClientAddr, testOleh, "oleh1234").Return(true, nil).Once()
	e.service.EXPECT().ValidateCredentials(mock.Anything, testV3ClientAddr, testOleh, "***").Return(false, nil).Once()
	e.receive(nil, ICQLegacyCmdGetDeps, 2, 24, 0, "e9 03 00 00 09 00 6f 6c 65 68 31 32 33 34 00 7a 00 00 00")
	e.receive(nil, ICQLegacyCmdGetDeps, 2, 21, 0, "e9 03 00 00 04 00 2a 2a 2a 00 7a 00 00 00")
	e.assertSent(testV3ClientAddr,
		v3Hex(ICQLegacySrvAck, 2, 24, 0, ""), v3Hex(ICQLegacySrvUserDepsList, 0, 24, 0, "01 00 00 00 00 00 00 00 02 00 2a 00"),
		v3Hex(ICQLegacySrvAck, 2, 21, 0, ""), v3Hex(ICQLegacySrvPasswordWrong, 0, 21, 0, ""))
}

func TestGroupwareHandler_WithoutSession(t *testing.T) {
	e := newV3Env(t, true)
	e.receive(nil, ICQLegacyCmdKeepAlive, 5, 6, testOleh, "")
	e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvNotConnected, 0, 6, testOleh, ""))
}

func TestGroupwareHandler_Logoff(t *testing.T) {
	for _, tt := range []struct {
		name, reason string
		kicked       bool
	}{
		{"chosen by the user", "B_USER_DISCONNECTED", false},
		{"other reason", "B_MESSAGE_ACK", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newV3Env(t, true)
			oleh := e.online(testOleh, 3)
			e.receive(oleh, ICQLegacyCmdLogoff, 0, 0, testOleh, hex.EncodeToString(appendString(nil, tt.reason))+"05 00")
			assert.Nil(t, e.sessions.GetSession(testOleh))
			if tt.kicked {
				e.assertSent(oleh.Addr, v3Hex(ICQLegacySrvSetOffline, 0, 0, testOleh, ""))
			} else {
				assert.Empty(t, e.sent)
			}
		})
	}
}

func TestGroupwareHandler_FullInfo(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 9)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testIryna, testOleh).Return(groupwareTestUser(), nil)
		e.request(iryna, ICQLegacyCmdUserGetInfo, "e9 03 00 00",
			v3Hex(ICQLegacySrvUserInfoBasic, 9, 7, testIryna, groupwareOlehNames+"01"),
			v3Hex(ICQLegacySrvUserInfoHome, 10, 7, testIryna, groupwareOlehHomePlace+"ff ff ff ff ff ff"),
			v3Hex(ICQLegacySrvUserInfoHWeb, 11, 7, testIryna, groupwareOlehHomeWeb),
			v3Hex(ICQLegacySrvUserInfoWork, 12, 7, testIryna, groupwareOlehWork+"01 00 00"+groupwareOlehWorkZIP),
			v3Hex(ICQLegacySrvUserInfoWWeb, 13, 7, testIryna, groupwareOlehWorkWeb))
	})
	t.Run("no such user", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 9)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testIryna, testOleh).Return(nil, state.ErrNoUser)
		e.request(iryna, ICQLegacyCmdUserGetInfo, "e9 03 00 00", v3Hex(ICQLegacySrvUserInfoNone, 9, 7, testIryna, ""))
	})
}

func TestGroupwareHandler_SetDetails(t *testing.T) {
	want := groupwareTestUser().ICQInfo
	t.Run("home", func(t *testing.T) {
		e := newV3Env(t, true)
		oleh := e.online(testOleh, 0)
		stored := &state.User{}
		stored.ICQInfo.Basic = state.ICQBasicInfo{Nickname: want.Basic.Nickname, FirstName: want.Basic.FirstName,
			LastName: want.Basic.LastName, EmailAddress: want.Basic.EmailAddress, ZIPCode: "01001"}
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testOleh, testOleh).Return(stored, nil).Once()
		e.service.EXPECT().UpdateBasicInfo(mock.Anything, testOleh, want.Basic).Return(nil).Once()
		e.service.EXPECT().UpdateMoreInfo(mock.Anything, testOleh,
			state.ICQMoreInfo{Gender: 2, BirthDay: 15, BirthMonth: 4, BirthYear: 1970}).Return(nil).Once()
		e.request(oleh, ICQLegacyCmdSetHome, groupwareOlehHomePlace+"38 00 0f 04 46 00",
			v3Hex(ICQLegacySrvHomeSet, 0, 7, testOleh, ""))
	})
	t.Run("work", func(t *testing.T) {
		e := newV3Env(t, true)
		oleh := e.online(testOleh, 0)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testOleh, testOleh).Return(&state.User{}, nil).Once()
		work := want.Work
		work.WebPage = ""
		e.service.EXPECT().UpdateWorkInfo(mock.Anything, testOleh, work).Return(nil).Once()
		e.service.EXPECT().UpdateDepartment(mock.Anything, testOleh, uint32(0), "0326666").Return(nil).Once()
		e.request(oleh, ICQLegacyCmdSetWork, groupwareOlehWork+"08 00 30 33 32 36 36 36 36 00"+groupwareOlehWorkZIP,
			v3Hex(ICQLegacySrvWorkSet, 0, 7, testOleh, ""))
	})
	t.Run("malformed", func(t *testing.T) {
		e := newV3Env(t, true)
		oleh := e.online(testOleh, 0)
		e.request(oleh, ICQLegacyCmdSetWorkWeb, "15 00 68", v3Hex(ICQLegacySrvWorkWebFail, 0, 7, testOleh, ""))
	})
}

func TestSetGroupwareBirthday(t *testing.T) {
	thisYear := uint16(time.Now().UTC().Year())
	tests := []struct {
		name       string
		stored     uint16
		day, month uint8
		year, age  uint16
		want       state.ICQMoreInfo
	}{
		{name: "complete", day: 15, month: 4, year: 70, age: 56, want: state.ICQMoreInfo{BirthDay: 15, BirthMonth: 4, BirthYear: 1970}},
		{name: "century is kept", stored: 2001, day: 1, month: 1, year: 1, want: state.ICQMoreInfo{BirthDay: 1, BirthMonth: 1, BirthYear: 2001}},
		{name: "only an age", day: 0xFF, month: 0xFF, year: 0xFFFF, age: 30, want: state.ICQMoreInfo{BirthYear: thisYear - 30}},
		{name: "nothing", stored: 1970, day: 0xFF, month: 0xFF, year: 0xFFFF, age: 0xFFFF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			more := state.ICQMoreInfo{BirthYear: tt.stored}
			setGroupwareBirthday(&more, tt.day, tt.month, tt.year, tt.age)
			assert.Equal(t, tt.want, more)
		})
	}
}

func TestGroupwareHandler_Search(t *testing.T) {
	t.Run("by number", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 33)
		e.service.EXPECT().SearchDirectory(mock.Anything, [][]state.ICQDirectoryCriterion{{
			{Field: state.ICQDirectoryUIN, Match: state.ICQDirectoryIs, Value: "1001"},
		}}, groupwareMaxSearchResults+1).Return([]uint32{testOleh}, nil).Once()
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testIryna, testOleh).Return(groupwareTestUser(), nil).Once()
		e.request(iryna, ICQLegacyCmdSearchStart, "ff 00 00 02 05 00 31 30 30 31 00",
			v3Hex(ICQLegacySrvSearchFound, 33, 7, testIryna, "e9 03 00 00"+groupwareOlehNames+"01"),
			v3Hex(ICQLegacySrvSearchDone, 34, 7, testIryna, "00"))
	})
	t.Run("unknown field", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 33)
		e.request(iryna, ICQLegacyCmdSearchStart, "ff 63 00 02 02 00 31 00", v3Hex(ICQLegacySrvSearchDone, 33, 7, testIryna, "00"))
	})
	t.Run("and binds tighter than or", func(t *testing.T) {
		e := newV3Env(t, true)
		got, err := e.gw.parseCriteria(&LegacySession{}, v3Bytes(t, "ff 01 00 00 02 00 61 00"+"01 02 00 04 02 00 62 00"+"00 0e 00 02 7c 01"))
		require.NoError(t, err)
		assert.Equal(t, [][]state.ICQDirectoryCriterion{
			{{Field: state.ICQDirectoryNickname, Match: state.ICQDirectoryContains, Value: "a"},
				{Field: state.ICQDirectoryFirstName, Match: state.ICQDirectoryBeginsWith, Value: "b"}},
			{{Field: state.ICQDirectoryCountry, Match: state.ICQDirectoryIs, Value: "380"}},
		}, got)
	})
}

func TestGroupwareHandler_OfflineMessages(t *testing.T) {
	base := time.Unix(0x6b2eb739, 0).UTC()
	var stored []LegacyOfflineMessage
	for i := range 8 {
		stored = append(stored, LegacyOfflineMessage{FromUIN: testOleh, MsgType: 1, Message: "m",
			Timestamp: base.Add(time.Duration(min(i, 4)+max(0, i-5)) * time.Second)})
	}
	stored[0], stored[7] = stored[7], stored[0]

	e := newV3Env(t, true)
	iryna := e.online(testIryna, 0)
	e.service.EXPECT().AckOfflineMessagesUntil(mock.Anything, testIryna, base.Local()).Return(nil).Once()
	e.service.EXPECT().GetOfflineMessages(mock.Anything, testIryna).Return(stored, nil).Once()
	e.receive(iryna, ICQLegacyCmdSysMsgDoneAck, 9, 7, testIryna, "39 b7 2e 6b")

	packets := e.sent[iryna.Addr.String()]
	require.Len(t, packets, 1+6+1, "two messages of the same second belong to one batch")
	assert.Equal(t, strings.ReplaceAll(v3Hex(ICQLegacySrvSysMsgOffline, 0, 2, testIryna,
		"e9 03 00 00 39 b7 2e 6b 01 00 02 00 6d 00 00"), " ", ""), packets[1])
	assert.Equal(t, v3Hex(ICQLegacySrvSysMsgDone, 6, 7, testIryna, ""), packets[7])
}

func TestGroupwareHandler_LongMessage(t *testing.T) {
	text := strings.Repeat("a", 571)
	e := newV3Env(t, true)
	iryna := e.online(testIryna, 6)
	require.NoError(t, e.gw.sendOnlineMessage(iryna, testOleh, 1, text))
	packets := e.sent[iryna.Addr.String()]
	require.Len(t, packets, 2)
	assert.True(t, strings.HasPrefix(packets[0], strings.ReplaceAll(v3Hex(ICQLegacySrvMultipart, 6, 2, testIryna,
		"00 02 03 00 04 01 00 00 02 00 ea 03 00 00 00 00 00 00 e9 03 00 00 01 00 3c 02 61"), " ", "")))
	assert.True(t, strings.HasPrefix(packets[1], v3Hex(ICQLegacySrvMultipart, 7, 2, testIryna, "010261")))

	// the parts of a client request have the same layout
	joiner := newFragmentJoiner()
	var whole *v3Packet
	for _, i := range []int{1, 0} {
		part, err := parseV3Packet(v3Bytes(t, packets[i]))
		require.NoError(t, err)
		require.Nil(t, whole)
		whole = joiner.join(testV3ClientAddr, part)
	}
	require.NotNil(t, whole)
	r := bodyReader{data: whole.Data}
	assert.Equal(t, testOleh, r.uint32())
	assert.Equal(t, uint16(1), r.uint16())
	assert.Equal(t, text, readGroupwareText(&r, 1))
	assert.False(t, r.failed)
}

func TestGroupwareText_Contacts(t *testing.T) {
	text := strings.Join([]string{"2", "1001", "Oleh", "1002", "Iryna", ""}, fieldSeparator)
	body := appendGroupwareText(nil, legacyMessage{ICQLegacyMsgContacts, text})
	assert.Equal(t, v3Bytes(t, "19 00 00 00 02 00 e9 03 00 00 05 00 4f 6c 65 68 00 ea 03 00 00 06 00 49 72 79 6e 61 00"), body)
	r := bodyReader{data: body}
	assert.Equal(t, text, readGroupwareText(&r, ICQLegacyMsgContacts))
}

func TestGroupwareMessages(t *testing.T) {
	assert.Nil(t, groupwareMessages(2, "x"))
	assert.Nil(t, groupwareMessages(0x8003, "x"))
	assert.Nil(t, groupwareMessages(10, "x"))
	assert.Equal(t, []legacyMessage{{1, "hi"}}, groupwareMessages(0x8001, "hi"))
	assert.Equal(t, []legacyMessage{{1, "a\r\nb"}}, groupwareMessages(20, "a"+fieldSeparator+"b"))
}

func TestGroupwareHandler_ReverseConnectOffline(t *testing.T) {
	e := newV3Env(t, true)
	iryna := e.online(testIryna, 0)
	e.request(iryna, ICQLegacyCmdReconnect, "e9 03 00 00 ac 1c 00 1f 8d a1 00 00 04 35 83 00 00 1a 04 00 00 02 00",
		v3Hex(ICQLegacySrvUserOffline, 0, 7, testIryna, "e9 03 00 00"))
}

func TestGroupwareHandler_RegistrationInfo(t *testing.T) {
	e := newV3Env(t, true)
	e.receive(nil, ICQLegacyCmdRegRequestInfo, 2, 3, 0, "7a 00 00 00")
	packets := e.sent[testV3ClientAddr.String()]
	require.Len(t, packets, 3)
	joiner := newFragmentJoiner()
	for i, packet := range packets[1:] {
		part, err := parseV3Packet(v3Bytes(t, packet))
		require.NoError(t, err)
		assert.Equal(t, uint16(i), part.SeqNum)
		if whole := joiner.join(testV3ClientAddr, part); i == 1 {
			require.NotNil(t, whole)
			assert.Equal(t, uint16(ICQLegacySrvRegisterInfo), whole.Command)
		}
	}
}

func TestGroupwareHandler_Departments(t *testing.T) {
	list := state.ICQDepartmentList{Version: 3, Departments: []state.ICQDepartment{{Code: 2, Name: "Sales"}, {Code: 5, Name: "Їжа"}}}
	const body = "03 00 00 00 02 00 00 00 02 00 00 00 06 00 53 61 6c 65 73 00 05 00 00 00 04 00 af e6 e0 00 02 00 2a 00"

	t.Run("sent after a password check", func(t *testing.T) {
		e := newV3Env(t, true)
		e.departments = list
		e.service.EXPECT().ValidateCredentials(mock.Anything, testV3ClientAddr, testOleh, "oleh1234").Return(true, nil).Once()
		e.receive(nil, ICQLegacyCmdGetDeps, 2, 24, 0, "e9 03 00 00 09 00 6f 6c 65 68 31 32 33 34 00 7a 00 00 00")
		e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvAck, 2, 24, 0, ""), v3Hex(ICQLegacySrvUserDepsList, 0, 24, 0, body))
	})
	t.Run("too long in the code page of the client", func(t *testing.T) {
		var long []state.ICQDepartment
		for code := range uint32(10) {
			long = append(long, state.ICQDepartment{Code: code + 1, Name: strings.Repeat("щ", 38)})
		}
		body := groupwareDepartments(state.ICQDepartmentList{Version: 2, Departments: long}, charmap.Windows1252)
		assert.LessOrEqual(t, len(body), 682)
		assert.Equal(t, uint32(4), binary.LittleEndian.Uint32(body[4:]))
	})
	t.Run("work page of a member", func(t *testing.T) {
		e := newV3Env(t, true)
		got := e.gw.workBody(&LegacySession{}, state.ICQWorkInfo{DepartmentCode: 5, Pager: "77"})
		assert.Equal(t, v3Bytes(t, "01 00 00 01 00 00 01 00 00 ff ff 01 00 00 01 00 00 05 00 00 00 01 00 00 01 00 00 03 00 37 37 00 ff ff ff ff"), got)
	})

	for _, tc := range []struct {
		name               string
		list               state.ICQDepartmentList
		sent, stored, want uint32
		wantName           string
	}{
		{"joined", list, 5, 0, 5, "Їжа"},
		{"unchanged", list, 2, 2, 2, "Stored"},
		{"left", list, 0, 2, 0, ""},
		{"not on the list", list, 9, 2, 0, ""},
		{"server without departments", state.ICQDepartmentList{Version: 1}, 0, 2, 2, "Stored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newV3Env(t, true)
			e.departments = tc.list
			oleh := e.online(testOleh, 0)
			user := &state.User{}
			user.ICQInfo.Work = state.ICQWorkInfo{Department: "Stored", DepartmentCode: tc.stored}
			e.service.EXPECT().GetFullUserInfo(mock.Anything, testOleh, testOleh).Return(user, nil).Once()
			e.service.EXPECT().UpdateWorkInfo(mock.Anything, testOleh, mock.MatchedBy(func(work state.ICQWorkInfo) bool {
				return work.Department == tc.wantName
			})).Return(nil).Once()
			e.service.EXPECT().UpdateDepartment(mock.Anything, testOleh, tc.want, "").Return(nil).Once()
			e.request(oleh, ICQLegacyCmdSetWork,
				"01 00 00 01 00 00 01 00 00 ff ff 01 00 00 01 00 00 "+hex.EncodeToString([]byte{byte(tc.sent)})+
					" 00 00 00 01 00 00 01 00 00 01 00 00 00 00 00 00", v3Hex(ICQLegacySrvWorkSet, 0, 7, testOleh, ""))
		})
	}
}

func TestICQLegacyService_Departments(t *testing.T) {
	list := state.ICQDepartmentList{Version: 3, Departments: []state.ICQDepartment{{Code: 2, Name: "Sales"}}}
	for _, enabled := range []bool{true, false} {
		store := newMockDepartmentStore(t)
		want := state.ICQDepartmentList{Version: 1}
		if enabled {
			want = list
			store.EXPECT().ICQDepartments(mock.Anything).Return(list, nil).Once()
		}
		got, err := (&ICQLegacyService{departmentStore: store, departmentsEnabled: enabled}).Departments(t.Context())
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
}
