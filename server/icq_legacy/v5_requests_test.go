package icq_legacy

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/mk6i/open-oscar-server/state"
)

// Pages of the details of v5TestUser as the 99b client sends and receives them,
// without the request number.
const (
	v5HomePage = "07004f6c656e6b610006004f6c656e61000700426f6e6461720012006f6c656e61406578616d706c652e636f6d00" +
		"01000001000005004c7669760003004c56000f002b31202833322920313131313131000c002b31202833322920323232000a00" +
		"53766f626f64792031000c002b312028363729203333330006003739303030007c01fe"
	v5WorkPage = "05004b7969760003004b56000d00202b31202834342920343434000d00202b3120283434292035353500080052796e6f6b20" +
		"320006003031303031007c0107004b6f627a617200060053616c65730008004d616e616765720002001900687474703a2f2f7777" +
		"772e6578616d706c652e636f6d2f7700"
	v5MorePage         = "011900687474703a2f2f7777772e6578616d706c652e636f6d2f6f00b7070c18320c39"
	v5AffiliationsPage = "032c0109005363686f6f6c2033000000010000000001000003c900090052656443726f73730000000100000000010000"
	v5HomepagePage     = "01020010004d7920486f6d656b6579207061676500"
	v5ShortPage        = "07004f6c656e6b610006004f6c656e61000700426f6e6461720012006f6c656e61406578616d706c652e636f6d00"
)

func v5TestInfo() state.ICQInfo {
	return state.ICQInfo{
		Basic: state.ICQBasicInfo{
			Nickname: "Olenka", FirstName: "Olena", LastName: "Bondar", EmailAddress: "olena@example.com", PublishEmail: true,
			City: "Lviv", State: "LV", Phone: "+1 (32) 111111", Fax: "+1 (32) 222", Address: "Svobody 1",
			CellPhone: "+1 (67) 333", ZIPCode: "79000", CountryCode: 380, GMTOffset: 0xFE,
		},
		Work: state.ICQWorkInfo{
			City: "Kyiv", State: "KV", Phone: " +1 (44) 444", Fax: " +1 (44) 555", Address: "Rynok 2", ZIPCode: "01001",
			CountryCode: 380, Company: "Kobzar", Department: "Sales", Position: "Manager", OccupationCode: 2,
			WebPage: "http://www.example.com/w",
		},
		More: state.ICQMoreInfo{
			Gender: 1, HomePageAddr: "http://www.example.com/o", BirthYear: 1975, BirthMonth: 12, BirthDay: 24,
			Lang1: 50, Lang2: 12, Lang3: 57,
		},
		Affiliations: state.ICQAffiliations{
			PastCount: 1, PastCode1: 300, PastKeyword1: "School 3",
			CurrentCount: 1, CurrentCode1: 201, CurrentKeyword1: "RedCross",
		},
		HomepageCategory: state.ICQHomepageCategory{Enabled: true, Index: 2, Description: "My Homekey page"},
		Permissions:      state.ICQPermissions{WebAware: true},
	}
}

// v5TestUser returns a user whose details are those of the captured pages.
func v5TestUser() *state.User {
	return &state.User{IdentScreenName: state.NewIdentScreenName("100219"), ICQInfo: v5TestInfo()}
}

// v5Age returns the age of v5TestUser as a 16-bit value in hex.
func v5Age(user *state.User) string {
	return string("0123456789abcdef"[user.Age(time.Now)>>4]) + string("0123456789abcdef"[user.Age(time.Now)&15]) + "00"
}

func TestV5Handler_UserInfo(t *testing.T) {
	reply := func(seqNum uint16, body string) string {
		return v5Hex(ICQLegacySrvMetaUser, seqNum, 7, testV5Petro, body)
	}
	user := v5TestUser()

	t.Run("99b", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(user, nil)
		e.service.EXPECT().IsOnlineFor(mock.Anything, testV5Petro, testV5Olena).Return(true)
		e.request(petro, ICQLegacyCmdMetaUser, "b1 04 7b 87 01 00",
			reply(0, "c8000a"+v5HomePage+"010100"), reply(1, "dc000a"+v5Age(user)+v5MorePage),
			reply(2, "0e010a"+v5HomepagePage), reply(3, "d2000a"+v5WorkPage), reply(4, "e6000a010000"),
			reply(5, "f0000a00"), reply(6, "fa000a"+v5AffiliationsPage))
		e.request(petro, ICQLegacyCmdMetaUser, "ba 04 7b 87 01 00", reply(0, "04010a"+v5ShortPage+"010100"))
	})
	t.Run("99a", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99a)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Petro).Return(&state.User{}, nil).Once()
		e.request(petro, ICQLegacyCmdMetaUser, "ce 04 7c 87 01 00",
			reply(0, "c8000a"+"010000010000010000010000010000010000010000010000010000010000010000010000"+
				"ffffffff"+"ffff"+"00"+"01"+"0001"),
			reply(1, "dc000a"+"0000"+"00"+"010000"+"00"+"0000000000"), reply(2, "0e010a00"),
			reply(3, "d2000a"+"010000010000010000010000010000"+"00000000"+"ffff"+"010000010000010000"+"0000"+"010000"),
			reply(4, "e6000a010000"), reply(5, "f0000a00"), reply(6, "fa000a0000"))
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(user, nil).Once()
		e.request(petro, ICQLegacyCmdMetaUser, "ba 04 7b 87 01 00", reply(0, "04010a"+v5ShortPage+"01"))
	})
	t.Run("nobody", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(nil, state.ErrNoUser)
		e.request(petro, ICQLegacyCmdMetaUser, "b1 04 7b 87 01 00", reply(0, "fa0032"))
		e.request(petro, ICQLegacyCmdMetaUser, "ba 04 7b 87 01 00", reply(0, "040132"))
	})
}

// withOtherEmails returns a home page with a second and an old email address.
func withOtherEmails(page string) string {
	primary := hex.EncodeToString([]byte("olena@example.com\x00"))
	return strings.Replace(page, primary+"010000"+"010000", primary+"0400"+"62406300"+"0400"+"64406500", 1)
}

func TestV5Handler_OtherEmailsShown(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family99b)
	page := &v5Page{charset: petro.textCharset(e.v5.charset)}
	user := v5TestUser()
	user.ICQInfo.Basic.SecondEmail, user.ICQInfo.Basic.OldEmail = "b@c", "d@e"
	e.v5.fillHomePage(page, petro, user, true)
	assert.Contains(t, hex.EncodeToString(page.data), "0400"+"62406300"+"0400"+"64406500")
}

func TestV5Handler_StoreDetails(t *testing.T) {
	info := v5TestInfo()
	tests := []struct {
		name   string
		family v5Family
		body   string
		expect func(s *mockLegacyService_Expecter)
		reply  string
	}{
		{"home", v5Family99b, "e903" + v5HomePage + "00", func(s *mockLegacyService_Expecter) {
			s.UpdateOtherEmails(mock.Anything, testV5Petro, "", "").Return(nil).Once()
			s.UpdateBasicInfo(mock.Anything, testV5Petro, info.Basic).Return(nil).Once()
		}, "64000a"},
		{"three emails", v5Family99b, "e903" + withOtherEmails(v5HomePage) + "00", func(s *mockLegacyService_Expecter) {
			basic := info.Basic
			basic.SecondEmail, basic.OldEmail = "b@c", "d@e"
			s.UpdateOtherEmails(mock.Anything, testV5Petro, "b@c", "d@e").Return(nil).Once()
			s.UpdateBasicInfo(mock.Anything, testV5Petro, basic).Return(nil).Once()
		}, "64000a"},
		{"work", v5Family99b, "f303" + v5WorkPage, func(s *mockLegacyService_Expecter) {
			s.UpdateWorkInfo(mock.Anything, testV5Petro, info.Work).Return(nil).Once()
		}, "6e000a"},
		{"more", v5Family99b, "fd033300" + v5MorePage, func(s *mockLegacyService_Expecter) {
			s.UpdateMoreInfo(mock.Anything, testV5Petro, info.More).Return(nil).Once()
		}, "78000a"},
		{"more of 99a", v5Family99a, "fc033300" + "01" + "010000" + "4b" + "0c18320000", func(s *mockLegacyService_Expecter) {
			s.UpdateMoreInfo(mock.Anything, testV5Petro, state.ICQMoreInfo{
				Gender: 1, BirthYear: 1975, BirthMonth: 12, BirthDay: 24, Lang1: 50,
			}).Return(nil).Once()
		}, "78000a"},
		{"affiliations", v5Family99b, "1a04" + v5AffiliationsPage, func(s *mockLegacyService_Expecter) {
			s.SetAffiliations(mock.Anything, testV5Petro, info.Affiliations).Return(nil).Once()
		}, "96000a"},
		{"homepage", v5Family99b, "4204" + v5HomepagePage, func(s *mockLegacyService_Expecter) {
			s.SetHomepageCategory(mock.Anything, testV5Petro, info.HomepageCategory).Return(nil).Once()
		}, "be000a"},
		{"no homepage from 99a", v5Family99a, "42040000000100" + "00", func(s *mockLegacyService_Expecter) {
			s.SetHomepageCategory(mock.Anything, testV5Petro, state.ICQHomepageCategory{}).Return(nil).Once()
		}, "be000a"},
		{"cut short", v5Family99b, "e903" + "07004f6c65", func(*mockLegacyService_Expecter) {}, "640032"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro := e.online(testV5Petro, tt.family)
			e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Petro).Return(&state.User{}, nil).Once()
			tt.expect(e.service.EXPECT())
			e.request(petro, ICQLegacyCmdMetaUser, tt.body, v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, tt.reply))
			assert.Equal(t, tt.reply[4:] == "0a", petro.v5Client().infoTime != 0)
		})
	}
}

func TestV5Handler_Requests(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family99b)
	reply := func(body string) string { return v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, body) }

	e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Petro).Return(&state.User{}, nil).Once()
	e.service.EXPECT().UpdatePermissions(mock.Anything, testV5Petro, state.ICQPermissions{AuthRequired: true, WebAware: true}).
		Return(nil).Once()
	e.request(petro, ICQLegacyCmdMetaUser, "24 04 00 01 01 02", reply("a0000a"))
	e.service.EXPECT().SetPassword(mock.Anything, testV5Petro, "", "newpass").Return(nil).Once()
	e.request(petro, ICQLegacyCmdMetaUser, "2e 04 08 00 6e 65 77 70 61 73 73 00", reply("aa000a"))
	e.service.EXPECT().ValidateCredentials(mock.Anything, petro.Addr, testV5Petro, "bad").Return(false, nil).Once()
	e.request(petro, ICQLegacyCmdMetaUser, "c4 04 7c 87 01 00 04 00 62 61 64 00", reply("b40032"))
	assert.NotNil(t, e.sessions.GetSession(testV5Petro))

	e.request(petro, ICQLegacyCmdMetaUser, "bc 07 01 00 00", reply("d60332"))
	e.request(petro, ICQLegacyCmdMetaUser, "b8 06 01 00 00")
}

func TestV5Handler_Search(t *testing.T) {
	const block = "7b870100" + v5ShortPage + "01"
	pattern := state.ICQDirectoryPattern
	reply := func(seqNum uint16, body string) string {
		return v5Hex(ICQLegacySrvMetaUser, seqNum, 7, testV5Petro, body)
	}

	t.Run("99b by name", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		e.service.EXPECT().SearchDirectory(mock.Anything, [][]state.ICQDirectoryCriterion{{
			{Field: state.ICQDirectoryFirstName, Match: pattern, Value: "Ol*"},
			{Field: state.ICQDirectoryNickname, Match: pattern, Value: "O"},
		}}, v5MaxSearchResults+1).Return([]uint32{testV5Olena, testV5Olena}, nil).Once()
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(v5TestUser(), nil)
		e.service.EXPECT().IsOnlineFor(mock.Anything, testV5Petro, testV5Olena).Return(false)
		e.request(petro, ICQLegacyCmdMetaUser, "3d 05 04 00 4f 6c 2a 00 01 00 00 02 00 4f 00",
			reply(0, "90010a"+"3500"+block+"0000"), reply(1, "9a010a"+"3500"+block+"0000"+"00000000"))
	})
	t.Run("99a by UIN", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99a)
		e.service.EXPECT().SearchDirectory(mock.Anything, [][]state.ICQDirectoryCriterion{{
			{Field: state.ICQDirectoryUIN, Match: state.ICQDirectoryIs, Value: "100219"},
		}}, v5MaxSearchResults+1).Return([]uint32{testV5Olena}, nil).Once()
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(v5TestUser(), nil)
		e.service.EXPECT().IsOnlineFor(mock.Anything, testV5Petro, testV5Olena).Return(true)
		e.request(petro, ICQLegacyCmdMetaUser, "1e 05 7b 87 01 00", reply(0, "9a010a"+block+"01"+"00000000"))
	})
	t.Run("nothing entered", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		e.request(petro, ICQLegacyCmdMetaUser, "29 05 01 00 00", reply(0, "9a0132"))
	})
	t.Run("white pages", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		number := func(field state.ICQDirectoryField, match state.ICQDirectoryMatch, value string) state.ICQDirectoryCriterion {
			return state.ICQDirectoryCriterion{Field: field, Match: match, Value: value}
		}
		text := func(field state.ICQDirectoryField, value string) state.ICQDirectoryCriterion {
			return state.ICQDirectoryCriterion{Field: field, Match: pattern, Value: value}
		}
		e.service.EXPECT().SearchDirectory(mock.Anything, [][]state.ICQDirectoryCriterion{{
			text(state.ICQDirectoryFirstName, "Ffirst"), text(state.ICQDirectoryLastName, "Llast"),
			text(state.ICQDirectoryNickname, "Nnick"), text(state.ICQDirectoryEmail, "mail@example.com"),
			number(state.ICQDirectoryAge, state.ICQDirectoryAtLeast, "18"),
			number(state.ICQDirectoryAge, state.ICQDirectoryAtMost, "22"),
			number(state.ICQDirectoryGender, state.ICQDirectoryIs, "1"),
			number(state.ICQDirectoryLanguage, state.ICQDirectoryIs, "58"),
			text(state.ICQDirectoryCity, "Ccity"), text(state.ICQDirectoryState, "ST"),
			number(state.ICQDirectoryCountry, state.ICQDirectoryIs, "355"),
			text(state.ICQDirectoryCompany, "Company"), text(state.ICQDirectoryDepartment, "Dept"),
			text(state.ICQDirectoryPosition, "Posit"),
			number(state.ICQDirectoryOccupation, state.ICQDirectoryIs, "2"),
			{Field: state.ICQDirectoryPastAffiliation, Category: 300, Value: "Navy"},
			{Field: state.ICQDirectoryInterest, Category: 100},
			{Field: state.ICQDirectoryAffiliation, Category: 201, Value: "RedCross"},
		}}, v5OnlineSearchLimit).Return([]uint32{testV5Olena, 100210}, nil).Once()
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(v5TestUser(), nil)
		e.service.EXPECT().IsOnlineFor(mock.Anything, testV5Petro, testV5Olena).Return(true)
		e.service.EXPECT().IsOnlineFor(mock.Anything, testV5Petro, uint32(100210)).Return(false)
		e.request(petro, ICQLegacyCmdMetaUser, "330507004666697273740006004c6c6173740006004e6e69636b0011006d61696c406578616d706c652e636f6d0012001600"+
			"013a0600436369747900030053540063010800436f6d70616e7900050044657074000600506f73697400022c0105004e6176"+
			"79006400010000c900090052656443726f737300000001000001",
			reply(0, "ae010a"+"3500"+block+"0100"+"00000000"))
	})
}
