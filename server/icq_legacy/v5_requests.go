package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

// Results of a numbered request.
const (
	v5ResultOK   uint8 = 0x0A
	v5ResultFail uint8 = 0x32
)

// Request numbers inside command 0x064A, as the 99b client sends them.
const (
	v5ReqSetHome         uint16 = 0x03E9
	v5ReqSetWork         uint16 = 0x03F3
	v5ReqSetMore         uint16 = 0x03FD
	v5ReqSetAbout        uint16 = 0x0406
	v5ReqSetInterests    uint16 = 0x0410
	v5ReqSetAffiliations uint16 = 0x041A
	v5ReqSetPermissions  uint16 = 0x0424
	v5ReqSetPassword     uint16 = 0x042E
	v5ReqSetHomepage     uint16 = 0x0442
	v5ReqUserInfo        uint16 = 0x04B1
	v5ReqShortInfo       uint16 = 0x04BA
	v5ReqUnregister      uint16 = 0x04C4
	v5ReqOwnInfo         uint16 = 0x04CF
	v5ReqSearchName      uint16 = 0x0515
	v5ReqSearchUIN       uint16 = 0x051F
	v5ReqSearchEmail     uint16 = 0x0529
	v5ReqWhitePages      uint16 = 0x0533
	v5ReqSearchNameAny   uint16 = 0x053D // with * for any characters
	v5ReqSearchEmailAny  uint16 = 0x0547 // with * for any characters
	v5ReqWhitePagesAny   uint16 = 0x0551 // with * for any characters
	v5ReqListUpdate      uint16 = 0x05DC
	v5ReqAddMeAtSignup   uint16 = 0x0640
	v5ReqWatchSignup     uint16 = 0x064A
	v5ReqUsageStatistics uint16 = 0x06B8
	v5ReqWebSearchUsed   uint16 = 0x06C2
	v5ReqInvitation      uint16 = 0x073A
	v5ReqMailAddresses   uint16 = 0x0744
	v5ReqRandomFind      uint16 = 0x074E // 2000a Alpha
	v5ReqRandomSet       uint16 = 0x0758 // 2000a Alpha
	v5ReqListDetails     uint16 = 0x079E
	v5ReqListSearch      uint16 = 0x07BC
	v5ReqListByNumber    uint16 = 0x07BE
	v5ReqListSearchAny   uint16 = 0x07C0
	v5ReqServiceMessages uint16 = 0x07D0
	v5ReqServiceOpened   uint16 = 0x07E4
	v5ReqServiceAdded    uint16 = 0x07F8
	v5ReqServiceDeleted  uint16 = 0x0802
	v5ReqOtherProgram    uint16 = 0x1388
	v5ReqPluginStatus    uint16 = 0x0654 // 2000a Alpha
)

// Reply numbers inside command 0x03DE.
const (
	v5ReplyHome         uint16 = 0x00C8
	v5ReplyWork         uint16 = 0x00D2
	v5ReplyMore         uint16 = 0x00DC
	v5ReplyAbout        uint16 = 0x00E6
	v5ReplyInterests    uint16 = 0x00F0
	v5ReplyAffiliations uint16 = 0x00FA
	v5ReplyShortInfo    uint16 = 0x0104
	v5ReplyHomepage     uint16 = 0x010E
	v5ReplyFound        uint16 = 0x0190
	v5ReplyLastFound    uint16 = 0x019A
	v5ReplyWhiteFound   uint16 = 0x01A4
	v5ReplyWhiteLast    uint16 = 0x01AE
	v5ReplyRandomFound  uint16 = 0x0366
)

// v5StoreReplies are the replies to the requests that store something.
var v5StoreReplies = map[uint16]uint16{
	v5ReqSetHome: 0x0064, v5ReqSetWork: 0x006E, v5ReqSetMore: 0x0078, v5ReqSetAbout: 0x0082,
	v5ReqSetInterests: 0x008C, v5ReqSetAffiliations: 0x0096, v5ReqSetPermissions: 0x00A0,
	v5ReqSetPassword: 0x00AA, v5ReqUnregister: 0x00B4, v5ReqSetHomepage: 0x00BE,
	v5ReqAddMeAtSignup: 0x0258, v5ReqWatchSignup: 0x0262, v5ReqInvitation: 0x0352,
}

// v5RefusedReplies are the replies to the requests for services that this server
// does not offer. They are always refused.
var v5RefusedReplies = map[uint16]uint16{
	v5ReqPluginStatus:  0x026C,
	v5ReqMailAddresses: 0x035C, v5ReqOtherProgram: 0x1392,
}

// v5Numbers99a are the request numbers of the 99a client that differ from those
// of the 99b client.
var v5Numbers99a = map[uint16]uint16{
	0x03E8: v5ReqSetHome, 0x03F2: v5ReqSetWork, 0x03FC: v5ReqSetMore, 0x04B0: v5ReqUserInfo, 0x04CE: v5ReqOwnInfo,
	0x0514: v5ReqSearchName, 0x051E: v5ReqSearchUIN, 0x0528: v5ReqSearchEmail, 0x0532: v5ReqWhitePages,
	0x053C: v5ReqSearchNameAny, 0x0546: v5ReqSearchEmailAny, 0x0550: v5ReqWhitePagesAny,
}

// Lengths of the input fields for user info in the 99a and 99b clients.
const (
	v5MaxName       = 20
	v5MaxEmail      = 60
	v5MaxState      = 3
	v5MaxZIP        = 5
	v5MaxField      = 30 // phone numbers, streets, cities and the company
	v5MaxPosition   = 40 // position and department
	v5MaxHomepage   = 100
	v5MaxWorkPage   = 80
	v5MaxAbout      = 470
	v5MaxKeywords   = 100
	v5MaxHomeDetail = 400
)

const (
	// v5NoChoice8 and v5NoChoice16 are the values of a list without a selection.
	v5NoChoice8  uint8  = 0xFF
	v5NoChoice16 uint16 = 0xFFFF
	// v5OnlineSearchLimit is the number of matches that a search for online users
	// checks.
	v5OnlineSearchLimit = 1000
)

// Online status of a user in search results and user info.
const (
	v5ShownOffline uint8 = 0
	v5ShownOnline  uint8 = 1
	v5ShownHidden  uint8 = 2 // the user does not publish the online presence
)

// v5Request is one numbered request.
type v5Request struct {
	id      uint16 // request id of the packet
	number  uint16 // as the 99b client sends it
	body    *bodyReader
	is99a   bool
	charset encoding.Encoding
}

// text reads a string in the code page of the client.
func (r *v5Request) text() string {
	return v5Text(r.body, r.charset)
}

// v5Page builds the data of a reply in the layout of the client.
type v5Page struct {
	data    []byte
	is99a   bool
	charset encoding.Encoding
}

// text adds a string of at most maxLen bytes in the code page of the client.
func (p *v5Page) text(value string, maxLen int) {
	p.data = appendString(p.data, cutText(encodeLegacyText(p.charset, value), maxLen))
}

func (p *v5Page) uint8(values ...uint8) {
	p.data = append(p.data, values...)
}

func (p *v5Page) uint16(value uint16) {
	p.data = binary.LittleEndian.AppendUint16(p.data, value)
}

func (p *v5Page) uint32(value uint32) {
	p.data = binary.LittleEndian.AppendUint32(p.data, value)
}

// zip adds a zip code, which is a number for the 99a client.
func (p *v5Page) zip(code string, notEntered uint32) {
	if !p.is99a {
		p.text(code, v5MaxZIP)
		return
	}
	number := zipNumber(code)
	if number == zipNotEntered {
		number = notEntered
	}
	p.uint32(number)
}

// v5Category is a category with its text.
type v5Category struct {
	code uint16
	text string
}

// categories adds a list of categories. Without any the list is empty.
func (p *v5Page) categories(list ...v5Category) {
	used := false
	for _, c := range list {
		used = used || c.code != 0
	}
	if !used {
		p.uint8(0)
		return
	}
	p.uint8(uint8(len(list)))
	for _, c := range list {
		p.uint16(c.code)
		p.text(c.text, v5MaxKeywords)
	}
}

// handleRequest processes a numbered request (0x064A).
func (h *V5Handler) handleRequest(session *LegacySession, pkt *v5Packet) error {
	req := &v5Request{
		id: pkt.RequestID, body: &bodyReader{data: pkt.Data},
		is99a: session.v5Client().family == v5Family99a, charset: h.charsetOf(session),
	}
	req.number = req.body.uint16()
	if req.is99a {
		if number, ok := v5Numbers99a[req.number]; ok {
			req.number = number
		}
	}

	switch req.number {
	case v5ReqUserInfo, v5ReqOwnInfo:
		return h.handleUserInfo(session, req)
	case v5ReqShortInfo:
		return h.handleShortInfo(session, req)
	case v5ReqSearchUIN, v5ReqSearchName, v5ReqSearchNameAny, v5ReqSearchEmail, v5ReqSearchEmailAny:
		return h.handleSearch(session, req, v5ReplyFound, v5ReplyLastFound)
	case v5ReqWhitePages, v5ReqWhitePagesAny:
		return h.handleSearch(session, req, v5ReplyWhiteFound, v5ReplyWhiteLast)
	case v5ReqListDetails:
		return h.handleListDetails(session, req)
	case v5ReqListSearch, v5ReqListSearchAny, v5ReqListByNumber:
		return h.handleListSearch(session, req)
	case v5ReqUsageStatistics:
		// The 99a client also reports for users who refused to take part in the
		// survey. Later clients have no such question.
		if !req.is99a || session.survey() != 0 {
			h.saveUsageReport(session, req.body.data)
		}
		return nil
	case v5ReqRandomSet:
		// the login data of the client follow, which the session has already
		if group := req.body.uint16(); !req.body.failed {
			session.setRandomChat(randomChat{available: group != 0, group: uint32(group)})
		}
		return nil
	case v5ReqRandomFind:
		return h.handleRandomRequest(session, req)
	case v5ReqWebSearchUsed, v5ReqServiceMessages,
		v5ReqServiceOpened, v5ReqServiceAdded, v5ReqServiceDeleted:
		return nil
	}
	if req.number == v5ReqListUpdate {
		return h.handleListUpdate(session, req)
	}
	if number, ok := v5StoreReplies[req.number]; ok {
		return h.handleStore(session, req, number)
	}
	if number, ok := v5RefusedReplies[req.number]; ok {
		return h.sendReply(session, req, number, v5ResultFail, nil)
	}
	return h.sendUnknownRequest(session, pkt)
}

// sendReply answers a numbered request (0x03DE).
func (h *V5Handler) sendReply(session *LegacySession, req *v5Request, number uint16, result uint8, data []byte) error {
	body := append(binary.LittleEndian.AppendUint16(nil, number), result)
	return h.reply(session, req.id, ICQLegacySrvMetaUser, append(body, data...))
}

// handleRandomRequest answers a search of the 2000a client for a random chat
// partner.
func (h *V5Handler) handleRandomRequest(session *LegacySession, req *v5Request) error {
	group := req.body.uint16()
	if !req.body.failed {
		if partner := h.randomPartner(session, uint32(group)); partner != nil {
			return h.sendReply(session, req, v5ReplyRandomFound, v5ResultOK, v5RandomData(partner.UIN, group,
				h.peerAddress(partner.UIN), h.peerKey(session.UIN, partner.UIN)))
		}
	}
	return h.sendReply(session, req, v5ReplyRandomFound, v5ResultFail, nil)
}

// handleStore carries out a request that stores something and sends its result.
func (h *V5Handler) handleStore(session *LegacySession, req *v5Request, number uint16) error {
	var closed uint32
	err := func() (err error) {
		switch req.number {
		case v5ReqSetPassword:
			return h.changePassword(session, req.body)
		case v5ReqUnregister:
			closed, err = h.unregister(session, req.body)
			return err
		case v5ReqSetPermissions:
			authRequired, webAware := req.body.uint8() == 0, req.body.uint8() != 0
			if req.body.failed {
				return errMalformedRequest
			}
			return h.storePermissions(session.UIN, authRequired, webAware)
		case v5ReqInvitation:
			// The server sends no email. The wizard of the client stops after a
			// refusal and never adds the person to its list.
			h.logger.Info("invitation by email is not sent", "uin", session.UIN)
			return nil
		case v5ReqAddMeAtSignup, v5ReqWatchSignup:
			return h.watchSignup(session, req.body, req.number == v5ReqAddMeAtSignup)
		}
		return h.storePage(session, req)
	}()
	if err != nil {
		h.logger.Info("V5 request refused", "uin", session.UIN, "request", req.number, "err", err)
		return h.sendReply(session, req, number, v5ResultFail, nil)
	}
	if err := h.sendReply(session, req, number, v5ResultOK, nil); err != nil {
		return err
	}
	if closed != 0 {
		h.endSessionOf(closed)
	}
	return nil
}

// storePage stores one page of the user's own details.
func (h *V5Handler) storePage(session *LegacySession, req *v5Request) error {
	ctx := context.Background()
	user, err := h.service.GetFullUserInfo(ctx, session.UIN, session.UIN)
	if err != nil {
		return err
	}
	if user == nil {
		return state.ErrNoUser
	}

	var store func() error
	switch req.number {
	case v5ReqSetHome:
		basic := req.homePage(user.ICQInfo.Basic)
		store = func() error {
			return errors.Join(
				h.service.UpdateOtherEmails(ctx, session.UIN, basic.SecondEmail, basic.OldEmail),
				h.service.UpdateBasicInfo(ctx, session.UIN, basic),
			)
		}
	case v5ReqSetWork:
		work := req.workPage(user.ICQInfo.Work)
		store = func() error { return h.service.UpdateWorkInfo(ctx, session.UIN, work) }
	case v5ReqSetMore:
		more := req.morePage(user)
		store = func() error { return h.service.UpdateMoreInfo(ctx, session.UIN, more) }
	case v5ReqSetAbout:
		about := req.text()
		store = func() error { return h.service.SetNotes(ctx, session.UIN, about) }
	case v5ReqSetInterests:
		interests := req.interestsPage()
		store = func() error { return h.service.SetInterests(ctx, session.UIN, interests) }
	case v5ReqSetAffiliations:
		affiliations := req.affiliationsPage()
		store = func() error { return h.service.SetAffiliations(ctx, session.UIN, affiliations) }
	case v5ReqSetHomepage:
		homepage := req.homepagePage()
		store = func() error { return h.service.SetHomepageCategory(ctx, session.UIN, homepage) }
	default:
		return errors.New("unknown page")
	}
	if req.body.failed {
		return errMalformedRequest
	}
	if err := store(); err != nil {
		return err
	}
	session.setV5InfoTime(time.Now())
	return nil
}

// zip reads a zip code, which is a number from the 99a client. The number 0
// means that a work address has no zip code.
func (r *v5Request) zip(stored string) string {
	if !r.is99a {
		return r.text()
	}
	number := r.body.uint32()
	if number == 0 {
		return ""
	}
	return changedZIP(stored, number)
}

// country reads a country code. It returns 0 when the user has not entered one.
func (r *v5Request) country() uint16 {
	if country := r.body.uint16(); country != v5NoChoice16 {
		return country
	}
	return 0
}

// homePage reads the names and the home address.
func (r *v5Request) homePage(basic state.ICQBasicInfo) state.ICQBasicInfo {
	basic.Nickname, basic.FirstName, basic.LastName, basic.EmailAddress = r.text(), r.text(), r.text(), r.text()
	basic.SecondEmail, basic.OldEmail = r.text(), r.text()
	basic.City, basic.State, basic.Phone, basic.Fax = r.text(), r.text(), r.text(), r.text()
	basic.Address, basic.CellPhone = r.text(), r.text()
	basic.ZIPCode = r.zip(basic.ZIPCode)
	basic.CountryCode, basic.GMTOffset = r.country(), r.body.uint8()
	basic.PublishEmail = r.body.uint8() == 0
	return basic
}

// workPage reads the details of the user's work.
func (r *v5Request) workPage(work state.ICQWorkInfo) state.ICQWorkInfo {
	work.City, work.State, work.Phone, work.Fax, work.Address = r.text(), r.text(), r.text(), r.text(), r.text()
	work.ZIPCode = r.zip(work.ZIPCode)
	work.CountryCode = r.country()
	work.Company, work.Department, work.Position = r.text(), r.text(), r.text()
	work.OccupationCode = r.body.uint16()
	work.WebPage = r.text()
	return work
}

// morePage reads the age, the gender, the homepage, the date of birth and the
// languages. An age without a date of birth is stored as a year of birth.
func (r *v5Request) morePage(user *state.User) state.ICQMoreInfo {
	more := user.ICQInfo.More
	age := r.body.uint16()
	if gender := r.body.uint8(); gender <= ICQLegacyGenderMale {
		more.Gender = uint16(gender)
	}
	more.HomePageAddr = r.text()
	var year uint16
	if r.is99a {
		if short := r.body.uint8(); short != 0 {
			year = 1900 + uint16(short)
		}
	} else {
		year = r.body.uint16()
	}
	month, day := r.body.uint8(), r.body.uint8()
	now := time.Now().UTC()
	switch {
	case year != 0:
		more.BirthYear, more.BirthMonth, more.BirthDay = year, month, day
	case age == 0 || age == v5NoChoice16 || int(age) >= now.Year():
		more.BirthYear, more.BirthMonth, more.BirthDay = 0, 0, 0
	case age != user.Age(time.Now):
		more.BirthYear, more.BirthMonth, more.BirthDay = uint16(now.Year())-age, 0, 0
	}
	for _, language := range []*uint8{&more.Lang1, &more.Lang2, &more.Lang3} {
		if *language = r.body.uint8(); *language == v5NoChoice8 {
			*language = 0
		}
	}
	return more
}

// categories reads a list of categories and returns the first count of them.
// Texts without a category are dropped.
func (r *v5Request) categories(count int) (list []v5Category, used uint8) {
	list = make([]v5Category, count)
	for i := range int(r.body.uint8()) {
		category := v5Category{code: r.body.uint16(), text: r.text()}
		if i < count && category.code != 0 && category.code != v5NoChoice16 {
			list[used] = category
			used++
		}
	}
	return list, used
}

// interestsPage reads the interests of the user.
func (r *v5Request) interestsPage() state.ICQInterests {
	list, used := r.categories(4)
	return state.ICQInterests{
		Count: used,
		Code1: list[0].code, Keyword1: list[0].text,
		Code2: list[1].code, Keyword2: list[1].text,
		Code3: list[2].code, Keyword3: list[2].text,
		Code4: list[3].code, Keyword4: list[3].text,
	}
}

// affiliationsPage reads the past and the current affiliations of the user.
func (r *v5Request) affiliationsPage() state.ICQAffiliations {
	past, pastUsed := r.categories(3)
	current, currentUsed := r.categories(3)
	return state.ICQAffiliations{
		PastCount: pastUsed,
		PastCode1: past[0].code, PastKeyword1: past[0].text,
		PastCode2: past[1].code, PastKeyword2: past[1].text,
		PastCode3: past[2].code, PastKeyword3: past[2].text,
		CurrentCount: currentUsed,
		CurrentCode1: current[0].code, CurrentKeyword1: current[0].text,
		CurrentCode2: current[1].code, CurrentKeyword2: current[1].text,
		CurrentCode3: current[2].code, CurrentKeyword3: current[2].text,
	}
}

// homepagePage reads the category and the description of the user's homepage. The
// category follows also when the count says that there is none.
func (r *v5Request) homepagePage() state.ICQHomepageCategory {
	enabled := r.body.uint8() != 0
	homepage := state.ICQHomepageCategory{Index: r.body.uint16(), Description: r.text()}
	if !enabled || homepage.Index == 0 {
		return state.ICQHomepageCategory{}
	}
	homepage.Enabled = true
	return homepage
}

// requestedUser returns the user whose UIN is the next field of a request, or nil when
// there is no such user.
func (h *V5Handler) requestedUser(session *LegacySession, req *v5Request) *state.User {
	uin := req.body.uint32()
	if req.body.failed {
		return nil
	}
	return h.fullUser(session, uin)
}

// fullUser returns a user as the user of the session may see it, or nil when
// there is no such user.
func (h *V5Handler) fullUser(session *LegacySession, uin uint32) *state.User {
	user, err := h.service.GetFullUserInfo(context.Background(), session.UIN, uin)
	if err != nil {
		if !errors.Is(err, state.ErrNoUser) {
			h.logger.Error("failed to get user info", "uin", uin, "err", err)
		}
		return nil
	}
	return user
}

// shownStatus returns the online status of a user for search results and user
// info.
func (h *V5Handler) shownStatus(session *LegacySession, user *state.User) uint8 {
	switch {
	case !user.ICQInfo.Permissions.WebAware:
		return v5ShownHidden
	case h.service.IsOnlineFor(context.Background(), session.UIN, user.IdentScreenName.UIN()):
		return v5ShownOnline
	}
	return v5ShownOffline
}

// handleUserInfo sends all details of a user in seven replies. The client takes
// them in this order. A failure is reported by the last one.
func (h *V5Handler) handleUserInfo(session *LegacySession, req *v5Request) error {
	user := h.requestedUser(session, req)
	if user == nil {
		return h.sendReply(session, req, v5ReplyAffiliations, v5ResultFail, nil)
	}
	info := user.ICQInfo
	pages := []struct {
		number uint16
		fill   func(page *v5Page)
	}{
		{v5ReplyHome, func(page *v5Page) { h.fillHomePage(page, session, user, req.number == v5ReqOwnInfo) }},
		{v5ReplyMore, func(page *v5Page) { page.fillMore(user) }},
		{v5ReplyHomepage, func(page *v5Page) {
			if !info.HomepageCategory.Enabled {
				page.uint8(0)
				return
			}
			page.uint8(1)
			page.uint16(info.HomepageCategory.Index)
			page.text(info.HomepageCategory.Description, v5MaxHomeDetail)
		}},
		{v5ReplyWork, func(page *v5Page) { page.fillWork(info.Work) }},
		{v5ReplyAbout, func(page *v5Page) { page.text(info.Notes.Notes, v5MaxAbout) }},
		{v5ReplyInterests, func(page *v5Page) {
			i := info.Interests
			page.categories(v5Category{i.Code1, i.Keyword1}, v5Category{i.Code2, i.Keyword2},
				v5Category{i.Code3, i.Keyword3}, v5Category{i.Code4, i.Keyword4})
		}},
		{v5ReplyAffiliations, func(page *v5Page) {
			a := info.Affiliations
			page.categories(v5Category{a.PastCode1, a.PastKeyword1}, v5Category{a.PastCode2, a.PastKeyword2},
				v5Category{a.PastCode3, a.PastKeyword3})
			page.categories(v5Category{a.CurrentCode1, a.CurrentKeyword1}, v5Category{a.CurrentCode2, a.CurrentKeyword2},
				v5Category{a.CurrentCode3, a.CurrentKeyword3})
		}},
	}
	for _, p := range pages {
		page := &v5Page{is99a: req.is99a, charset: req.charset}
		p.fill(page)
		if err := h.sendReply(session, req, p.number, v5ResultOK, page.data); err != nil {
			return err
		}
	}
	return nil
}

// fillHomePage adds the names, the home address and the privacy settings of a
// user. The own details have other settings at the end than those of other users.
func (h *V5Handler) fillHomePage(page *v5Page, session *LegacySession, user *state.User, own bool) {
	basic, permissions := user.ICQInfo.Basic, user.ICQInfo.Permissions
	for _, name := range []string{basic.Nickname, basic.FirstName, basic.LastName} {
		page.text(name, v5MaxName)
	}
	page.text(basic.EmailAddress, v5MaxEmail)
	page.text(basic.SecondEmail, v5MaxEmail)
	page.text(basic.OldEmail, v5MaxEmail)
	page.text(basic.City, v5MaxField)
	page.text(basic.State, v5MaxState)
	for _, field := range []string{basic.Phone, basic.Fax, basic.Address, basic.CellPhone} {
		page.text(field, v5MaxField)
	}
	page.zip(basic.ZIPCode, zipNotEntered)
	country := basic.CountryCode
	if country == 0 {
		country = v5NoChoice16
	}
	page.uint16(country)
	page.uint8(basic.GMTOffset, v5AuthByte(permissions.AuthRequired))
	if own {
		page.uint8(v5Bool(permissions.WebAware), v5Bool(!basic.PublishEmail))
	} else {
		page.uint8(h.shownStatus(session, user))
	}
	if !page.is99a {
		page.uint8(0) // an ordinary user, not a service
	}
}

// fillWork adds the details of a user's work.
func (p *v5Page) fillWork(work state.ICQWorkInfo) {
	p.text(work.City, v5MaxField)
	p.text(work.State, v5MaxState)
	for _, field := range []string{work.Phone, work.Fax, work.Address} {
		p.text(field, v5MaxField)
	}
	p.zip(work.ZIPCode, 0)
	country := work.CountryCode
	if country == 0 {
		country = v5NoChoice16
	}
	p.uint16(country)
	p.text(work.Company, v5MaxField)
	p.text(work.Department, v5MaxPosition)
	p.text(work.Position, v5MaxPosition)
	p.uint16(work.OccupationCode)
	p.text(work.WebPage, v5MaxWorkPage)
}

// fillMore adds the age, the gender, the homepage, the date of birth and the
// languages of a user. The 99a client gets the year of birth less 1900.
func (p *v5Page) fillMore(user *state.User) {
	more := user.ICQInfo.More
	p.uint16(user.Age(time.Now))
	p.uint8(uint8(more.Gender))
	p.text(more.HomePageAddr, v5MaxHomepage)
	if p.is99a {
		var year uint8
		if more.BirthYear > 1900 && more.BirthYear <= 1900+0xFF {
			year = uint8(more.BirthYear - 1900)
		}
		p.uint8(year)
	} else {
		p.uint16(more.BirthYear)
	}
	p.uint8(more.BirthMonth, more.BirthDay, more.Lang1, more.Lang2, more.Lang3)
}

// fillShort adds the names, the email address and the authorization byte.
func (p *v5Page) fillShort(user *state.User) {
	basic := user.ICQInfo.Basic
	for _, name := range []string{basic.Nickname, basic.FirstName, basic.LastName} {
		p.text(name, v5MaxName)
	}
	p.text(basic.EmailAddress, v5MaxEmail)
	p.uint8(v5AuthByte(user.ICQInfo.Permissions.AuthRequired))
}

// handleShortInfo sends the short info of a user.
func (h *V5Handler) handleShortInfo(session *LegacySession, req *v5Request) error {
	user := h.requestedUser(session, req)
	if user == nil {
		return h.sendReply(session, req, v5ReplyShortInfo, v5ResultFail, nil)
	}
	page := &v5Page{is99a: req.is99a, charset: req.charset}
	page.fillShort(user)
	if !req.is99a {
		page.uint8(h.shownStatus(session, user), 0) // 0 = an ordinary user, not a service
	}
	return h.sendReply(session, req, v5ReplyShortInfo, v5ResultOK, page.data)
}

// handleSearch sends the users that match a search. The last reply has the
// number of matches that were not sent, or a failure when nobody was found.
func (h *V5Handler) handleSearch(session *LegacySession, req *v5Request, found, last uint16) error {
	criteria, onlineOnly := req.searchCriteria()
	limit := v5MaxSearchResults + 1
	if onlineOnly {
		limit = v5OnlineSearchLimit
	}
	var uins []uint32
	if req.body.failed {
		h.logger.Debug("malformed V5 search", "uin", session.UIN, "request", req.number)
	} else if len(criteria) > 0 {
		var err error
		uins, err = h.service.SearchDirectory(context.Background(), [][]state.ICQDirectoryCriterion{criteria}, limit)
		if err != nil {
			h.logger.Debug("V5 search failed", "uin", session.UIN, "err", err)
		}
	}

	var results [][]byte
	var more uint32
	for _, uin := range uins {
		if onlineOnly && !h.service.IsOnlineFor(context.Background(), session.UIN, uin) {
			continue
		}
		user := h.fullUser(session, uin)
		if user == nil || (onlineOnly && !user.ICQInfo.Permissions.WebAware) {
			continue
		}
		if len(results) == v5MaxSearchResults {
			more++
			continue
		}
		page := &v5Page{is99a: req.is99a, charset: req.charset}
		page.uint32(uin)
		page.fillShort(user)
		page.uint8(h.shownStatus(session, user))
		if !req.is99a {
			page.uint8(0) // an ordinary user, not a service
			page.data = append(binary.LittleEndian.AppendUint16(nil, uint16(len(page.data))), page.data...)
		}
		results = append(results, page.data)
	}
	return h.sendResults(session, req, found, last, results, more)
}

// sendResults sends the results of a search. The last reply has the number of
// matches that were not sent, or a failure when there are no results.
func (h *V5Handler) sendResults(session *LegacySession, req *v5Request, found, last uint16, results [][]byte, more uint32) error {
	if len(results) == 0 {
		return h.sendReply(session, req, last, v5ResultFail, nil)
	}
	for _, result := range results[:len(results)-1] {
		if err := h.sendReply(session, req, found, v5ResultOK, result); err != nil {
			return err
		}
	}
	return h.sendReply(session, req, last, v5ResultOK,
		binary.LittleEndian.AppendUint32(results[len(results)-1], more))
}

// v5Criteria collects the fields of a search that the user has filled in.
type v5Criteria []state.ICQDirectoryCriterion

// text adds a text, in which * stands for any characters.
func (c *v5Criteria) text(field state.ICQDirectoryField, value string) {
	if value != "" {
		*c = append(*c, state.ICQDirectoryCriterion{Field: field, Match: state.ICQDirectoryPattern, Value: value})
	}
}

// number adds a number unless it is 0 or the value for no choice.
func (c *v5Criteria) number(field state.ICQDirectoryField, match state.ICQDirectoryMatch, value, noChoice uint16) {
	if value != 0 && value != noChoice {
		*c = append(*c, state.ICQDirectoryCriterion{Field: field, Match: match, Value: strconv.Itoa(int(value))})
	}
}

// category adds a category with keywords.
func (c *v5Criteria) category(field state.ICQDirectoryField, code uint16, keywords string) {
	if code == v5NoChoice16 {
		code = 0
	}
	if code != 0 || keywords != "" {
		*c = append(*c, state.ICQDirectoryCriterion{Field: field, Category: code, Value: keywords})
	}
}

// searchCriteria reads the fields of a search. The second result is true for a
// search that leaves out users who are offline.
func (r *v5Request) searchCriteria() (criteria v5Criteria, onlineOnly bool) {
	switch r.number {
	case v5ReqSearchUIN:
		criteria = append(criteria, state.ICQDirectoryCriterion{
			Field: state.ICQDirectoryUIN, Match: state.ICQDirectoryIs,
			Value: strconv.FormatUint(uint64(r.body.uint32()), 10),
		})
		return criteria, false
	case v5ReqSearchEmail, v5ReqSearchEmailAny:
		criteria.text(state.ICQDirectoryEmail, r.text())
		return criteria, false
	}

	criteria.text(state.ICQDirectoryFirstName, r.text())
	criteria.text(state.ICQDirectoryLastName, r.text())
	criteria.text(state.ICQDirectoryNickname, r.text())
	if r.number == v5ReqSearchName || r.number == v5ReqSearchNameAny {
		return criteria, false
	}

	criteria.text(state.ICQDirectoryEmail, r.text())
	criteria.number(state.ICQDirectoryAge, state.ICQDirectoryAtLeast, r.body.uint16(), v5NoChoice16)
	criteria.number(state.ICQDirectoryAge, state.ICQDirectoryAtMost, r.body.uint16(), v5NoChoice16)
	criteria.number(state.ICQDirectoryGender, state.ICQDirectoryIs, uint16(r.body.uint8()), uint16(v5NoChoice8))
	criteria.number(state.ICQDirectoryLanguage, state.ICQDirectoryIs, uint16(r.body.uint8()), uint16(v5NoChoice8))
	criteria.text(state.ICQDirectoryCity, r.text())
	criteria.text(state.ICQDirectoryState, r.text())
	criteria.number(state.ICQDirectoryCountry, state.ICQDirectoryIs, r.body.uint16(), v5NoChoice16)
	criteria.text(state.ICQDirectoryCompany, r.text())
	criteria.text(state.ICQDirectoryDepartment, r.text())
	criteria.text(state.ICQDirectoryPosition, r.text())
	criteria.number(state.ICQDirectoryOccupation, state.ICQDirectoryIs, uint16(r.body.uint8()), uint16(v5NoChoice8))
	fields := []state.ICQDirectoryField{
		state.ICQDirectoryPastAffiliation, state.ICQDirectoryInterest, state.ICQDirectoryAffiliation,
	}
	if !r.is99a {
		fields = append(fields, state.ICQDirectoryHomepage)
	}
	for _, field := range fields {
		criteria.category(field, r.body.uint16(), r.text())
	}
	return criteria, r.body.uint8() != 0
}
