package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/text/encoding"
)

// v5MaxSearchResults is the number of users that one search returns.
const v5MaxSearchResults = 50

// v5ProfileLimits are the lengths of the input fields for user info in the 98a
// client.
var v5ProfileLimits = profileLimits{
	nickname: 20, name: 20, email: 60, city: 50, state: 3, phone: 20, homepage: 100, about: 255,
}

// command98a returns the handler of a command of the clients without numbered
// requests (98a, Palm OS and Macintosh), or nil for a command that needs only an
// acknowledgment.
func (h *V5Handler) command98a(command uint16) func(*LegacySession, *v5Packet) error {
	switch command {
	case ICQLegacyCmdSearchUIN:
		return h.handleSearchUIN
	case ICQLegacyCmdSearchUser:
		return h.handleSearchUser
	case ICQLegacyCmdInfoReq:
		return h.handleInfoReq
	case ICQLegacyCmdExtInfoReq:
		return h.handleExtInfoReq
	case ICQLegacyCmdUpdateBasic:
		return h.handleRegisterBasic
	case ICQLegacyCmdSetBasicInfo:
		return h.handleSetBasic
	case ICQLegacyCmdUpdateDetail:
		return h.handleUpdateDetail
	case ICQLegacyCmdSetAuth:
		return h.handleSetAuth
	case ICQLegacyCmdSetPassword:
		return h.handleSetPassword
	case ICQLegacyCmdUnregister:
		return h.handleUnregister
	case ICQLegacyCmdGetServers, ICQLegacyCmdGetPrograms, ICQLegacyCmdGetTips, ICQLegacyCmdGetChatGroups:
		return h.handleCatalogReq
	case ICQLegacyCmdGetAnnounce:
		return h.handleAnnouncementsReq
	case ICQLegacyCmdUsageReport:
		return h.handleUsageReport
	case ICQLegacyCmdWatchSignup, ICQLegacyCmdAddMeAtSignup:
		return h.handleSignupWatchReq
	}
	return nil
}

// result answers a request with one of two commands and an empty body, and logs
// the error of a failed request.
func (h *V5Handler) result(session *LegacySession, pkt *v5Packet, err error, done, failed uint16) error {
	if err != nil {
		h.logger.Error("V5 request failed", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command), "err", err)
		return h.reply(session, pkt.RequestID, failed, nil)
	}
	return h.reply(session, pkt.RequestID, done, nil)
}

// v5Text reads a string in a code page.
func v5Text(r *bodyReader, charset encoding.Encoding) string {
	return decodeLegacyText(charset, r.string())
}

// v5NamesBody returns the names, the email address and the authorization byte.
func v5NamesBody(body []byte, info *LegacyUserInfo) []byte {
	for _, s := range []string{info.Nickname, info.FirstName, info.LastName, info.Email} {
		body = appendString(body, s)
	}
	return append(body, v5AuthByte(info.AuthRequired))
}

// handleSearchUIN searches for a user by UIN (0x041A).
func (h *V5Handler) handleSearchUIN(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return h.sendSearchResults(session, pkt.RequestID, nil)
	}
	return h.sendSearchResults(session, pkt.RequestID, []uint32{target})
}

// handleSearchUser searches for users by name or email address (0x0424).
func (h *V5Handler) handleSearchUser(session *LegacySession, pkt *v5Packet) error {
	r, charset := bodyReader{data: pkt.Data}, h.charsetOf(session)
	nick, first, last, email := v5Text(&r, charset), v5Text(&r, charset), v5Text(&r, charset), v5Text(&r, charset)
	if r.failed {
		h.malformed(session, pkt)
		return h.sendSearchResults(session, pkt.RequestID, nil)
	}
	results, err := h.service.SearchByName(context.Background(), session.UIN, nick, first, last, email)
	if err != nil {
		h.logger.Debug("V5 search failed", "uin", session.UIN, "err", err)
	}
	uins := make([]uint32, 0, len(results))
	for _, result := range results {
		uins = append(uins, result.UIN)
	}
	return h.sendSearchResults(session, pkt.RequestID, uins)
}

// sendSearchResults sends the users that exist, then the end of the search with
// a byte that is 1 when there were more results.
func (h *V5Handler) sendSearchResults(session *LegacySession, requestID uint16, uins []uint32) error {
	var tooMany byte
	if len(uins) > v5MaxSearchResults {
		uins, tooMany = uins[:v5MaxSearchResults], 1
	}
	for _, uin := range uins {
		info := h.userProfile(session.UIN, uin, h.charsetOf(session), v5ProfileLimits)
		if info == nil {
			continue
		}
		if err := h.reply(session, requestID, ICQLegacySrvSearchFound, v5NamesBody(v5UINBody(uin), info)); err != nil {
			return err
		}
	}
	return h.reply(session, requestID, ICQLegacySrvSearchDone, []byte{tooMany})
}

// handleInfoReq sends the basic info of a user (0x0460).
func (h *V5Handler) handleInfoReq(session *LegacySession, pkt *v5Packet) error {
	info := h.requestedProfile(session, pkt)
	if info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvInvalidUIN, nil)
	}
	body := v5NamesBody(v5UINBody(info.UIN), info)
	return h.reply(session, pkt.RequestID, ICQLegacySrvInfoReply, append(body, v5Bool(info.WebAware)))
}

// v5Bool returns 1 for true and 0 for false.
func v5Bool(value bool) byte {
	if value {
		return 1
	}
	return 0
}

// handleExtInfoReq sends the extended info of a user (0x046A).
func (h *V5Handler) handleExtInfoReq(session *LegacySession, pkt *v5Packet) error {
	info := h.requestedProfile(session, pkt)
	if info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvNoExtInfo, nil)
	}
	body := appendString(v5UINBody(info.UIN), info.City)
	body = binary.LittleEndian.AppendUint16(body, info.Country)
	body = append(body, info.TimeZone)
	body = appendString(body, info.State)
	body = binary.LittleEndian.AppendUint16(body, info.Age)
	body = append(body, info.Gender)
	for _, s := range []string{info.Phone, info.Homepage, info.About} {
		body = appendString(body, s)
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvExtInfoReply, binary.LittleEndian.AppendUint32(body, *info.ZIP))
}

// requestedProfile returns the profile of the user whose UIN is the body of a
// request, or nil when there is no such user.
func (h *V5Handler) requestedProfile(session *LegacySession, pkt *v5Packet) *LegacyUserInfo {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	return h.userProfile(session.UIN, target, h.charsetOf(session), v5ProfileLimits)
}

// basicInfo reads the names and the email address of the user.
func (h *V5Handler) basicInfo(session *LegacySession, r *bodyReader) LegacyUserInfo {
	charset := h.charsetOf(session)
	return LegacyUserInfo{
		Nickname: v5Text(r, charset), FirstName: v5Text(r, charset), LastName: v5Text(r, charset), Email: v5Text(r, charset),
	}
}

// permissions reads the privacy settings of the user: 0 = authorization required,
// 1 = anyone may add, then 1 = online presence shown on the web. The Palm client
// sends 0 for a presence that is shown.
func (h *V5Handler) permissions(session *LegacySession, r *bodyReader) (authRequired bool, webAware bool) {
	authRequired, webAware = r.uint8() == 0, r.uint8() != 0
	if session.v5Client().family == v5FamilyPalm {
		webAware = !webAware
	}
	return authRequired, webAware
}

// handleRegisterBasic stores the basic info and the privacy settings of the user
// (0x04A6).
func (h *V5Handler) handleRegisterBasic(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	info := h.basicInfo(session, &r)
	authRequired, webAware := h.permissions(session, &r)
	err := errMalformedRequest
	if !r.failed {
		err = errors.Join(
			h.storeBasicInfo(session.UIN, info),
			h.storePermissions(session.UIN, authRequired, webAware),
		)
	}
	return h.result(session, pkt, err, ICQLegacySrvUpdatedBasic, ICQLegacySrvSetBasicFail)
}

// handleSetBasic stores changed basic info (0x050A).
func (h *V5Handler) handleSetBasic(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	info := h.basicInfo(session, &r)
	err := errMalformedRequest
	if !r.failed {
		err = h.storeBasicInfo(session.UIN, info)
	}
	return h.result(session, pkt, err, ICQLegacySrvUpdatedBasicV4, ICQLegacySrvUpdateBasicFailV4)
}

// handleUpdateDetail stores the extended info of the user (0x04B0).
func (h *V5Handler) handleUpdateDetail(session *LegacySession, pkt *v5Packet) error {
	err := h.updateDetail(session, pkt.Data)
	return h.result(session, pkt, err, ICQLegacySrvUpdatedDetail, ICQLegacySrvUpdateDetailFail)
}

// updateDetail reads and stores the extended info of the user. The Palm client
// has no fields for the country, the time zone and the zip code, the Macintosh
// client none for the zip code. They send constants in their place.
func (h *V5Handler) updateDetail(session *LegacySession, data []byte) error {
	family, charset := session.v5Client().family, h.charsetOf(session)
	r := bodyReader{data: data}
	if family == v5FamilyMac && len(data) >= 6 && binary.LittleEndian.Uint32(data) == session.UIN {
		r.take(6) // UIN and request id, which only the versions 1.6.1 and 1.6.2 send
	}
	info := LegacyUserInfo{
		City:     v5Text(&r, charset),
		Country:  r.uint16(),
		TimeZone: r.uint8(),
		State:    v5Text(&r, charset),
		Age:      r.uint16(),
		Gender:   r.uint8(),
		Phone:    v5Text(&r, charset),
		Homepage: v5Text(&r, charset),
		About:    v5Text(&r, charset),
	}
	zip := r.uint32()
	if r.failed {
		return errMalformedRequest
	}
	switch family {
	case v5FamilyPalm:
		stored, err := h.service.GetFullUserInfo(context.Background(), session.UIN, session.UIN)
		if err != nil {
			return err
		}
		info.Country, info.TimeZone = stored.ICQInfo.Basic.CountryCode, stored.ICQInfo.Basic.GMTOffset
	case v5FamilyMac:
		info.About = v5SingleApostrophes(info.About)
	default:
		info.ZIP = &zip
	}
	return h.storeExtInfo(session.UIN, info)
}

// handleSetAuth stores the privacy settings of the user (0x0514).
func (h *V5Handler) handleSetAuth(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	authRequired, webAware := h.permissions(session, &r)
	err := errMalformedRequest
	if !r.failed {
		err = h.storePermissions(session.UIN, authRequired, webAware)
	}
	return h.result(session, pkt, err, ICQLegacySrvAuthSet, ICQLegacySrvAuthSetFail)
}

// changePassword reads and stores a new password of the user.
func (h *V5Handler) changePassword(session *LegacySession, r *bodyReader) error {
	password := r.string()
	if r.failed || password == "" {
		return errMalformedRequest
	}
	return h.service.SetPassword(context.Background(), session.UIN, "", password)
}

// handleSetPassword changes the password of the user (0x049C).
func (h *V5Handler) handleSetPassword(session *LegacySession, pkt *v5Packet) error {
	err := h.changePassword(session, &bodyReader{data: pkt.Data})
	return h.result(session, pkt, err, ICQLegacySrvPasswordChanged, ICQLegacySrvSetBasicFail)
}

// unregister closes the account whose UIN and password are given, which may be
// another one than that of the session. Wrong passwords count as failed logins
// from the address of the client. It returns the UIN of the closed account.
func (h *V5Handler) unregister(session *LegacySession, r *bodyReader) (uint32, error) {
	ctx := context.Background()
	target, password := r.uint32(), r.string()
	if r.failed {
		return 0, errMalformedRequest
	}
	ok, err := h.service.ValidateCredentials(ctx, session.Addr, target, password)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errors.New("wrong password")
	}
	return target, h.service.Unregister(ctx, target, password)
}

// endSessionOf ends the session of a closed account.
func (h *V5Handler) endSessionOf(uin uint32) {
	if deleted := h.sessions.GetSession(uin); deleted != nil {
		h.sessions.expire([]*LegacySession{deleted})
	}
}

// handleUnregister closes an account (0x0500).
func (h *V5Handler) handleUnregister(session *LegacySession, pkt *v5Packet) error {
	unused := make([]byte, 4)
	target, err := h.unregister(session, &bodyReader{data: pkt.Data})
	if err != nil {
		h.logger.Info("V5 account deletion refused", "uin", session.UIN, "err", err)
		return h.reply(session, pkt.RequestID, ICQLegacySrvUnregisterFail, unused)
	}
	if err := h.reply(session, pkt.RequestID, ICQLegacySrvUnregistered, unused); err != nil {
		return err
	}
	h.endSessionOf(target)
	return nil
}

// handleUsageReport stores the usage report of the client (0x0532).
func (h *V5Handler) handleUsageReport(session *LegacySession, pkt *v5Packet) error {
	h.saveUsageReport(session, pkt.Data)
	return nil
}

// handleSignupWatchReq stores a request about a person who is not registered yet
// (0x0474, 0x047E).
func (h *V5Handler) handleSignupWatchReq(session *LegacySession, pkt *v5Packet) error {
	h.handleSignupWatch(session, pkt.Command, pkt.Data)
	return nil
}

// handleAnnouncementsReq sends the announcement after the last one of the client
// (0x04F6). The client asks again after each one.
func (h *V5Handler) handleAnnouncementsReq(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	last := r.uint32()
	if r.failed || session.v5Client().family != v5Family98a {
		return nil
	}
	records := h.announcementsAfter(last)
	if len(records) == 0 {
		return nil
	}
	return h.send(session, ICQLegacySrvAnnouncement, announcementBody98a(records[0], h.charsetOf(session)))
}
