package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"

	"github.com/mk6i/open-oscar-server/state"
)

// v5ListHostBuild is the version of the program that hosts ActiveLists. It logs in
// with the number of the list and gives the UDP port for the members.
const v5ListHostBuild uint16 = 0x2AFD

// Request numbers inside command 0x064A that only the host of an ActiveList
// sends.
const (
	v5ReqStoreListMain        uint16 = 0x076E
	v5ReqStoreListDescription uint16 = 0x076C
	v5ReqStoreListMembers     uint16 = 0x0770
	v5ReqStoreListOnline      uint16 = 0x0772
	v5ReqStoreListSecurity    uint16 = 0x0774
	v5ReqStoreListCategory    uint16 = 0x0776
	v5ReqStoreListOwner       uint16 = 0x0778
	v5ReqRestoreList          uint16 = 0x07A0
)

// Reply numbers for ActiveLists inside command 0x03DE.
const (
	v5ReplyListMain        uint16 = 0x03B8
	v5ReplyListDescription uint16 = 0x03B6
	v5ReplyListSecurity    uint16 = 0x03BA
	v5ReplyListCategory    uint16 = 0x03BC
	v5ReplyListFound       uint16 = 0x03D4
	v5ReplyListLast        uint16 = 0x03D6
)

// v5StoreListReplies are the replies to the requests that store the directory
// data of an ActiveList.
var v5StoreListReplies = map[uint16]uint16{
	v5ReqStoreListMain: 0x0386, v5ReqStoreListDescription: 0x0384, v5ReqStoreListMembers: 0x0388,
	v5ReqStoreListOnline: 0x038A, v5ReqStoreListSecurity: 0x038C, v5ReqStoreListCategory: 0x038E,
	v5ReqStoreListOwner: 0x0390,
}

// hasActiveLists reports whether the client can have ActiveLists as contacts.
func (f v5Family) hasActiveLists() bool {
	return f == v5Family99b || f == v5Family2000a
}

// isActiveList reports whether a number is that of an ActiveList.
func (h *V5Handler) isActiveList(ctx context.Context, uin uint32) bool {
	list, err := h.service.ActiveList(ctx, uin)
	if err != nil {
		h.logger.Error("failed to look up ActiveList", "list", uin, "err", err)
	}
	return list != nil
}

// registerList creates an ActiveList (0x0401) and returns the reply, whose
// header has the number of the list.
func (h *V5Handler) registerList(ctx context.Context, addr *net.UDPAddr, pkt *v5Packet) []byte {
	r := bodyReader{data: pkt.Data}
	req := ActiveListRegistration{Owner: r.uint32(), OwnerPassword: r.string(), Password: r.string()}
	r.uint32() // version of the program
	req.Random = r.uint32()
	err := errMalformedRequest
	var uin uint32
	if !r.failed && req.Password != "" {
		uin, err = h.service.RegisterActiveList(ctx, addr, req)
	}
	if err != nil {
		h.logger.Info("registration of an ActiveList refused", "owner", req.Owner, "addr", addr.String(), "err", err)
		return buildV5Packet(pkt.SessionID, ICQLegacySrvRegistrationFail, v5UnnumberedSeqNum, pkt.RequestID, 0, nil)
	}
	return buildV5Packet(pkt.SessionID, ICQLegacySrvNewUIN, v5UnnumberedSeqNum, pkt.RequestID, uin, nil)
}

// loginList checks the login of the host of an ActiveList and creates its
// session. When the login is refused, it returns the refusal.
func (h *V5Handler) loginList(ctx context.Context, addr *net.UDPAddr, pkt *v5Packet, login *v5Login) (*LegacySession, []byte) {
	refusal := buildV5Packet(pkt.SessionID, ICQLegacySrvWrongPasswd, 0, pkt.RequestID, pkt.UIN, nil)
	list, err := h.service.LoginActiveList(ctx, addr, pkt.UIN, login.password)
	if err != nil {
		h.logger.Error("login of an ActiveList failed", "list", pkt.UIN, "err", err)
		return nil, refusal
	}
	if list == nil {
		h.logger.Info("login of an ActiveList refused", "list", pkt.UIN, "addr", addr.String())
		return nil, refusal
	}
	if previous := h.sessions.listHost(pkt.UIN); previous != nil {
		h.sessions.expire([]*LegacySession{previous})
		if previous.Addr.String() != addr.String() {
			if err := h.sendKick(previous); err != nil {
				h.logger.Debug("failed to end the earlier login of an ActiveList", "list", pkt.UIN, "err", err)
			}
		}
	}
	session := h.sessions.createListHost(pkt.UIN, list.Owner, addr, func(session *LegacySession) {
		session.SessionID = pkt.SessionID
		session.Status = login.status
		session.v5 = login.v5Client
		session.v5.family = v5FamilyListHost
		session.DCSubversion, session.ClientBuild = login.peerSubver, uint32(login.build)
	})
	session.markSeen(pkt.SeqNum)
	session.SetDirectConnectionInfo(login.port, login.localIP, login.peerVer, login.mode)
	return session, nil
}

// completeListLogin sends the login reply to the host of an ActiveList and
// reports the list as online.
func (h *V5Handler) completeListLogin(session *LegacySession, requestID uint16) error {
	if err := h.reply(session, requestID, ICQLegacySrvHello, h.loginReplyBody(v5FamilyListHost, session.Addr.IP)); err != nil {
		return err
	}
	h.logger.Info("ActiveList is online", "list", session.UIN, "addr", session.Addr.String())
	for _, watcher := range h.sessions.VisibleWatchers(session) {
		if err := h.dispatcher.SendUserOnline(watcher, session.UIN, session.GetStatus()); err != nil {
			h.logger.Debug("failed to report ActiveList online", "list", session.UIN, "to", watcher.UIN, "err", err)
		}
	}
	return nil
}

// listHostCommand returns the handler of a command from the host of an
// ActiveList, or nil for a command that needs only an acknowledgment. The host
// does not recover from the reply to an unknown request.
func (h *V5Handler) listHostCommand(command uint16) func(*LegacySession, *v5Packet) error {
	switch command {
	case ICQLegacyCmdKeepAlive, ICQLegacyCmdKeepAlive2:
		return h.handleListKeepAlive
	case ICQLegacyCmdThruServer, ICQLegacyCmdAuthorize:
		return h.handleListMessage
	case ICQLegacyCmdMetaUser:
		return h.handleListRequest
	case ICQLegacyCmdPeerKey:
		return h.handlePeerKey
	case ICQLegacyCmdSetPassword:
		return h.handleListPassword
	}
	return nil
}

// handleListKeepAlive ends the session of an ActiveList that an operator has
// removed.
func (h *V5Handler) handleListKeepAlive(session *LegacySession, _ *v5Packet) error {
	list, err := h.service.ActiveList(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to look up ActiveList", "list", session.UIN, "err", err)
		return nil
	}
	if list != nil {
		return nil
	}
	h.sessions.expire([]*LegacySession{session})
	return h.sendSessionEnded(session)
}

// handleListMessage passes on the answer of an ActiveList to a request for
// membership. The host sends no other messages.
func (h *V5Handler) handleListMessage(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType, text := r.uint32(), r.uint16(), r.string()
	if r.failed || target == 0 || (msgType != ICQLegacyMsgAuthDeny && msgType != ICQLegacyMsgAuthGrant) {
		h.malformed(session, pkt)
		return nil
	}
	err := h.service.SendActiveListAnswer(context.Background(), session.UIN, target, msgType, text, h.charsetOf(session))
	if err != nil {
		h.logger.Info("failed to pass on the answer of an ActiveList", "list", session.UIN, "to", target, "err", err)
	}
	return nil
}

// handleListPassword changes the password of the ActiveList (0x049C).
func (h *V5Handler) handleListPassword(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	err := errMalformedRequest
	if !r.failed && password != "" {
		err = h.service.SetActiveListPassword(context.Background(), session.UIN, password)
	}
	return h.result(session, pkt, err, ICQLegacySrvPasswordChanged, ICQLegacySrvSetBasicFail)
}

// handleListRequest processes a numbered request (0x064A) of the host of an
// ActiveList.
func (h *V5Handler) handleListRequest(session *LegacySession, pkt *v5Packet) error {
	req := &v5Request{id: pkt.RequestID, body: &bodyReader{data: pkt.Data}, charset: h.charsetOf(session)}
	req.number = req.body.uint16()
	if number, ok := v5StoreListReplies[req.number]; ok {
		result := v5ResultOK
		if err := h.storeList(session, req); err != nil {
			h.logger.Info("ActiveList request refused", "list", session.UIN, "request", req.number, "err", err)
			result = v5ResultFail
		}
		return h.sendReply(session, req, number, result, nil)
	}
	switch req.number {
	case v5ReqShortInfo:
		return h.handleShortInfo(session, req)
	case v5ReqRestoreList:
		return h.restoreList(session, req)
	case v5ReqUnregister:
		return h.deleteList(session, req)
	}
	h.logger.Debug("ignoring unknown request of an ActiveList", "list", session.UIN, "request", req.number)
	return nil
}

// storeList stores a part of the directory data of an ActiveList.
func (h *V5Handler) storeList(session *LegacySession, req *v5Request) error {
	ctx := context.Background()
	r := req.body
	var change func(list *state.ICQActiveList)
	switch req.number {
	case v5ReqStoreListMain:
		title, homepage, short := req.text(), req.text(), req.text()
		language1, language2, requirements := r.uint8(), r.uint8(), req.text()
		change = func(list *state.ICQActiveList) {
			list.Title, list.Homepage, list.ShortDescription = title, homepage, short
			list.Language1, list.Language2, list.Requirements = language1, language2, requirements
		}
	case v5ReqStoreListDescription:
		description := req.text()
		change = func(list *state.ICQActiveList) { list.Description = description }
	case v5ReqStoreListMembers:
		members := r.uint32()
		change = func(list *state.ICQActiveList) { list.Members = members }
	case v5ReqStoreListOnline:
		online := r.uint32()
		change = func(list *state.ICQActiveList) { list.MembersOnline = online }
	case v5ReqStoreListSecurity:
		security, hidden := r.uint8(), r.uint8() != 0
		change = func(list *state.ICQActiveList) { list.Security, list.Hidden = security, hidden }
	case v5ReqStoreListCategory:
		var category uint16
		var keywords string
		if r.uint8() != 0 {
			category, keywords = r.uint16(), req.text()
		}
		change = func(list *state.ICQActiveList) { list.Category, list.Keywords = category, keywords }
	case v5ReqStoreListOwner:
		return h.setListOwner(ctx, session, r)
	}
	if r.failed {
		return errMalformedRequest
	}
	return h.service.UpdateActiveList(ctx, session.UIN, change)
}

// setListOwner gives an ActiveList to a user whose password the host names. The
// texts of the list are in the code page of the owner.
func (h *V5Handler) setListOwner(ctx context.Context, session *LegacySession, r *bodyReader) error {
	owner, password := r.uint32(), r.string()
	if r.failed {
		return errMalformedRequest
	}
	list, err := h.service.ActiveList(ctx, session.UIN)
	if err != nil {
		return err
	}
	if list == nil {
		return state.ErrNoICQActiveList
	}
	if list.Owner == owner {
		return nil
	}
	if ok, err := h.service.ValidateCredentials(ctx, session.Addr, owner, password); err != nil {
		return err
	} else if !ok {
		return errWrongPassword
	}
	if err := h.service.UpdateActiveList(ctx, session.UIN, func(list *state.ICQActiveList) { list.Owner = owner }); err != nil {
		return err
	}
	session.setCharset(h.sessions.charsetOfUser(owner))
	return nil
}

// restoreList sends the host of an ActiveList all stored directory data.
func (h *V5Handler) restoreList(session *LegacySession, req *v5Request) error {
	uin := req.body.uint32()
	list, err := h.service.ActiveList(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to look up ActiveList", "list", session.UIN, "err", err)
	}
	if err != nil || list == nil || req.body.failed || uin != session.UIN {
		return h.sendReply(session, req, v5ReplyListMain, v5ResultFail, nil)
	}
	security := &v5Page{}
	security.uint8(list.Security, v5Bool(list.Hidden))
	return errors.Join(
		h.sendReply(session, req, v5ReplyListMain, v5ResultOK, h.listMainPage(req, *list)),
		h.sendReply(session, req, v5ReplyListDescription, v5ResultOK, listDescriptionPage(req, *list)),
		h.sendReply(session, req, v5ReplyListSecurity, v5ResultOK, security.data),
		h.sendReply(session, req, v5ReplyListCategory, v5ResultOK, listCategoryPage(req, *list)),
	)
}

// deleteList removes the ActiveList of the session.
func (h *V5Handler) deleteList(session *LegacySession, req *v5Request) error {
	ctx := context.Background()
	uin, password := req.body.uint32(), req.body.string()
	err := errWrongPassword
	if req.body.failed || uin != session.UIN {
		err = errMalformedRequest
	} else if ok, checkErr := h.service.CheckActiveListPassword(ctx, session.Addr, uin, password); checkErr != nil {
		err = checkErr
	} else if ok {
		err = h.service.DeleteActiveList(ctx, uin)
	}
	if err != nil {
		h.logger.Info("removal of an ActiveList refused", "list", session.UIN, "err", err)
		return h.sendReply(session, req, v5StoreReplies[v5ReqUnregister], v5ResultFail, nil)
	}
	if err := h.sendReply(session, req, v5StoreReplies[v5ReqUnregister], v5ResultOK, nil); err != nil {
		return err
	}
	h.logger.Info("ActiveList removed", "list", session.UIN)
	h.sessions.expire([]*LegacySession{session})
	return nil
}

// listMainPage returns the main directory data of an ActiveList.
func (h *V5Handler) listMainPage(req *v5Request, list state.ICQActiveList) []byte {
	page := &v5Page{charset: req.charset}
	page.text(list.Title, activeListMaxTitle)
	page.uint32(list.Owner)
	page.text(list.Homepage, activeListMaxHomepage)
	page.text(list.ShortDescription, activeListMaxShort)
	page.uint8(list.Language1, list.Language2)
	page.text(list.Requirements, activeListMaxRequirements)
	page.uint8(list.Security)
	page.uint32(list.Members)
	page.uint32(list.MembersOnline)
	page.uint8(v5Bool(h.sessions.listHost(list.UIN) != nil))
	return page.data
}

func listDescriptionPage(req *v5Request, list state.ICQActiveList) []byte {
	page := &v5Page{charset: req.charset}
	page.text(list.Description, v5MaxAbout)
	return page.data
}

func listCategoryPage(req *v5Request, list state.ICQActiveList) []byte {
	page := &v5Page{charset: req.charset}
	page.categories(v5Category{list.Category, list.Keywords})
	return page.data
}

// shownList returns what other users may see of an ActiveList.
func shownList(list state.ICQActiveList) state.ICQActiveList {
	if list.Hidden {
		return state.ICQActiveList{UIN: list.UIN, Security: list.Security}
	}
	return list
}

// handleListDetails sends the directory data of an ActiveList. A failure is
// reported by the last of the three replies.
func (h *V5Handler) handleListDetails(session *LegacySession, req *v5Request) error {
	uin := req.body.uint32()
	var found *state.ICQActiveList
	if !req.body.failed {
		var err error
		if found, err = h.service.ActiveList(context.Background(), uin); err != nil {
			h.logger.Error("failed to look up ActiveList", "list", uin, "err", err)
		}
	}
	if found == nil {
		return h.sendReply(session, req, v5ReplyListCategory, v5ResultFail, nil)
	}
	list := shownList(*found)
	return errors.Join(
		h.sendReply(session, req, v5ReplyListMain, v5ResultOK, h.listMainPage(req, list)),
		h.sendReply(session, req, v5ReplyListDescription, v5ResultOK, listDescriptionPage(req, list)),
		h.sendReply(session, req, v5ReplyListCategory, v5ResultOK, listCategoryPage(req, list)),
	)
}

// handleListSearch sends the ActiveLists that match a search. The last reply has
// the number of matches that were not sent, or a failure when none was found.
func (h *V5Handler) handleListSearch(session *LegacySession, req *v5Request) error {
	ctx := context.Background()
	var lists []state.ICQActiveList
	var onlineOnly bool
	var err error
	if req.number == v5ReqListByNumber {
		uin := req.body.uint32()
		var list *state.ICQActiveList
		if list, err = h.service.ActiveList(ctx, uin); list != nil {
			lists = append(lists, *list)
		}
	} else {
		search := state.ICQActiveListSearch{
			Title: req.text(), Category: req.body.uint16(), Keywords: req.text(), Language: req.body.uint8(),
		}
		onlineOnly = req.body.uint8() != 0
		if !req.body.failed {
			lists, err = h.service.SearchActiveLists(ctx, search)
		}
	}
	if err != nil {
		h.logger.Error("search for ActiveLists failed", "uin", session.UIN, "err", err)
	}

	var results [][]byte
	var more uint32
	for _, list := range lists {
		online := h.sessions.listHost(list.UIN) != nil
		if onlineOnly && !online {
			continue
		}
		if len(results) == v5MaxSearchResults {
			more++
			continue
		}
		list = shownList(list)
		page := &v5Page{charset: req.charset}
		page.uint32(list.UIN)
		page.text(list.Title, activeListMaxTitle)
		page.text(list.ShortDescription, activeListMaxShort)
		if list.Category == 0 {
			page.uint8(0)
		} else {
			page.uint8(1)
			page.uint16(list.Category)
		}
		page.uint32(list.Members)
		page.uint32(list.MembersOnline)
		page.uint8(list.Security, v5Bool(online))
		results = append(results, append(binary.LittleEndian.AppendUint16(nil, uint16(len(page.data))), page.data...))
	}
	return h.sendResults(session, req, v5ReplyListFound, v5ReplyListLast, results, more)
}

// addLists reports those of the added contacts that are ActiveLists and online,
// and returns the other contacts, which are users.
func (h *V5Handler) addLists(session *LegacySession, uins []uint32) (users []uint32, err error) {
	if !session.v5Client().family.hasActiveLists() {
		return uins, nil
	}
	users = make([]uint32, 0, len(uins))
	for _, uin := range uins {
		list, lookupErr := h.service.ActiveList(context.Background(), uin)
		if lookupErr != nil {
			h.logger.Error("failed to look up ActiveList", "list", uin, "err", lookupErr)
		}
		if list == nil {
			users = append(users, uin)
			continue
		}
		if host := h.sessions.listHost(uin); host != nil {
			err = errors.Join(err, h.sendUserOnline(session, uin, host.GetStatus()))
		}
	}
	return users, err
}
