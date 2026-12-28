package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const (
	// groupwareMinBuild is the lowest build number that may log in.
	groupwareMinBuild = 121
	// groupwareMaxSearchResults is the number of users that one search returns.
	groupwareMaxSearchResults = 100
	// groupwareOfflineBatch is the number of stored messages sent at a time. The
	// client asks for the next ones when it confirms them.
	groupwareOfflineBatch = 5
	// groupwareDepartmentList is the kind of list in a catalogue packet (0x0082).
	groupwareDepartmentList uint16 = 60

	groupwareOldBuild = "You are using a previous, non-updated version of ICQ.\r\n" +
		"To update your version, contact your system administrator."
	groupwareNoRegistration = "Ask the administrator of this server for an account."
)

// groupwareLoginWords are the last six 16-bit values of the login reply.
var groupwareLoginWords = [6]uint16{
	250, // time limit for a reply (s)
	0,   // delay of the first requests (s)
	45,  // interval between keepalives (s)
	5,   // time limit for the acknowledgment of a keepalive (s)
	10,  // time after which a packet is sent again (s)
	5,   // number of repetitions before the client disconnects
}

// groupwareProfileLimits are the lengths of the input fields for user info in
// Groupware clients.
var groupwareProfileLimits = profileLimits{
	nickname: 20, name: 20, email: 60, city: 50, state: 3, phone: 20, homepage: 100, about: 255,
}

// groupwareCatalogClient describes the catalogs of Groupware clients.
var groupwareCatalogClient = catalogClient{maxProgramKind: state.ICQProgramServerDocument, deletes: true}

// GroupwareHandler handles packets of the ICQ Groupware client, which has
// version number 3 and packets of its own.
type GroupwareHandler struct {
	BaseHandler
	charset   encoding.Encoding
	replies   *replyCache
	fragments *fragmentJoiner
	messageID atomic.Uint32 // request id of the last packet with a message
}

// NewGroupwareHandler creates a new handler for Groupware clients. The charset
// is the code page of the clients.
func NewGroupwareHandler(
	sessions *LegacySessionManager,
	service LegacyService,
	sender PacketSender,
	charset encoding.Encoding,
	logger *slog.Logger,
) *GroupwareHandler {
	return &GroupwareHandler{
		BaseHandler: BaseHandler{sessions: sessions, service: service, sender: sender, logger: logger},
		charset:     charset,
		replies:     newReplyCache(),
		fragments:   newFragmentJoiner(),
	}
}

// Handle processes a packet of a Groupware client.
func (h *GroupwareHandler) Handle(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	pkt, err := parseV3Packet(packet)
	if err != nil {
		return fmt.Errorf("parsing Groupware packet: %w", err)
	}
	if session != nil && (session.Version != ICQLegacyVersionV3 || !session.Groupware) {
		session = nil
	}

	switch pkt.Command {
	case ICQLegacyCmdGetDeps, ICQLegacyCmdRegRequestInfo, ICQLegacyCmdRegNewUserInfo:
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdLogin:
		if session != nil {
			if session.UIN == pkt.UIN && !session.markSeen(pkt.SeqNum) {
				return h.sendAck(addr, pkt)
			}
			h.sessions.expire([]*LegacySession{session})
		}
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdFirstLogin:
		return h.sendAck(addr, pkt)
	}

	if session == nil {
		switch {
		case pkt.Command == ICQLegacyCmdAck || pkt.Command == ICQLegacyCmdLogoff:
			return nil
		case pkt.Command == ICQLegacyCmdFragment && pkt.UIN == 0:
			if err := h.sendAck(addr, pkt); err != nil {
				return err
			}
			whole := h.fragments.join(addr, pkt)
			if whole == nil || whole.Command != ICQLegacyCmdRegNewUserInfo {
				return nil
			}
			return h.replyBeforeLogin(addr, whole)
		}
		return h.sender.SendPacket(addr, buildV3Packet(ICQLegacySrvNotConnected, 0, pkt.RequestID, pkt.UIN, nil))
	}
	if pkt.UIN != session.UIN {
		h.logger.Warn("dropping Groupware packet: UIN does not match session",
			"session_uin", session.UIN, "packet_uin", pkt.UIN, "addr", addr.String())
		return nil
	}
	session.UpdateActivity()

	switch pkt.Command {
	case ICQLegacyCmdAck:
		session.acknowledge(pkt.SeqNum)
		return nil
	case ICQLegacyCmdLogoff:
		return h.handleLogoff(session, pkt)
	}

	if err := h.sendAck(addr, pkt); err != nil {
		return err
	}
	if !session.markSeen(pkt.SeqNum) {
		return nil
	}
	if pkt.Command == ICQLegacyCmdFragment {
		if pkt = h.fragments.join(addr, pkt); pkt == nil {
			return nil
		}
	}
	if handler := h.command(pkt.Command); handler != nil {
		return handler(session, pkt)
	}
	return nil
}

// command returns the handler of a command, or nil for a command that needs
// only an acknowledgment.
func (h *GroupwareHandler) command(command uint16) func(*LegacySession, *v3Packet) error {
	switch command {
	case ICQLegacyCmdContactList:
		return h.handleContactList
	case ICQLegacyCmdUserAdd:
		return h.handleUserAdd
	case ICQLegacyCmdThruServer, ICQLegacyCmdAuthorize:
		return h.handleMessage
	case ICQLegacyCmdSetStatus:
		return h.handleSetStatus
	case ICQLegacyCmdInvisibleList, ICQLegacyCmdVisibleList:
		return h.handlePrivacyList
	case ICQLegacyCmdChangeVILists:
		return h.handlePrivacyChange
	case ICQLegacyCmdSysMsgReq, ICQLegacyCmdSysMsgDoneAck:
		return h.handleOfflineMessages
	case ICQLegacyCmdBroadcastsReq:
		return h.handleBroadcastsReq
	case ICQLegacyCmdBroadcastAll, ICQLegacyCmdBroadcastOnl:
		return h.handleBroadcast
	case ICQLegacyCmdGetDeps1:
		return h.handleDepartmentsReq
	case ICQLegacyCmdSearchStart:
		return h.handleSearch
	case ICQLegacyCmdInfoReq:
		return h.handleInfoReq
	case ICQLegacyCmdUserGetInfo:
		return h.handleFullInfoReq
	case ICQLegacyCmdSetBasicInfo:
		return h.handleSetBasic
	case ICQLegacyCmdSetHome:
		return h.handleSetHome
	case ICQLegacyCmdSetWork:
		return h.handleSetWork
	case ICQLegacyCmdSetHomeWeb:
		return h.handleSetHomeWeb
	case ICQLegacyCmdSetWorkWeb:
		return h.handleSetWorkWeb
	case ICQLegacyCmdSetBoard:
		return h.handleSetBoard
	case ICQLegacyCmdGetBoard:
		return h.handleGetBoard
	case ICQLegacyCmdSetAuth:
		return h.handleSetAuth
	case ICQLegacyCmdSetPassword:
		return h.handleSetPassword
	case ICQLegacyCmdUnregister:
		return h.handleUnregister
	case ICQLegacyCmdReconnect:
		return h.handleReverseConnect
	case ICQLegacyCmdReconnectFail:
		return h.handleReverseConnectFailed
	case ICQLegacyCmdGetServers, ICQLegacyCmdGetPrograms, ICQLegacyCmdGetTips:
		return h.handleCatalogReq
	case ICQLegacyCmdGetAnnounce:
		return h.handleAnnouncementsReq
	case ICQLegacyCmdUsageReport:
		return h.handleUsageReport
	}
	return nil
}

// sendAck acknowledges a client packet.
func (h *GroupwareHandler) sendAck(addr *net.UDPAddr, pkt *v3Packet) error {
	return h.sender.SendPacket(addr, buildV3Packet(ICQLegacySrvAck, pkt.SeqNum, pkt.RequestID, pkt.UIN, nil))
}

// sendKick ends the session of a client (0x0028), which then logs in again.
func (h *GroupwareHandler) sendKick(session *LegacySession) error {
	return h.sender.SendPacket(session.Addr, buildV3Packet(ICQLegacySrvSetOffline, 0, 0, session.UIN, nil))
}

// reply answers the request with the given id with numbered packets, more than
// one when the body is long.
func (h *GroupwareHandler) reply(session *LegacySession, requestID uint16, command uint16, body []byte) error {
	if len(body) <= groupwarePartLen || !groupwareJoinable(command) {
		return h.sender.SendToSession(session,
			buildV3Packet(command, session.NextServerSeqNum(), requestID, session.UIN, body))
	}
	parts := groupwareParts(command, requestID, session.UIN, slices.Collect(slices.Chunk(body, groupwarePartLen)))
	// the client joins only parts with consecutive sequence numbers
	first := session.takeServerSeqNums(len(parts))
	for i, part := range parts {
		packet := buildV3Packet(ICQLegacySrvMultipart, first+uint16(i), requestID, session.UIN, part)
		if err := h.sender.SendToSession(session, packet); err != nil {
			return err
		}
	}
	return nil
}

// send sends a numbered packet that answers no request.
func (h *GroupwareHandler) send(session *LegacySession, command uint16, body []byte) error {
	return h.reply(session, 0, command, body)
}

// result answers a request with one of two commands and an empty body, and logs
// the error of a failed request.
func (h *GroupwareHandler) result(session *LegacySession, pkt *v3Packet, err error, done, failed uint16) error {
	if err != nil {
		h.logger.Error("Groupware request failed",
			"uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command), "err", err)
		return h.reply(session, pkt.RequestID, failed, nil)
	}
	return h.reply(session, pkt.RequestID, done, nil)
}

// malformed logs a request whose body ends too early.
func (h *GroupwareHandler) malformed(session *LegacySession, pkt *v3Packet) {
	h.logger.Debug("malformed Groupware request", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command))
}

// text reads a string in the code page of the client.
func (h *GroupwareHandler) text(session *LegacySession, r *bodyReader) string {
	return decodeLegacyText(session.textCharset(h.charset), r.string())
}

// field returns a profile value in the code page of the client, cut to maxLen
// bytes.
func (h *GroupwareHandler) field(session *LegacySession, value string, maxLen int) string {
	return cutText(encodeLegacyText(session.textCharset(h.charset), value), maxLen)
}

// handleBeforeLogin acknowledges and processes a request that needs no session.
func (h *GroupwareHandler) handleBeforeLogin(addr *net.UDPAddr, pkt *v3Packet) error {
	if err := h.sendAck(addr, pkt); err != nil {
		return err
	}
	return h.replyBeforeLogin(addr, pkt)
}

// replyBeforeLogin processes a request that needs no session. A repeated copy
// gets the same reply without being executed again.
func (h *GroupwareHandler) replyBeforeLogin(addr *net.UDPAddr, pkt *v3Packet) error {
	ctx := context.Background()
	if pkt.Command == ICQLegacyCmdRegRequestInfo {
		return h.sendRegistrationInfo(addr, pkt)
	}
	var session *LegacySession
	reply := h.replies.once(fmt.Sprintf("%s/%d/%d/%d", addr, pkt.Command, pkt.RequestID, pkt.UIN), func() []byte {
		switch pkt.Command {
		case ICQLegacyCmdGetDeps:
			return h.checkPassword(ctx, addr, pkt)
		case ICQLegacyCmdRegNewUserInfo:
			return buildV3Packet(ICQLegacySrvRegistrationOK, pkt.SeqNum, pkt.RequestID, 0,
				appendString(nil, "Registration Denied"))
		}
		var refusal []byte
		session, refusal = h.login(ctx, addr, pkt)
		return refusal
	})
	if session != nil {
		return h.completeLogin(session, pkt.RequestID)
	}
	if reply == nil {
		return nil
	}
	return h.sender.SendPacket(addr, reply)
}

// sendRegistrationInfo tells a client that the server takes no requests for an
// account (0x037A). The client accepts this packet only in parts.
func (h *GroupwareHandler) sendRegistrationInfo(addr *net.UDPAddr, pkt *v3Packet) error {
	notice := appendString(nil, groupwareNoRegistration)
	notice = append(notice, 0) // requests are not accepted
	notice = appendString(notice, groupwareNoCompany)

	defaults := make([]byte, 8) // version and length of the department list
	for range 4 {
		defaults = appendString(defaults, "") // address, city, state and company
	}
	defaults = binary.LittleEndian.AppendUint32(defaults, 0) // zip code
	defaults = binary.LittleEndian.AppendUint16(defaults, 0) // country
	defaults = appendString(defaults, "")                    // web page

	parts := groupwareParts(ICQLegacySrvRegisterInfo, pkt.RequestID, 0, [][]byte{notice, defaults})
	for i, part := range parts {
		packet := buildV3Packet(ICQLegacySrvMultipart, uint16(i), pkt.RequestID, 0, part)
		if err := h.sender.SendPacket(addr, packet); err != nil {
			return err
		}
	}
	return nil
}

// checkPassword checks the password of an account (0x03F2) before the client
// logs in, and returns the reply.
func (h *GroupwareHandler) checkPassword(ctx context.Context, addr *net.UDPAddr, pkt *v3Packet) []byte {
	r := bodyReader{data: pkt.Data}
	uin, password := r.uint32(), r.string()
	if r.failed {
		h.logger.Debug("malformed Groupware password check", "addr", addr.String())
	} else if ok, err := h.service.ValidateCredentials(ctx, addr, uin, password); err != nil {
		h.logger.Error("Groupware password check failed", "uin", uin, "err", err)
	} else if ok {
		charset := h.sessions.charsetOfUser(uin)
		if charset == nil {
			charset = h.charset
		}
		return buildV3Packet(ICQLegacySrvUserDepsList, 0, pkt.RequestID, 0,
			groupwareDepartments(h.departments(ctx), charset))
	}
	return buildV3Packet(ICQLegacySrvPasswordWrong, 0, pkt.RequestID, 0, nil)
}

// login checks a login request (0x03E8) and creates its session. When the login
// is refused, it returns the refusal instead of a session.
func (h *GroupwareHandler) login(ctx context.Context, addr *net.UDPAddr, pkt *v3Packet) (*LegacySession, []byte) {
	wrongPassword := buildV3Packet(ICQLegacySrvWrongPasswd, 0, pkt.RequestID, pkt.UIN, nil)
	busy := buildV3Packet(ICQLegacySrvBusy, 0, pkt.RequestID, pkt.UIN, nil)
	disabled := func(reason string) []byte {
		return buildV3Packet(ICQLegacySrvLoginErr, 0, pkt.RequestID, pkt.UIN, appendString(nil, reason))
	}

	r := bodyReader{data: pkt.Data}
	port, password, build := r.uint32(), r.string(), r.uint16()
	r.uint16() // operating system
	localIP, mode, status := r.uint32(), r.uint8(), r.uint32()
	peerVersion, peerSubversion := r.uint16(), r.uint16()
	if r.failed {
		h.logger.Debug("malformed Groupware login", "uin", pkt.UIN, "addr", addr.String())
		return nil, wrongPassword
	}
	r.uint32() // address of a SOCKS proxy
	survey := r.uint32()
	if build < groupwareMinBuild {
		return nil, disabled(groupwareOldBuild)
	}
	if h.sessions.refusesReturn(pkt.UIN, localIP, port) {
		return nil, busy
	}
	listFollows := status&v3InvisibleListFollows != 0
	status &^= v3InvisibleListFollows

	result, err := h.service.AuthenticateUser(ctx, addr, AuthRequest{
		UIN:      pkt.UIN,
		Password: password,
		Status:   status,
		TCPPort:  port,
		Version:  ICQLegacyVersionV3,
	})
	if err != nil {
		h.logger.Error("Groupware authentication error", "uin", pkt.UIN, "err", err)
		return nil, wrongPassword
	}
	if !result.Success {
		h.logger.Info("Groupware login refused", "uin", pkt.UIN, "error_code", result.ErrorCode)
		if result.ErrorCode == authErrorSuspended {
			return nil, disabled("")
		}
		return nil, wrongPassword
	}

	session, err := h.sessions.createSession(pkt.UIN, addr, ICQLegacyVersionV3, result.oscarSession,
		func(session *LegacySession) {
			session.Groupware = true
			session.presenceHeld, session.awaitsInvisibleList = true, listFollows
			session.Status = status
		})
	if err != nil {
		h.logger.Error("failed to create Groupware session", "uin", pkt.UIN, "err", err)
		return nil, wrongPassword
	}
	session.markSeen(pkt.SeqNum)
	session.setSurvey(survey)
	session.SetDirectConnectionInfo(port, localIP, peerVersion, mode)
	session.mu.Lock()
	session.DCSubversion, session.ClientBuild = peerSubversion, uint32(build)
	session.mu.Unlock()
	return session, nil
}

// completeLogin sends the login reply. The contacts of the user are told after
// the first contact list.
func (h *GroupwareHandler) completeLogin(session *LegacySession, requestID uint16) error {
	body := append([]byte(nil), ipv4Bytes(session.Addr.IP)...)
	for _, id := range []uint16{
		h.newestCatalogID(state.ICQCatalogServers, groupwareCatalogClient),
		h.newestCatalogID(state.ICQCatalogAnnouncements, groupwareCatalogClient),
		h.newestCatalogID(state.ICQCatalogPrograms, groupwareCatalogClient),
		h.newestCatalogID(state.ICQCatalogTips, groupwareCatalogClient),
	} {
		body = binary.LittleEndian.AppendUint16(body, id)
	}
	body = binary.LittleEndian.AppendUint32(body, h.departments(context.Background()).Version)
	body = append(body, 0) // no change of the password needed
	canBroadcast, err := h.service.CanBroadcast(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to get the right to broadcast", "uin", session.UIN, "err", err)
	}
	if canBroadcast {
		body = append(body, 1)
	} else {
		body = append(body, 0)
	}
	for _, word := range groupwareLoginWords {
		body = binary.LittleEndian.AppendUint16(body, word)
	}
	if err := h.reply(session, requestID, ICQLegacySrvHello, body); err != nil {
		return err
	}
	h.logger.Info("Groupware login successful", "uin", session.UIN, "session_id", session.SessionID)
	session.mu.RLock()
	listFollows := session.awaitsInvisibleList
	session.mu.RUnlock()
	h.holdPresence(session, listFollows)
	return nil
}

// handleLogoff ends the session (0x0438). The client is told so unless its user
// chose to disconnect.
func (h *GroupwareHandler) handleLogoff(session *LegacySession, pkt *v3Packet) error {
	h.logger.Info("logout", "uin", session.UIN)
	h.sessions.expire([]*LegacySession{session})
	r := bodyReader{data: pkt.Data}
	if strings.HasPrefix(r.string(), "B_USER_DISC") {
		return nil
	}
	return h.sendKick(session)
}

// handleContactList adds contacts to the list of the session (0x0406) and
// reports those that are online. The first list announces the user. Clients send
// a long list in several packets and expect one end-of-list reply for each.
func (h *GroupwareHandler) handleContactList(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
	}
	h.releasePresence(session)
	session.AddContacts(uins)

	result, err := h.service.ProcessContactList(context.Background(), session.Instance, ContactListRequest{
		UIN:      session.UIN,
		Contacts: uins,
	})
	if err != nil {
		h.logger.Error("failed to process Groupware contact list", "uin", session.UIN, "err", err)
		result = &ContactListResult{}
	}
	for _, contact := range result.OnlineContacts {
		if contact.AuthRequired {
			if err := h.sendAuthNeeded(session, contact.UIN); err != nil {
				return err
			}
			continue
		}
		if !contact.Online {
			continue
		}
		if err := h.sendUserOnline(session, contact.UIN, contact.Status); err != nil {
			return err
		}
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvUserListDone, nil)
}

// handleUserAdd adds one contact to the list of the session (0x053C) and
// reports it when it is online.
func (h *GroupwareHandler) handleUserAdd(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	session.AddContacts([]uint32{target})
	result, err := h.service.ProcessUserAdd(context.Background(), session.Instance, UserAddRequest{
		FromUIN:   session.UIN,
		TargetUIN: target,
	})
	if err != nil {
		h.logger.Error("failed to add contact", "uin", session.UIN, "target", target, "err", err)
		return nil
	}
	if result.AuthRequired {
		return h.sendAuthNeeded(session, target)
	}
	if !result.TargetOnline {
		return nil
	}
	return h.sendUserOnline(session, target, result.TargetStatus)
}

// sendAuthNeeded tells the client that the user has no authorization from a
// contact (0x01B8). The client shows that contact as waiting for authorization.
func (h *GroupwareHandler) sendAuthNeeded(session *LegacySession, uin uint32) error {
	return h.send(session, ICQLegacySrvAuthNeeded, v3UINBody(uin))
}

// sendUserOnline reports a contact as online.
func (h *GroupwareHandler) sendUserOnline(session *LegacySession, uin uint32, status uint32) error {
	session.MarkContactOnline(uin)
	return h.send(session, ICQLegacySrvUserOnline,
		v3UserOnlineBody(uin, groupwareStatus(status), h.peerAddress(uin)))
}

// sendUserOffline reports a contact as offline.
func (h *GroupwareHandler) sendUserOffline(session *LegacySession, uin uint32) error {
	session.MarkContactOffline(uin)
	return h.send(session, ICQLegacySrvUserOffline, v3UINBody(uin))
}

// sendUserStatus reports the new status of a contact. A contact that the client
// shows as offline is reported as online.
func (h *GroupwareHandler) sendUserStatus(session *LegacySession, uin uint32, status uint32) error {
	if !session.MarkContactOnline(uin) {
		return h.sendUserOnline(session, uin, status)
	}
	return h.send(session, ICQLegacySrvUserStatus, v3StatusBody(uin, groupwareStatus(status)))
}

// peerAddress returns the address at which Groupware clients reach a user. Users
// of other clients are reached through the server.
func (h *GroupwareHandler) peerAddress(uin uint32) v3PeerAddress {
	peer := h.sessions.groupwarePeer(uin)
	if peer == nil {
		return v3PeerAddress{mode: v3ServerOnlyMode, version: 2}
	}
	peer.mu.RLock()
	defer peer.mu.RUnlock()
	return v3PeerAddress{
		ip: peer.Addr.IP, port: peer.TCPPort, localIP: peer.InternalIP, mode: peer.DCType,
		version: peer.DCVersion, subver: peer.DCSubversion,
	}
}

// nextMessageID returns the request id of a packet with a message. The client
// joins the parts of a long message by this number.
func (h *GroupwareHandler) nextMessageID() uint16 {
	return uint16(h.messageID.Add(1)%0x7FFF) + 1
}

// sendOnlineMessage delivers a message in a form that Groupware clients display.
func (h *GroupwareHandler) sendOnlineMessage(session *LegacySession, fromUIN uint32, msgType uint16, text string) error {
	messages := groupwareMessages(msgType, text)
	if len(messages) == 0 {
		h.logger.Debug("message type has no Groupware form", "to", session.UIN, "from", fromUIN, "type", msgType)
	}
	original := LegacyOfflineMessage{
		FromUIN: fromUIN, ToUIN: session.UIN, MsgType: msgType, Message: text, Timestamp: time.Now(),
	}
	return session.sendMessage(original, func() error {
		for _, msg := range messages {
			body := binary.LittleEndian.AppendUint16(v3UINBody(fromUIN), msg.msgType)
			body = appendGroupwareText(body, msg)
			if err := h.reply(session, h.nextMessageID(), ICQLegacySrvSysMsgOnline, body); err != nil {
				return err
			}
		}
		return nil
	})
}

// handleMessage passes on a message (0x010E, 0x0456).
func (h *GroupwareHandler) handleMessage(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType := r.uint32(), r.uint16()
	text := readGroupwareText(&r, msgType)
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.routeMessage(session, target, msgType, text)
	return nil
}

// handleSetStatus changes the status of the user (0x04D8).
func (h *GroupwareHandler) handleSetStatus(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	status := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.changeStatus(session, status)
	return nil
}

// handlePrivacyList adds users to the invisible (0x06A4) or the visible (0x06AE)
// list of the user.
func (h *GroupwareHandler) handlePrivacyList(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	invisible := pkt.Command == ICQLegacyCmdInvisibleList
	h.changeVisibility(session, func() {
		for _, uin := range uins {
			session.changePrivacyList(uin, invisible, true)
		}
	})
	if invisible {
		h.invisibleListArrived(session)
		h.releasePresence(session)
	}
	return nil
}

// handlePrivacyChange adds a user to the invisible or the visible list or
// removes one (0x06B8).
func (h *GroupwareHandler) handlePrivacyChange(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target, list, add := r.uint32(), r.uint8(), r.uint8() != 0
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.changeVisibility(session, func() { session.changePrivacyList(target, list == v3PrivacyInvisible, add) })
	return nil
}

// handleOfflineMessages sends the oldest stored messages and the end of the
// list (0x044C). A confirmation (0x0442) first deletes the messages up to the
// date in it.
func (h *GroupwareHandler) handleOfflineMessages(session *LegacySession, pkt *v3Packet) error {
	ctx := context.Background()
	if pkt.Command == ICQLegacyCmdSysMsgDoneAck {
		r := bodyReader{data: pkt.Data}
		confirmed := time.Unix(int64(r.uint32()), 0)
		if r.failed {
			h.malformed(session, pkt)
		} else if err := h.service.AckOfflineMessagesUntil(ctx, session.UIN, confirmed); err != nil {
			h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
		}
	}

	stored, err := h.service.GetOfflineMessages(ctx, session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
	}
	for _, msg := range groupwareBatch(stored) {
		for _, part := range groupwareMessages(msg.MsgType, msg.Message) {
			body := binary.LittleEndian.AppendUint32(v3UINBody(msg.FromUIN), uint32(msg.Timestamp.Unix()))
			body = appendGroupwareText(binary.LittleEndian.AppendUint16(body, part.msgType), part)
			if len(body) < groupwarePartLen {
				body = append(body, 0)
			}
			if err := h.reply(session, h.nextMessageID(), ICQLegacySrvSysMsgOffline, body); err != nil {
				return err
			}
		}
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvSysMsgDone, nil)
}

// groupwareBatch returns the oldest messages in the order of their dates. The
// client confirms them by the date of the newest one, so messages of the same
// second stay together.
func groupwareBatch(stored []LegacyOfflineMessage) []LegacyOfflineMessage {
	batch := slices.Clone(stored)
	slices.SortStableFunc(batch, func(a, b LegacyOfflineMessage) int { return a.Timestamp.Compare(b.Timestamp) })
	end := min(len(batch), groupwareOfflineBatch)
	for end > 0 && end < len(batch) && batch[end].Timestamp.Unix() == batch[end-1].Timestamp.Unix() {
		end++
	}
	return batch[:end]
}

// handleDepartmentsReq sends the department list (0x05F0).
func (h *GroupwareHandler) handleDepartmentsReq(session *LegacySession, pkt *v3Packet) error {
	body := binary.LittleEndian.AppendUint16(nil, groupwareDepartmentList)
	return h.reply(session, pkt.RequestID, ICQLegacySrvCatalog, append(body,
		groupwareDepartments(h.departments(context.Background()), session.textCharset(h.charset))...))
}

// departments returns the list of departments, which is empty after an error.
func (h *GroupwareHandler) departments(ctx context.Context) state.ICQDepartmentList {
	list, err := h.service.Departments(ctx)
	if err != nil {
		h.logger.Error("failed to get the departments", "err", err)
	}
	return list
}

// handleSearch searches the directory (0x05C8).
func (h *GroupwareHandler) handleSearch(session *LegacySession, pkt *v3Packet) error {
	var uins []uint32
	criteria, err := h.parseCriteria(session, pkt.Data)
	if err == nil {
		uins, err = h.service.SearchDirectory(context.Background(), criteria, groupwareMaxSearchResults+1)
	}
	if err != nil {
		h.logger.Debug("Groupware search failed", "uin", session.UIN, "err", err)
	}

	var more byte
	if len(uins) > groupwareMaxSearchResults {
		uins, more = uins[:groupwareMaxSearchResults], 1
	}
	for _, uin := range uins {
		info := h.userProfile(session.UIN, uin, session.textCharset(h.charset), groupwareProfileLimits)
		if info == nil {
			continue
		}
		body := v3NamesBody(v3UINBody(uin), info)
		if err := h.reply(session, pkt.RequestID, ICQLegacySrvSearchFound, body); err != nil {
			return err
		}
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvSearchDone, []byte{more})
}

// handleInfoReq sends the basic info of a user (0x0460).
func (h *GroupwareHandler) handleInfoReq(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), groupwareProfileLimits)
	if r.failed || info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvInvalidUIN, nil)
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvInfoReply, v3NamesBody(nil, info))
}

// handleFullInfoReq sends all details of a user (0x05FA) in five packets. The
// client ends the request with the last one.
func (h *GroupwareHandler) handleFullInfoReq(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), groupwareProfileLimits)
	user, err := h.service.GetFullUserInfo(context.Background(), session.UIN, target)
	if r.failed || info == nil || err != nil || user == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvUserInfoNone, nil)
	}
	for _, part := range []struct {
		command uint16
		body    []byte
	}{
		{ICQLegacySrvUserInfoBasic, v3NamesBody(nil, info)},
		{ICQLegacySrvUserInfoHome, h.homeBody(session, info, user.ICQInfo)},
		{ICQLegacySrvUserInfoHWeb, appendString(nil, info.Homepage)},
		{ICQLegacySrvUserInfoWork, h.workBody(session, user.ICQInfo.Work)},
		{ICQLegacySrvUserInfoWWeb, appendString(nil, h.field(session, user.ICQInfo.Work.WebPage, 100))},
	} {
		if err := h.reply(session, pkt.RequestID, part.command, part.body); err != nil {
			return err
		}
	}
	return nil
}

// homeBody returns the home details of a user.
func (h *GroupwareHandler) homeBody(session *LegacySession, info *LegacyUserInfo, details state.ICQInfo) []byte {
	basic, more := details.Basic, details.More
	body := appendString(nil, h.field(session, basic.Address, 60))
	body = appendString(body, info.City)
	body = appendString(body, info.State)
	body = binary.LittleEndian.AppendUint16(body, info.Country)
	body = appendString(body, info.Phone)
	body = appendString(body, h.field(session, basic.Fax, 20))
	body = appendString(body, h.field(session, basic.CellPhone, 20))
	body = binary.LittleEndian.AppendUint32(body, *info.ZIP)
	body = append(body, info.Gender)
	body = binary.LittleEndian.AppendUint16(body, info.Age)
	day, month, year := more.BirthDay, more.BirthMonth, more.BirthYear%100
	if day == 0 {
		day = groupwareNoDay
	}
	if month == 0 {
		month = groupwareNoDay
	}
	if more.BirthYear == 0 {
		year = profileNotEntered
	}
	return binary.LittleEndian.AppendUint16(append(body, day, month), year)
}

// workBody returns the work details of a user.
func (h *GroupwareHandler) workBody(session *LegacySession, work state.ICQWorkInfo) []byte {
	country := work.CountryCode
	if country == 0 {
		country = profileNotEntered
	}
	body := appendString(nil, h.field(session, work.Address, 60))
	body = appendString(body, h.field(session, work.City, 50))
	body = appendString(body, h.field(session, work.State, 3))
	body = binary.LittleEndian.AppendUint16(body, country)
	body = appendString(body, h.field(session, work.Company, 40))
	body = appendString(body, h.field(session, work.Position, 40))
	body = binary.LittleEndian.AppendUint32(body, work.DepartmentCode)
	body = appendString(body, h.field(session, work.Phone, 20))
	body = appendString(body, h.field(session, work.Fax, 20))
	body = appendString(body, h.field(session, work.Pager, 20))
	return binary.LittleEndian.AppendUint32(body, zipNumber(work.ZIPCode))
}

// storeDetails reads the stored details of the user, changes them and answers
// the request. The change returns the error of storing them.
func (h *GroupwareHandler) storeDetails(
	session *LegacySession, pkt *v3Packet, r *bodyReader, done, failed uint16,
	change func(ctx context.Context, info state.ICQInfo) error,
) error {
	ctx := context.Background()
	err := errMalformedRequest
	if !r.failed {
		var user *state.User
		if user, err = h.service.GetFullUserInfo(ctx, session.UIN, session.UIN); err == nil {
			err = change(ctx, user.ICQInfo)
		}
	}
	return h.result(session, pkt, err, done, failed)
}

// handleSetBasic stores changed basic info (0x050A).
func (h *GroupwareHandler) handleSetBasic(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	info := LegacyUserInfo{Nickname: h.text(session, &r), FirstName: h.text(session, &r), LastName: h.text(session, &r), Email: h.text(session, &r)}
	err := errMalformedRequest
	if !r.failed {
		err = h.storeBasicInfo(session.UIN, info)
	}
	return h.result(session, pkt, err, ICQLegacySrvUpdatedBasicV4, ICQLegacySrvUpdateBasicFailV4)
}

// handleSetHome stores the home details of the user (0x0582).
func (h *GroupwareHandler) handleSetHome(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	address, city, homeState := h.text(session, &r), h.text(session, &r), h.text(session, &r)
	country := r.uint16()
	phone, fax, cell := h.text(session, &r), h.text(session, &r), h.text(session, &r)
	zip, gender, age := r.uint32(), r.uint8(), r.uint16()
	day, month, year := r.uint8(), r.uint8(), r.uint16()

	return h.storeDetails(session, pkt, &r, ICQLegacySrvHomeSet, ICQLegacySrvHomeFail,
		func(ctx context.Context, info state.ICQInfo) error {
			basic, more := info.Basic, info.More
			basic.Address, basic.City, basic.State = address, city, homeState
			basic.Phone, basic.Fax, basic.CellPhone = phone, fax, cell
			basic.ZIPCode = changedZIP(basic.ZIPCode, zip)
			basic.CountryCode = country
			if country == profileNotEntered {
				basic.CountryCode = 0
			}
			if gender <= ICQLegacyGenderMale {
				more.Gender = uint16(gender)
			}
			setGroupwareBirthday(&more, day, month, year, age)
			return errors.Join(
				h.service.UpdateMoreInfo(ctx, session.UIN, more),
				h.service.UpdateBasicInfo(ctx, session.UIN, basic),
			)
		})
}

// setGroupwareBirthday stores a birthday with a year of two digits. Without a
// year, a changed age gives the year of birth.
func setGroupwareBirthday(more *state.ICQMoreInfo, day, month uint8, year, age uint16) {
	if day == groupwareNoDay {
		day = 0
	}
	if month == groupwareNoDay {
		month = 0
	}
	switch {
	case year < 100 && more.BirthYear%100 == year && more.BirthYear != 0:
		// the stored year has the same last digits and is kept with its century
	case year < 100:
		more.BirthYear = 1900 + year
	case age == 0 || age == profileNotEntered:
		more.BirthYear = 0
	default:
		user := state.User{ICQInfo: state.ICQInfo{More: *more}}
		if user.Age(time.Now) != age {
			more.BirthYear = uint16(time.Now().UTC().Year()) - age
		}
	}
	more.BirthDay, more.BirthMonth = day, month
}

// handleSetWork stores the work details of the user (0x0578). A new department
// also changes the name of the department, which other clients show. A server
// without a list of departments keeps the stored one.
func (h *GroupwareHandler) handleSetWork(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	address, city, workState := h.text(session, &r), h.text(session, &r), h.text(session, &r)
	country := r.uint16()
	company, title := h.text(session, &r), h.text(session, &r)
	department := r.uint32()
	phone, fax := h.text(session, &r), h.text(session, &r)
	pager := h.text(session, &r)
	zip := r.uint32()

	return h.storeDetails(session, pkt, &r, ICQLegacySrvWorkSet, ICQLegacySrvWorkFail,
		func(ctx context.Context, info state.ICQInfo) error {
			work := info.Work
			work.Address, work.City, work.State = address, city, workState
			work.Company, work.Position, work.Phone, work.Fax = company, title, phone, fax
			work.ZIPCode = changedZIP(work.ZIPCode, zip)
			work.CountryCode = country
			if country == profileNotEntered {
				work.CountryCode = 0
			}
			list, err := h.service.Departments(ctx)
			if err != nil {
				return err
			}
			name, known := list.Name(department)
			switch {
			case len(list.Departments) == 0:
				department = work.DepartmentCode
			case !known:
				department = 0
			}
			if department != work.DepartmentCode {
				work.Department = name
			}
			return errors.Join(
				h.service.UpdateWorkInfo(ctx, session.UIN, work),
				h.service.UpdateDepartment(ctx, session.UIN, department, pager),
			)
		})
}

// handleSetHomeWeb stores the home web page of the user (0x058C).
func (h *GroupwareHandler) handleSetHomeWeb(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	page := h.text(session, &r)
	return h.storeDetails(session, pkt, &r, ICQLegacySrvHomeWebSet, ICQLegacySrvHomeWebFail,
		func(ctx context.Context, info state.ICQInfo) error {
			info.More.HomePageAddr = page
			return h.service.UpdateMoreInfo(ctx, session.UIN, info.More)
		})
}

// handleSetWorkWeb stores the work web page of the user (0x05BE).
func (h *GroupwareHandler) handleSetWorkWeb(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	page := h.text(session, &r)
	return h.storeDetails(session, pkt, &r, ICQLegacySrvWorkWebSet, ICQLegacySrvWorkWebFail,
		func(ctx context.Context, info state.ICQInfo) error {
			info.Work.WebPage = page
			return h.service.UpdateWorkInfo(ctx, session.UIN, info.Work)
		})
}

// handleSetBoard stores the message board of the user (0x0596), which other
// clients show as the text about the user.
func (h *GroupwareHandler) handleSetBoard(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	text := h.text(session, &r)
	err := errMalformedRequest
	if !r.failed {
		err = h.service.SetNotes(context.Background(), session.UIN, text)
	}
	return h.result(session, pkt, err, ICQLegacySrvBoardSet, ICQLegacySrvBoardFail)
}

// handleGetBoard sends the message board of a user (0x05AA). The dates of the
// last change and of the last login and the address of that login are not known.
func (h *GroupwareHandler) handleGetBoard(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), groupwareProfileLimits)
	if r.failed || info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvBoardNone, nil)
	}
	body := append(appendString(nil, info.About), make([]byte, 12)...)
	return h.reply(session, pkt.RequestID, ICQLegacySrvBoard, body)
}

// handleSetAuth stores whether other users need an authorization to add this
// user (0x0514): 0 = authorization required, 1 = anyone may add.
func (h *GroupwareHandler) handleSetAuth(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	authRequired := r.uint8() == 0
	err := errMalformedRequest
	if !r.failed {
		err = h.service.SetAuthMode(context.Background(), session.UIN, authRequired)
	}
	return h.result(session, pkt, err, ICQLegacySrvAuthSet, ICQLegacySrvAuthSetFail)
}

// handleSetPassword changes the password of the user (0x049C).
func (h *GroupwareHandler) handleSetPassword(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	err := errMalformedRequest
	if !r.failed && password != "" {
		err = h.service.SetPassword(context.Background(), session.UIN, "", password)
	}
	return h.result(session, pkt, err, ICQLegacySrvPasswordChanged, ICQLegacySrvSetBasicFail)
}

// handleUnregister closes the account of the user, whose UIN and password are
// given (0x0500).
func (h *GroupwareHandler) handleUnregister(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	target, password := r.uint32(), r.string()

	ctx := context.Background()
	ok, err := false, errMalformedRequest
	if !r.failed && target == session.UIN {
		ok, err = h.service.ValidateCredentials(ctx, session.Addr, target, password)
	}
	if err == nil && ok {
		err = h.service.Unregister(ctx, target, password)
	}
	if err != nil || !ok {
		h.logger.Info("Groupware account deletion refused", "uin", session.UIN, "target", target, "err", err)
		return h.reply(session, pkt.RequestID, ICQLegacySrvUnregisterFail, v3UINBody(target))
	}
	if err := h.reply(session, pkt.RequestID, ICQLegacySrvUnregistered, v3UINBody(target)); err != nil {
		return err
	}
	h.sessions.expire([]*LegacySession{session})
	return nil
}

// handleReverseConnect asks another client to open a peer connection to this
// one (0x015E). A user who cannot be asked is reported as offline.
func (h *GroupwareHandler) handleReverseConnect(session *LegacySession, pkt *v3Packet) error {
	target, request, ok := parseV3PeerRequest(session.UIN, pkt.Data)
	if !ok {
		h.malformed(session, pkt)
		return nil
	}
	peer := h.sessions.groupwarePeer(target)
	if peer == nil || !h.sessions.isVisibleTo(peer, session.UIN) {
		return h.reply(session, pkt.RequestID, ICQLegacySrvUserOffline, v3UINBody(target))
	}
	return h.dispatcher.SendPeerRequest(peer, request)
}

// sendPeerRequest asks a client to open a peer connection (0x015E).
func (h *GroupwareHandler) sendPeerRequest(session *LegacySession, request PeerRequest) error {
	return h.send(session, ICQLegacySrvReconnect, v3PeerRequestBody(request))
}

// handleReverseConnectFailed tells the requester of a peer connection that this
// client could not open it (0x0168).
func (h *GroupwareHandler) handleReverseConnectFailed(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	requester := h.sessions.groupwarePeer(r.uint32())
	ownPort, targetPort := r.uint32(), r.uint32()
	if r.failed || requester == nil {
		return nil
	}
	return h.dispatcher.SendPeerRequestFailed(requester, session.UIN, ownPort, targetPort)
}

// sendPeerRequestFailed reports a failed peer request (0x0168).
func (h *GroupwareHandler) sendPeerRequestFailed(session *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error {
	return h.send(session, ICQLegacySrvReconnectFail, v3ReconnectFailBody(fromUIN, ownPort, targetPort))
}

// Fields of a search criterion.
var groupwareSearchFields = map[uint16]state.ICQDirectoryField{
	0: state.ICQDirectoryUIN, 1: state.ICQDirectoryNickname, 2: state.ICQDirectoryFirstName,
	3: state.ICQDirectoryLastName, 4: state.ICQDirectoryEmail, 5: state.ICQDirectoryAge,
	6: state.ICQDirectoryWorkCity, 7: state.ICQDirectoryWorkState, 8: state.ICQDirectoryWorkCountry,
	9: state.ICQDirectoryCompany, 10: state.ICQDirectoryPosition, 11: state.ICQDirectoryDepartmentCode,
	12: state.ICQDirectoryCity, 13: state.ICQDirectoryState, 14: state.ICQDirectoryCountry,
}

// parseCriteria reads the criteria of a directory search. "And" binds tighter
// than "or", so the result is a list of alternatives, each of them a list of
// criteria that must all hold.
func (h *GroupwareHandler) parseCriteria(session *LegacySession, data []byte) ([][]state.ICQDirectoryCriterion, error) {
	const and = 1
	var alternatives [][]state.ICQDirectoryCriterion
	r := bodyReader{data: data}
	for len(r.data) > 0 {
		connector, code, match := r.uint8(), r.uint16(), r.uint8()
		field, ok := groupwareSearchFields[code]
		if !ok || match > uint8(state.ICQDirectoryEndsWith) {
			return nil, fmt.Errorf("unknown search criterion: field %d, operator %d", code, match)
		}
		criterion := state.ICQDirectoryCriterion{Field: field, Match: state.ICQDirectoryMatch(match)}
		switch code {
		case 8, 11, 14:
			criterion.Value = strconv.Itoa(int(r.uint16()))
		default:
			criterion.Value = h.text(session, &r)
		}
		if r.failed {
			return nil, errMalformedRequest
		}
		if connector != and || len(alternatives) == 0 {
			alternatives = append(alternatives, nil)
		}
		last := len(alternatives) - 1
		alternatives[last] = append(alternatives[last], criterion)
	}
	return alternatives, nil
}

// authErrorSuspended is the error code of a login to a suspended account.
const authErrorSuspended = wire.LoginErrSuspendedAccount

// handleCatalogReq sends the record after the version of the client from the
// server list (0x04BA), the external programs (0x04C4) or the tips (0x04CE).
// The client asks again after each record.
func (h *GroupwareHandler) handleCatalogReq(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	body := h.nextCatalogPacket(pkt.Command, r.uint32(), groupwareCatalogClient, session.textCharset(h.charset))
	if r.failed || body == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvCatalog, body)
}

// handleUsageReport stores the usage report of the client (0x0532).
func (h *GroupwareHandler) handleUsageReport(session *LegacySession, pkt *v3Packet) error {
	h.saveUsageReport(session, pkt.Data)
	return nil
}

// handleAnnouncementsReq sends all announcements after the last one of the client
// (0x04F6).
func (h *GroupwareHandler) handleAnnouncementsReq(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	last := r.uint32()
	if r.failed {
		return nil
	}
	for _, record := range h.announcementsAfter(last) {
		if err := h.send(session, ICQLegacySrvAnnouncement, announcementBody(record, session.textCharset(h.charset))); err != nil {
			return err
		}
	}
	return nil
}
