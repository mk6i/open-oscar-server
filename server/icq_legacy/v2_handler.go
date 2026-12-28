package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

// v2MaxSearchResults is the number of users that one search returns.
const v2MaxSearchResults = 40

// v2ProfileLimits are the lengths of the input fields for user info in V2 clients.
var v2ProfileLimits = profileLimits{
	nickname: 20, name: 20, email: 60, city: 50, state: 3, phone: 40, homepage: 100, about: 255,
}

// v2CatalogClient describes the catalogs of V2 clients for Windows.
var v2CatalogClient = catalogClient{maxProgramKind: state.ICQProgramServerDocument, deletes: true}

// V2Handler handles ICQ V2 protocol packets.
type V2Handler struct {
	BaseHandler
	charset encoding.Encoding
	replies *replyCache
}

// NewV2Handler creates a new V2 protocol handler. The charset is the code page
// of the clients.
func NewV2Handler(
	sessions *LegacySessionManager,
	service LegacyService,
	sender PacketSender,
	charset encoding.Encoding,
	logger *slog.Logger,
) *V2Handler {
	return &V2Handler{
		BaseHandler: BaseHandler{sessions: sessions, service: service, sender: sender, logger: logger},
		charset:     charset,
		replies:     newReplyCache(),
	}
}

// Handle processes a V2 protocol packet.
func (h *V2Handler) Handle(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	pkt, err := parseV2Packet(packet)
	if err != nil {
		return fmt.Errorf("parsing V2 packet: %w", err)
	}
	if session != nil && session.Version != ICQLegacyVersionV2 {
		session = nil
	}

	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdGetDeps:
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdLogin:
		if session != nil && session.UIN == pkt.UIN {
			return h.sendAck(session, pkt.SeqNum)
		}
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdFirstLogin:
		return h.sender.SendPacket(addr, buildV2Packet(ICQLegacySrvAck, pkt.SeqNum, nil))
	}

	if session == nil {
		if pkt.Command == ICQLegacyCmdAck || pkt.Command == ICQLegacyCmdLogoff {
			return nil
		}
		return h.sendNotConnected(addr)
	}
	if pkt.UIN != session.UIN {
		h.logger.Warn("dropping V2 packet: UIN does not match session",
			"session_uin", session.UIN, "packet_uin", pkt.UIN, "addr", addr.String())
		return nil
	}
	session.UpdateActivity()

	switch pkt.Command {
	case ICQLegacyCmdAck:
		session.acknowledge(pkt.SeqNum)
		return nil
	case ICQLegacyCmdLogoff:
		h.logger.Info("logout", "uin", session.UIN)
		h.sessions.expire([]*LegacySession{session})
		return nil
	}

	if err := h.sendAck(session, pkt.SeqNum); err != nil {
		return err
	}
	if !session.markSeen(pkt.SeqNum) {
		return nil
	}
	if handler := h.command(pkt.Command); handler != nil {
		return handler(session, pkt)
	}
	return nil
}

// command returns the handler of a command, or nil for a command that needs
// only an acknowledgment.
func (h *V2Handler) command(command uint16) func(*LegacySession, *v2Packet) error {
	switch command {
	case ICQLegacyCmdContactList:
		return h.handleContactList
	case ICQLegacyCmdUserAdd:
		return h.handleUserAdd
	case ICQLegacyCmdThruServer, ICQLegacyCmdAuthorize:
		return h.handleMessage
	case ICQLegacyCmdSetStatus:
		return h.handleSetStatus
	case ICQLegacyCmdSysMsgReq:
		return h.handleOfflineMsgReq
	case ICQLegacyCmdSysMsgDoneAck:
		return h.handleOfflineMsgAck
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
	case ICQLegacyCmdReconnect:
		return h.handleReverseConnect
	case ICQLegacyCmdReconnectFail:
		return h.handleReverseConnectFailed
	case ICQLegacyCmdGetServers, ICQLegacyCmdGetPrograms, ICQLegacyCmdGetTips:
		return h.handleCatalogReq
	case ICQLegacyCmdWatchSignup, ICQLegacyCmdAddMeAtSignup:
		return h.handleSignupWatchReq
	case ICQLegacyCmdGetAnnounce:
		return h.handleAnnouncementsReq
	case ICQLegacyCmdUsageReport:
		return h.handleUsageReport
	}
	return nil
}

// sendAck acknowledges a client packet.
func (h *V2Handler) sendAck(session *LegacySession, seqNum uint16) error {
	return h.sender.SendToSession(session, buildV2Packet(ICQLegacySrvAck, seqNum, nil))
}

// sendNotConnected tells a client that it has no session (0x00F0).
func (h *V2Handler) sendNotConnected(addr *net.UDPAddr) error {
	return h.sender.SendPacket(addr, buildV2Packet(ICQLegacySrvNotConnected, 0, nil))
}

// sendKick ends the session of a client (0x0028).
func (h *V2Handler) sendKick(session *LegacySession) error {
	return h.sender.SendPacket(session.Addr, buildV2Packet(ICQLegacySrvSetOffline, 0, v2UINBody(session.UIN)))
}

// send sends a numbered packet to a session.
func (h *V2Handler) send(session *LegacySession, command uint16, body []byte) error {
	return h.sender.SendToSession(session, buildV2Packet(command, session.NextServerSeqNum(), body))
}

// bounce returns a request to the client, which then reports it as failed.
func (h *V2Handler) bounce(session *LegacySession, pkt *v2Packet) error {
	return h.send(session, ICQLegacySrvBounce, pkt.raw)
}

// text reads a string in the code page of the client.
func (h *V2Handler) text(session *LegacySession, r *bodyReader) string {
	return decodeLegacyText(session.textCharset(h.charset), r.string())
}

// handleBeforeLogin processes a request that needs no session. A repeated copy
// gets the same reply without being executed again.
func (h *V2Handler) handleBeforeLogin(addr *net.UDPAddr, pkt *v2Packet) error {
	if err := h.sender.SendPacket(addr, buildV2Packet(ICQLegacySrvAck, pkt.SeqNum, nil)); err != nil {
		return err
	}

	ctx := context.Background()
	var session *LegacySession
	var requestID uint16
	reply := h.replies.once(addr.String()+"/"+string(pkt.raw), func() []byte {
		switch pkt.Command {
		case ICQLegacyCmdRegNewUser:
			return h.register(ctx, addr, pkt)
		case ICQLegacyCmdGetDeps:
			return h.checkPassword(ctx, addr, pkt)
		}
		var refusal []byte
		session, requestID, refusal = h.login(ctx, addr, pkt)
		return refusal
	})
	if session != nil {
		return h.completeLogin(session, requestID)
	}
	if reply == nil {
		return nil
	}
	return h.sender.SendPacket(addr, reply)
}

// register creates an account (0x03FC) and returns the reply with its UIN.
func (h *V2Handler) register(ctx context.Context, addr *net.UDPAddr, pkt *v2Packet) []byte {
	r := bodyReader{data: pkt.Data}
	requestID, password := r.uint16(), r.string()
	failed := buildV2Packet(ICQLegacySrvRegistrationFail, 0, v2ReplyBody(requestID))
	if r.failed || password == "" {
		h.logger.Debug("malformed V2 registration", "addr", addr.String())
		return failed
	}
	uin, err := h.service.RegisterNewUser(ctx, "", "", "", "", password)
	if err != nil {
		h.logger.Info("V2 registration refused", "addr", addr.String(), "err", err)
		return failed
	}
	return buildV2Packet(ICQLegacySrvNewUIN, 0, v2UINReplyBody(requestID, uin))
}

// checkPassword checks the password of an existing account (0x03F2) before the
// client logs in, and returns the reply. The Macintosh client sends no build
// number after the password.
func (h *V2Handler) checkPassword(ctx context.Context, addr *net.UDPAddr, pkt *v2Packet) []byte {
	r := bodyReader{data: pkt.Data}
	requestID, uin, password := r.uint16(), r.uint32(), r.string()
	command := ICQLegacySrvPasswordWrong
	if r.failed {
		h.logger.Debug("malformed V2 password check", "addr", addr.String())
	} else if ok, err := h.service.ValidateCredentials(ctx, addr, uin, password); err != nil {
		h.logger.Error("V2 password check failed", "uin", uin, "err", err)
	} else if ok {
		command = ICQLegacySrvUserDepsList
	}
	return buildV2Packet(command, 0, v2UINReplyBody(requestID, uin))
}

// login checks a login request (0x03E8) and creates its session. When the login
// is refused, it returns the refusal instead of a session.
func (h *V2Handler) login(ctx context.Context, addr *net.UDPAddr, pkt *v2Packet) (session *LegacySession, requestID uint16, refusal []byte) {
	login, ok := parseV2Login(pkt.Data)
	refusal = buildV2Packet(ICQLegacySrvWrongPasswd, 0, v2ReplyBody(login.requestID))
	if !ok {
		h.logger.Debug("malformed V2 login", "uin", pkt.UIN, "addr", addr.String())
		return nil, login.requestID, refusal
	}
	if h.sessions.refusesReturn(pkt.UIN, login.localIP, login.port) {
		return nil, login.requestID, buildV2Packet(ICQLegacySrvBusy, 0, nil)
	}
	status := v2LoginStatus(login)

	result, err := h.service.AuthenticateUser(ctx, addr, AuthRequest{
		UIN:      pkt.UIN,
		Password: login.password,
		Status:   status,
		TCPPort:  login.port,
		Version:  ICQLegacyVersionV2,
	})
	if err != nil {
		h.logger.Error("V2 authentication error", "uin", pkt.UIN, "err", err)
		return nil, login.requestID, refusal
	}
	if !result.Success {
		h.logger.Info("V2 login refused", "uin", pkt.UIN, "error_code", result.ErrorCode)
		return nil, login.requestID, refusal
	}

	session, err = h.sessions.CreateSession(pkt.UIN, addr, ICQLegacyVersionV2, result.oscarSession)
	if err != nil {
		h.logger.Error("failed to create V2 session", "uin", pkt.UIN, "err", err)
		return nil, login.requestID, refusal
	}
	session.markSeen(pkt.SeqNum)
	session.SetStatus(status)
	session.setSurvey(login.flags)
	session.SetDirectConnectionInfo(login.port, login.localIP, login.peerVer, login.mode)
	session.mu.Lock()
	session.DCSubversion, session.ClientBuild = login.peerSubver, login.build
	session.mu.Unlock()
	return session, login.requestID, nil
}

// v2LoginStatus returns the status in a login request. The Java client leaves
// out the bits that it adds to the same status in a status change.
func v2LoginStatus(login v2Login) uint32 {
	if login.flags>>16 == v2BuildJava {
		switch login.status {
		case 0x02:
			return 0x13
		case 0x04:
			return 0x05
		case 0x10:
			return 0x11
		}
	}
	return login.status
}

// completeLogin sends the login reply and tells the contacts of the user.
func (h *V2Handler) completeLogin(session *LegacySession, requestID uint16) error {
	words := v2LoginWords
	if !v2IsMac(session) {
		words[0] = h.newestCatalogID(state.ICQCatalogServers, v2CatalogClient)
		words[1] = h.newestCatalogID(state.ICQCatalogAnnouncements, v2CatalogClient)
		words[2] = h.newestCatalogID(state.ICQCatalogPrograms, v2CatalogClient)
		words[3] = h.newestCatalogID(state.ICQCatalogTips, v2CatalogClient)
	}
	body := v2LoginReplyBody(session.UIN, session.Addr.IP, requestID, words)
	if err := h.send(session, ICQLegacySrvHello, body); err != nil {
		return err
	}
	h.logger.Info("V2 login successful", "uin", session.UIN, "session_id", session.SessionID)
	h.announceLogin(session)
	return nil
}

// handleContactList adds contacts to the list of the session (0x0406) and
// reports those that are online. Clients send a long list in several packets
// and expect one end-of-list reply for each.
func (h *V2Handler) handleContactList(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.logger.Debug("malformed V2 contact list", "uin", session.UIN)
	}
	session.AddContacts(uins)

	result, err := h.service.ProcessContactList(context.Background(), session.Instance, ContactListRequest{
		UIN:      session.UIN,
		Contacts: uins,
	})
	if err != nil {
		h.logger.Error("failed to process V2 contact list", "uin", session.UIN, "err", err)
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
	return h.send(session, ICQLegacySrvUserListDone, v2UINBody(session.UIN))
}

// handleUserAdd adds one contact to the list of the session (0x053C) and
// reports it when it is online.
func (h *V2Handler) handleUserAdd(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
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
func (h *V2Handler) sendAuthNeeded(session *LegacySession, uin uint32) error {
	return h.send(session, ICQLegacySrvAuthNeeded, v2UINBody(uin))
}

// sendUserOnline reports a contact as online. The address is sent only for a
// contact that also uses V2, because peer connections differ between versions.
func (h *V2Handler) sendUserOnline(session *LegacySession, uin uint32, status uint32) error {
	session.MarkContactOnline(uin)
	status = v2Status(status) &^ ICQLegacyStatusInvisible
	return h.send(session, ICQLegacySrvUserOnline, v2UserOnlineBody(uin, status, h.peerAddress(uin)))
}

// sendUserOffline reports a contact as offline.
func (h *V2Handler) sendUserOffline(session *LegacySession, uin uint32) error {
	session.MarkContactOffline(uin)
	return h.send(session, ICQLegacySrvUserOffline, v2UINBody(uin))
}

// sendUserStatus reports the new status of a contact. The client ignores a
// status change of a contact that it shows as offline, so such a contact is
// reported as online.
func (h *V2Handler) sendUserStatus(session *LegacySession, uin uint32, status uint32) error {
	if !session.MarkContactOnline(uin) {
		return h.sendUserOnline(session, uin, status)
	}
	return h.send(session, ICQLegacySrvUserStatus, v2StatusBody(uin, v2Status(status)&^ICQLegacyStatusInvisible))
}

// peerAddress returns the address at which V2 clients reach a user.
func (h *V2Handler) peerAddress(uin uint32) v2PeerAddress {
	peer := h.sessions.directPeer(uin, ICQLegacyVersionV2)
	if peer == nil {
		return v2PeerAddress{mode: v2UnreachableMode, version: 2}
	}
	endpoint := h.sessions.endpointOf(peer)
	peer.mu.RLock()
	defer peer.mu.RUnlock()
	return v2PeerAddress{
		ip: endpoint.ip, port: endpoint.port, localIP: endpoint.localIP, mode: endpoint.mode,
		version: peer.DCVersion, subver: peer.DCSubversion,
	}
}

// v2IsMac reports whether a session belongs to the Macintosh client.
func v2IsMac(session *LegacySession) bool {
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.ClientBuild>>16 == v2ClientTypeMac
}

// sendOnlineMessage delivers a message in a form that V2 clients display.
func (h *V2Handler) sendOnlineMessage(session *LegacySession, fromUIN uint32, msgType uint16, text string) error {
	messages := v2Messages(msgType, text, v2IsMac(session))
	if len(messages) == 0 {
		h.logger.Debug("message type has no V2 form", "to", session.UIN, "from", fromUIN, "type", msgType)
	}
	original := LegacyOfflineMessage{
		FromUIN: fromUIN, ToUIN: session.UIN, MsgType: msgType, Message: text, Timestamp: time.Now(),
	}
	return session.sendMessage(original, func() error {
		for _, msg := range messages {
			if err := h.send(session, ICQLegacySrvSysMsgOnline, v2MessageBody(fromUIN, msg)); err != nil {
				return err
			}
		}
		return nil
	})
}

// handleMessage passes on a message (0x010E, 0x0456). The Macintosh client
// doubles every apostrophe in URL messages and authorization requests.
func (h *V2Handler) handleMessage(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType, text := r.uint32(), r.uint16(), r.string()
	if r.failed {
		h.logger.Debug("malformed V2 message", "uin", session.UIN)
		return nil
	}
	switch msgType &^ multiRecipientFlag {
	case ICQLegacyMsgURL, ICQLegacyMsgAuthReq:
		if v2IsMac(session) {
			text = strings.ReplaceAll(text, "''", "'")
		}
	}
	h.routeMessage(session, target, msgType, text)
	return nil
}

// handleSetStatus changes the status of the user (0x04D8).
func (h *V2Handler) handleSetStatus(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	status := r.uint32()
	if !r.failed {
		h.changeStatus(session, status)
	}
	return nil
}

// handleOfflineMsgReq sends the stored messages (0x044C). They are deleted when
// the client confirms the end of the list.
func (h *V2Handler) handleOfflineMsgReq(session *LegacySession, _ *v2Packet) error {
	stored, err := h.service.GetOfflineMessages(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
		return nil
	}
	if len(stored) == 0 {
		return nil
	}
	mac := v2IsMac(session)
	for _, msg := range stored {
		for _, part := range v2Messages(msg.MsgType, msg.Message, mac) {
			body := v2OfflineMessageBody(msg.FromUIN, msg.Timestamp, part)
			if err := h.send(session, ICQLegacySrvSysMsgOffline, body); err != nil {
				return err
			}
		}
	}
	return h.send(session, ICQLegacySrvSysMsgDone, nil)
}

// handleOfflineMsgAck deletes the stored messages after their delivery (0x0442).
func (h *V2Handler) handleOfflineMsgAck(session *LegacySession, _ *v2Packet) error {
	if err := h.service.AckOfflineMessages(context.Background(), session.UIN); err != nil {
		h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
	}
	return nil
}

// handleSearchUIN searches for a user by UIN (0x041A).
func (h *V2Handler) handleSearchUIN(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, target := r.uint16(), r.uint32()
	if r.failed {
		return h.bounce(session, pkt)
	}
	return h.sendSearchResults(session, requestID, []uint32{target})
}

// handleSearchUser searches for users by name or email address (0x0424).
func (h *V2Handler) handleSearchUser(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID := r.uint16()
	nick, first, last, email := h.text(session, &r), h.text(session, &r), h.text(session, &r), h.text(session, &r)
	if r.failed {
		return h.bounce(session, pkt)
	}
	results, err := h.service.SearchByName(context.Background(), session.UIN, nick, first, last, email)
	if err != nil {
		h.logger.Debug("V2 search failed", "uin", session.UIN, "err", err)
	}
	uins := make([]uint32, 0, len(results))
	for _, result := range results {
		uins = append(uins, result.UIN)
	}
	return h.sendSearchResults(session, requestID, uins)
}

// sendSearchResults sends the users that exist, then the end of the search with
// a byte that is 1 when there were more results.
func (h *V2Handler) sendSearchResults(session *LegacySession, requestID uint16, uins []uint32) error {
	var tooMany byte
	if len(uins) > v2MaxSearchResults {
		uins, tooMany = uins[:v2MaxSearchResults], 1
	}
	for _, uin := range uins {
		info := h.userProfile(session.UIN, uin, session.textCharset(h.charset), v2ProfileLimits)
		if info == nil {
			continue
		}
		if err := h.send(session, ICQLegacySrvSearchFound, v2BasicInfoBody(requestID, info)); err != nil {
			return err
		}
	}
	return h.send(session, ICQLegacySrvSearchDone, append(v2ReplyBody(requestID), tooMany))
}

// handleInfoReq sends the basic info of a user (0x0460).
func (h *V2Handler) handleInfoReq(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, target := r.uint16(), r.uint32()
	if r.failed {
		return h.bounce(session, pkt)
	}
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), v2ProfileLimits)
	if info == nil {
		return h.send(session, ICQLegacySrvInvalidUIN, v2ReplyBody(requestID))
	}
	return h.send(session, ICQLegacySrvInfoReply, v2BasicInfoBody(requestID, info))
}

// handleExtInfoReq sends the extended info of a user (0x046A).
func (h *V2Handler) handleExtInfoReq(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, target := r.uint16(), r.uint32()
	if r.failed {
		return h.bounce(session, pkt)
	}
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), v2ProfileLimits)
	if info == nil {
		return h.send(session, ICQLegacySrvNoExtInfo, v2ReplyBody(requestID))
	}
	return h.send(session, ICQLegacySrvExtInfoReply, v2ExtInfoBody(requestID, info))
}

// basicInfo reads the names and the email address of the user.
func (h *V2Handler) basicInfo(session *LegacySession, r *bodyReader) LegacyUserInfo {
	return LegacyUserInfo{Nickname: h.text(session, r), FirstName: h.text(session, r), LastName: h.text(session, r), Email: h.text(session, r)}
}

// reply answers a request with one of two commands and logs the error of a
// failed request.
func (h *V2Handler) reply(session *LegacySession, requestID uint16, err error, done, failed uint16) error {
	if err != nil {
		h.logger.Error("V2 request failed", "uin", session.UIN, "reply", fmt.Sprintf("0x%04X", failed), "err", err)
		return h.send(session, failed, v2ReplyBody(requestID))
	}
	return h.send(session, done, v2ReplyBody(requestID))
}

// handleRegisterBasic stores the basic info and the authorization mode of a new
// user (0x04A6).
func (h *V2Handler) handleRegisterBasic(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, info := r.uint16(), h.basicInfo(session, &r)
	authRequired := r.uint8() == 0
	if r.failed {
		return h.bounce(session, pkt)
	}
	err := errors.Join(
		h.storeBasicInfo(session.UIN, info),
		h.service.SetAuthMode(context.Background(), session.UIN, authRequired),
	)
	return h.reply(session, requestID, err, ICQLegacySrvUpdatedBasic, ICQLegacySrvSetBasicFail)
}

// handleSetBasic stores changed basic info (0x050A).
func (h *V2Handler) handleSetBasic(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, info := r.uint16(), h.basicInfo(session, &r)
	if r.failed {
		return h.bounce(session, pkt)
	}
	err := h.storeBasicInfo(session.UIN, info)
	return h.reply(session, requestID, err, ICQLegacySrvUpdatedBasicV4, ICQLegacySrvUpdateBasicFailV4)
}

// handleUpdateDetail stores the extended info of the user (0x04B0). The
// Macintosh client doubles every apostrophe in the last field.
func (h *V2Handler) handleUpdateDetail(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID := r.uint16()
	info := LegacyUserInfo{
		City:     h.text(session, &r),
		Country:  r.uint16(),
		TimeZone: r.uint8(),
		State:    h.text(session, &r),
		Age:      r.uint16(),
		Gender:   r.uint8(),
		Phone:    h.text(session, &r),
		Homepage: h.text(session, &r),
		About:    h.text(session, &r),
	}
	if r.failed {
		return h.bounce(session, pkt)
	}
	if v2IsMac(session) {
		info.About = strings.ReplaceAll(info.About, "''", "'")
	}
	err := h.storeExtInfo(session.UIN, info)
	return h.reply(session, requestID, err, ICQLegacySrvUpdatedDetail, ICQLegacySrvUpdateDetailFail)
}

// handleSetAuth stores whether other users need an authorization to add this
// user (0x0514): 0 = authorization required, 1 = anyone may add.
func (h *V2Handler) handleSetAuth(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, authRequired := r.uint16(), r.uint8() == 0
	if r.failed {
		return h.bounce(session, pkt)
	}
	err := h.service.SetAuthMode(context.Background(), session.UIN, authRequired)
	return h.reply(session, requestID, err, ICQLegacySrvAuthSet, ICQLegacySrvAuthSetFail)
}

// handleSetPassword changes the password of the user (0x049C). A refused
// request is returned to the client, which has no other failure reply.
func (h *V2Handler) handleSetPassword(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, password := r.uint16(), r.string()
	if r.failed || password == "" {
		return h.bounce(session, pkt)
	}
	if err := h.service.SetPassword(context.Background(), session.UIN, "", password); err != nil {
		h.logger.Info("V2 password change refused", "uin", session.UIN, "err", err)
		return h.bounce(session, pkt)
	}
	return h.send(session, ICQLegacySrvPasswordChanged, v2ReplyBody(requestID))
}

// handleUnregister closes the account whose UIN and password are given
// (0x0500), which may be another one than that of the session. Wrong passwords
// count as failed logins from the address of the client.
func (h *V2Handler) handleUnregister(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requestID, target, password := r.uint16(), r.uint32(), r.string()
	if r.failed {
		return h.bounce(session, pkt)
	}

	ctx := context.Background()
	ok, err := h.service.ValidateCredentials(ctx, session.Addr, target, password)
	if err == nil && ok {
		err = h.service.Unregister(ctx, target, password)
	}
	if err != nil || !ok {
		h.logger.Info("V2 account deletion refused", "uin", session.UIN, "target", target, "err", err)
		body := binary.LittleEndian.AppendUint32(v2ReplyBody(requestID), 0)
		return h.send(session, ICQLegacySrvUnregisterFail, body)
	}

	if err := h.send(session, ICQLegacySrvUnregistered, v2ReplyBody(requestID)); err != nil {
		return err
	}
	if deleted := h.sessions.GetSession(target); deleted != nil {
		h.sessions.expire([]*LegacySession{deleted})
	}
	return nil
}

// handleReverseConnect asks another client to open a peer connection to this
// one (0x015E). The requester waits without a time limit, so a request that
// cannot be passed on is answered with a failure.
func (h *V2Handler) handleReverseConnect(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	request := PeerRequest{
		FromUIN: session.UIN, IP: r.uint32(), Port: r.uint32(), Mode: r.uint8(),
		TargetPort: r.uint32(), OwnPort: r.uint32(), Version: r.uint16(),
	}
	if r.failed {
		h.logger.Debug("malformed V2 connection request", "uin", session.UIN)
		return nil
	}
	peer := h.sessions.directPeer(target, ICQLegacyVersionV2)
	if peer != nil && h.sessions.isVisibleTo(peer, session.UIN) {
		err := h.dispatcher.SendPeerRequest(peer, h.sessions.relayedRequest(peer, request))
		if err == nil {
			return nil
		}
		h.logger.Debug("failed to pass on V2 peer request", "uin", session.UIN, "to", target, "err", err)
	}
	return h.sendPeerRequestFailed(session, target, request.OwnPort, request.TargetPort)
}

// sendPeerRequest asks a client to open a peer connection (0x015E). The
// Macintosh client does not support it.
func (h *V2Handler) sendPeerRequest(session *LegacySession, request PeerRequest) error {
	if v2IsMac(session) {
		return errNoPeerRequests
	}
	return h.send(session, ICQLegacySrvReconnect, v2PeerRequestBody(session.UIN, request))
}

// handleReverseConnectFailed tells the requester of a peer connection that this
// client could not open it (0x0168).
func (h *V2Handler) handleReverseConnectFailed(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	requester := h.sessions.directPeer(r.uint32(), ICQLegacyVersionV2)
	ownPort, targetPort := r.uint32(), r.uint32()
	if r.failed || requester == nil {
		return nil
	}
	return h.dispatcher.SendPeerRequestFailed(requester, session.UIN, ownPort, targetPort)
}

// sendPeerRequestFailed reports a failed peer request (0x0168).
func (h *V2Handler) sendPeerRequestFailed(session *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error {
	return h.send(session, ICQLegacySrvReconnectFail, v2ReconnectFailBody(fromUIN, ownPort, targetPort))
}

// handleCatalogReq sends the record after the version of the client from the
// server list (0x04BA), the external programs (0x04C4) or the tips (0x04CE).
// The client asks again after each record.
func (h *V2Handler) handleCatalogReq(session *LegacySession, pkt *v2Packet) error {
	if v2IsMac(session) {
		return nil
	}
	r := bodyReader{data: pkt.Data}
	body := h.nextCatalogPacket(pkt.Command, r.uint32(), v2CatalogClient, session.textCharset(h.charset))
	if r.failed || body == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvCatalog, body)
}

// handleUsageReport stores the usage report of the client (0x0532).
func (h *V2Handler) handleUsageReport(session *LegacySession, pkt *v2Packet) error {
	h.saveUsageReport(session, pkt.Data)
	return nil
}

// handleSignupWatchReq stores a request about a person who is not registered yet
// (0x0474, 0x047E).
func (h *V2Handler) handleSignupWatchReq(session *LegacySession, pkt *v2Packet) error {
	h.handleSignupWatch(session, pkt.Command, pkt.Data)
	return nil
}

// handleAnnouncementsReq sends all announcements after the last one of the client
// (0x04F6).
func (h *V2Handler) handleAnnouncementsReq(session *LegacySession, pkt *v2Packet) error {
	r := bodyReader{data: pkt.Data}
	last := r.uint32()
	if r.failed || v2IsMac(session) {
		return nil
	}
	for _, record := range h.announcementsAfter(last) {
		if err := h.send(session, ICQLegacySrvAnnouncement, announcementBody(record, session.textCharset(h.charset))); err != nil {
			return err
		}
	}
	return nil
}
