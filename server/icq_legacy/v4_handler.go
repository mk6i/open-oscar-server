package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	// v4MaxSearchResults is the number of users that one search returns.
	v4MaxSearchResults = 40
	// v4UnnumberedSeqNum is the sequence number of packets that the client
	// handles without counting them.
	v4UnnumberedSeqNum uint16 = 0xFFFF
	// v4InvisibleListFollows is a login status flag of a client that sends an
	// invisible list after the login.
	v4InvisibleListFollows uint32 = 0x00100000
	// v4ServerOnlyMode is the connection mode of a contact that is reached only
	// through the server.
	v4ServerOnlyMode uint8 = 6
	// v4ServerOnlyPeerVersion is the version of the peer protocol that is reported
	// for such a contact.
	v4ServerOnlyPeerVersion uint16 = 3
	// v4FullContactList is the number of contacts in every packet of a contact
	// list except the last one.
	v4FullContactList = 100
	// v4PrivacyInvisible is the list number of the invisible list, all others
	// mean the visible list.
	v4PrivacyInvisible uint8 = 1
	// v4BuildCE is the build number of the client for Windows CE, which has no
	// connections to other clients.
	v4BuildCE uint16 = 100
	// v4MinPeerEncrypted is the first version of the peer protocol with encrypted
	// packets.
	v4MinPeerEncrypted uint16 = 4
)

// v4LoginWords are the 16-bit values of the login reply after the address. The
// first four and the last are the newest ids of the server list, the system
// messages, the external applications, the tips and the random chat groups.
// With 0 the client requests none of them.
var v4LoginWords = [11]uint16{
	0, 0, 0, 0,
	120, // time limit for a reply (s)
	0,   // delay of the first requests (s)
	45,  // interval between keepalives (s)
	5,   // time limit for the acknowledgment of a keepalive (s)
	10,  // time after which a packet is sent again (s)
	5,   // number of repetitions before the client disconnects
	0,
}

// v4ProfileLimits are the lengths of the input fields for user info in V4 clients.
var v4ProfileLimits = profileLimits{
	nickname: 20, name: 20, email: 60, city: 50, state: 3, phone: 20, homepage: 100, about: 255,
}

// v4CatalogClient describes the catalogs of V4 clients for Windows 95 and NT.
var v4CatalogClient = catalogClient{maxProgramKind: state.ICQProgramServerPlain, deletes: true, hasPrograms: true}

// V4Handler handles packets of ICQ 98a clients from release 1.07 on and of the
// client for Windows CE.
type V4Handler struct {
	BaseHandler
	charset encoding.Encoding
	replies *replyCache
}

// NewV4Handler creates a new V4 protocol handler. The charset is the code page
// of the clients.
func NewV4Handler(
	sessions *LegacySessionManager,
	service LegacyService,
	sender PacketSender,
	charset encoding.Encoding,
	logger *slog.Logger,
) *V4Handler {
	return &V4Handler{
		BaseHandler: BaseHandler{sessions: sessions, service: service, sender: sender, logger: logger},
		charset:     charset,
		replies:     newReplyCache(),
	}
}

// Handle processes a V4 protocol packet.
func (h *V4Handler) Handle(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	pkt, err := parseV4Packet(packet)
	if err != nil {
		return fmt.Errorf("parsing V4 packet: %w", err)
	}
	if session != nil && session.Version != ICQLegacyVersionV4 {
		session = nil
	}

	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdGetDeps:
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdLogin:
		if session != nil && session.UIN == pkt.UIN {
			return h.sendAck(addr, pkt)
		}
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdFirstLogin:
		return h.sendAck(addr, pkt)
	}

	if session == nil {
		if pkt.Command == ICQLegacyCmdAck || pkt.Command == ICQLegacyCmdLogoff {
			return nil
		}
		return h.sendNotConnected(addr)
	}
	if pkt.UIN != session.UIN {
		h.logger.Warn("dropping V4 packet: UIN does not match session",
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

	if err := h.sendAck(addr, pkt); err != nil {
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
func (h *V4Handler) command(command uint16) func(*LegacySession, *v4Packet) error {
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
	case ICQLegacyCmdGetServers, ICQLegacyCmdGetPrograms, ICQLegacyCmdGetTips, ICQLegacyCmdGetChatGroups:
		return h.handleCatalogReq
	case ICQLegacyCmdWatchSignup, ICQLegacyCmdAddMeAtSignup:
		return h.handleSignupWatchReq
	case ICQLegacyCmdGetAnnounce:
		return h.handleAnnouncementsReq
	case ICQLegacyCmdUsageReport:
		return h.handleUsageReport
	case ICQLegacyCmdRandomSet:
		return h.handleRandomSet
	case ICQLegacyCmdRandomFind:
		return h.handleRandomFind
	}
	return nil
}

// sendAck acknowledges a client packet.
func (h *V4Handler) sendAck(addr *net.UDPAddr, pkt *v4Packet) error {
	return h.sender.SendPacket(addr, buildV4Packet(ICQLegacySrvAck, pkt.SeqNum, 0, pkt.UIN, nil))
}

// sendNotConnected tells a client that it has no session (0x00F0).
func (h *V4Handler) sendNotConnected(addr *net.UDPAddr) error {
	return h.sender.SendPacket(addr, buildV4Packet(ICQLegacySrvNotConnected, v4UnnumberedSeqNum, 0, 0, nil))
}

// sendKick ends the session of a client (0x0028).
func (h *V4Handler) sendKick(session *LegacySession) error {
	return h.sender.SendPacket(session.Addr,
		buildV4Packet(ICQLegacySrvSetOffline, v4UnnumberedSeqNum, 0, session.UIN, nil))
}

// reply answers the request with the given id with a numbered packet.
func (h *V4Handler) reply(session *LegacySession, requestID uint16, command uint16, body []byte) error {
	return h.sender.SendToSession(session,
		buildV4Packet(command, session.NextServerSeqNum(), requestID, session.UIN, body))
}

// send sends a numbered packet that answers no request.
func (h *V4Handler) send(session *LegacySession, command uint16, body []byte) error {
	return h.reply(session, 0, command, body)
}

// result answers a request with one of two commands and an empty body, and logs
// the error of a failed request.
func (h *V4Handler) result(session *LegacySession, pkt *v4Packet, err error, done, failed uint16) error {
	if err != nil {
		h.logger.Error("V4 request failed", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command), "err", err)
		return h.reply(session, pkt.RequestID, failed, nil)
	}
	return h.reply(session, pkt.RequestID, done, nil)
}

// malformed logs a request whose body ends too early.
func (h *V4Handler) malformed(session *LegacySession, pkt *v4Packet) {
	h.logger.Debug("malformed V4 request", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command))
}

// text reads a string in the code page of the client.
func (h *V4Handler) text(session *LegacySession, r *bodyReader) string {
	return decodeLegacyText(session.textCharset(h.charset), r.string())
}

// handleBeforeLogin processes a request that needs no session. A repeated copy
// gets the same reply without being executed again. Copies have the same request
// id, but may differ in the checkcode, the sequence number and optional fields.
func (h *V4Handler) handleBeforeLogin(addr *net.UDPAddr, pkt *v4Packet) error {
	if err := h.sendAck(addr, pkt); err != nil {
		return err
	}

	ctx := context.Background()
	var login *v4Login
	var session *LegacySession
	reply := h.replies.once(fmt.Sprintf("%s/%d/%d/%d", addr, pkt.Command, pkt.RequestID, pkt.UIN), func() []byte {
		switch pkt.Command {
		case ICQLegacyCmdRegNewUser:
			return h.register(ctx, addr, pkt)
		case ICQLegacyCmdGetDeps:
			return h.checkPassword(ctx, addr, pkt)
		}
		var refusal []byte
		login, session, refusal = h.login(ctx, addr, pkt)
		return refusal
	})
	if session != nil {
		return h.completeLogin(session, login, pkt.RequestID)
	}
	if reply == nil {
		return nil
	}
	return h.sender.SendPacket(addr, reply)
}

// register creates an account (0x03FC) and returns the reply, whose header has
// the new UIN.
func (h *V4Handler) register(ctx context.Context, addr *net.UDPAddr, pkt *v4Packet) []byte {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	failed := buildV4Packet(ICQLegacySrvRegistrationFail, v4UnnumberedSeqNum, pkt.RequestID, 0, nil)
	if r.failed || password == "" {
		h.logger.Debug("malformed V4 registration", "addr", addr.String())
		return failed
	}
	uin, err := h.service.RegisterNewUser(ctx, "", "", "", "", password)
	if err != nil {
		h.logger.Info("V4 registration refused", "addr", addr.String(), "err", err)
		return failed
	}
	return buildV4Packet(ICQLegacySrvNewUIN, v4UnnumberedSeqNum, pkt.RequestID, uin, nil)
}

// checkPassword checks the password of an existing account (0x03F2) before the
// client logs in, and returns the reply.
func (h *V4Handler) checkPassword(ctx context.Context, addr *net.UDPAddr, pkt *v4Packet) []byte {
	r := bodyReader{data: pkt.Data}
	uin, password := r.uint32(), r.string()
	command := ICQLegacySrvPasswordWrong
	if r.failed {
		h.logger.Debug("malformed V4 password check", "addr", addr.String())
	} else if ok, err := h.service.ValidateCredentials(ctx, addr, uin, password); err != nil {
		h.logger.Error("V4 password check failed", "uin", uin, "err", err)
	} else if ok {
		command = ICQLegacySrvUserDepsList
	}
	return buildV4Packet(command, v4UnnumberedSeqNum, pkt.RequestID, uin, nil)
}

// v4Login is the body of a login request (0x03E8).
type v4Login struct {
	port       uint32
	password   string
	build      uint16
	localIP    uint32 // in network byte order when written little-endian
	mode       uint8
	status     uint32
	peerVer    uint16
	peerSubver uint16
	survey     uint32 // answers to a survey during the installation
}

// parseV4Login reads a login request.
func parseV4Login(data []byte) (login *v4Login, ok bool) {
	r := bodyReader{data: data}
	r.uint32() // clock of the client
	login = &v4Login{port: r.uint32(), password: r.string(), build: r.uint16()}
	r.uint16() // operating system
	login.localIP, login.mode, login.status = r.uint32(), r.uint8(), r.uint32()
	login.peerVer, login.peerSubver = r.uint16(), r.uint16()
	ok = !r.failed
	r.uint32() // address of a SOCKS proxy
	login.survey = r.uint32()
	return login, ok
}

// login checks a login request (0x03E8) and creates its session. When the login
// is refused, it returns the refusal instead of a session.
func (h *V4Handler) login(ctx context.Context, addr *net.UDPAddr, pkt *v4Packet) (*v4Login, *LegacySession, []byte) {
	refusal := buildV4Packet(ICQLegacySrvWrongPasswd, 0, pkt.RequestID, pkt.UIN, nil)
	login, ok := parseV4Login(pkt.Data)
	if !ok {
		h.logger.Debug("malformed V4 login", "uin", pkt.UIN, "addr", addr.String())
		return nil, nil, refusal
	}
	if h.sessions.refusesReturn(pkt.UIN, login.localIP, login.port) {
		return nil, nil, buildV4Packet(ICQLegacySrvBusy, v4UnnumberedSeqNum, 0, pkt.UIN, nil)
	}
	status := login.status &^ v4InvisibleListFollows

	result, err := h.service.AuthenticateUser(ctx, addr, AuthRequest{
		UIN:      pkt.UIN,
		Password: login.password,
		Status:   status,
		TCPPort:  login.port,
		Version:  ICQLegacyVersionV4,
	})
	if err != nil {
		h.logger.Error("V4 authentication error", "uin", pkt.UIN, "err", err)
		return nil, nil, refusal
	}
	if !result.Success {
		h.logger.Info("V4 login refused", "uin", pkt.UIN, "error_code", result.ErrorCode)
		return nil, nil, refusal
	}

	session, err := h.sessions.createSession(pkt.UIN, addr, ICQLegacyVersionV4, result.oscarSession,
		func(session *LegacySession) {
			session.Status = status
			session.presenceHeld = login.status&v4InvisibleListFollows != 0
		})
	if err != nil {
		h.logger.Error("failed to create V4 session", "uin", pkt.UIN, "err", err)
		return nil, nil, refusal
	}
	session.markSeen(pkt.SeqNum)
	session.setSurvey(login.survey)
	if login.build == v4BuildCE {
		login.peerVer = 0
	}
	session.SetDirectConnectionInfo(login.port, login.localIP, login.peerVer, login.mode)
	session.mu.Lock()
	session.DCSubversion, session.ClientBuild = login.peerSubver, uint32(login.build)
	session.mu.Unlock()
	return login, session, nil
}

// completeLogin sends the login reply and tells the contacts of the user. For a
// client with an invisible list they are told when that list has arrived.
func (h *V4Handler) completeLogin(session *LegacySession, login *v4Login, requestID uint16) error {
	body := append([]byte(nil), ipv4Bytes(session.Addr.IP)...)
	words := v4LoginWords
	if !v4ClientOf(session).windowsCE {
		h.setNewestCatalogIDs(&words, v4CatalogClient)
	}
	for _, word := range words {
		body = binary.LittleEndian.AppendUint16(body, word)
	}
	if err := h.reply(session, requestID, ICQLegacySrvHello, body); err != nil {
		return err
	}
	h.logger.Info("V4 login successful", "uin", session.UIN, "session_id", session.SessionID)
	if login.status&v4InvisibleListFollows != 0 {
		h.holdPresence(session, true)
		return nil
	}
	h.announceLogin(session)
	return nil
}

// handleContactList adds contacts to the list of the session (0x0406) and
// reports those that are online. Clients send a long list in several packets
// and expect one end-of-list reply for each. A client that logs in again by
// itself does not ask for stored messages, so it gets them after its list.
func (h *V4Handler) handleContactList(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
	}
	session.AddContacts(uins)

	result, err := h.service.ProcessContactList(context.Background(), session.Instance, ContactListRequest{
		UIN:      session.UIN,
		Contacts: uins,
	})
	if err != nil {
		h.logger.Error("failed to process V4 contact list", "uin", session.UIN, "err", err)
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
	if err := h.send(session, ICQLegacySrvUserListDone, nil); err != nil {
		return err
	}
	if len(uins) < v4FullContactList && session.takeOfflineRequest() {
		return h.pushOfflineMessages(session)
	}
	return nil
}

// pushOfflineMessages sends the stored messages as messages with a date
// (0x0208), which the client shows without having asked for them.
func (h *V4Handler) pushOfflineMessages(session *LegacySession) error {
	ctx := context.Background()
	stored, err := h.service.GetOfflineMessages(ctx, session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
		return nil
	}
	if len(stored) == 0 {
		return nil
	}
	if err := h.service.AckOfflineMessages(ctx, session.UIN); err != nil {
		h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
		return nil
	}
	for _, msg := range stored {
		err = errors.Join(err, session.sendMessage(msg, func() error {
			return h.sendDatedMessage(session, ICQLegacySrvSysMsgDated, msg)
		}))
	}
	return err
}

// sendDatedMessage sends a stored message with its send time.
func (h *V4Handler) sendDatedMessage(session *LegacySession, command uint16, msg LegacyOfflineMessage) error {
	for _, part := range v4Messages(v4ClientOf(session), msg.MsgType, msg.Message) {
		sent := msg.Timestamp
		body := binary.LittleEndian.AppendUint16(v4UINBody(msg.FromUIN), uint16(sent.Year()))
		body = append(body, byte(sent.Month()), byte(sent.Day()), byte(sent.Hour()), byte(sent.Minute()))
		body = binary.LittleEndian.AppendUint16(body, part.msgType)
		if err := h.send(session, command, appendString(body, part.text)); err != nil {
			return err
		}
	}
	return nil
}

// handleUserAdd adds one contact to the list of the session (0x053C) and
// reports it when it is online.
func (h *V4Handler) handleUserAdd(session *LegacySession, pkt *v4Packet) error {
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
func (h *V4Handler) sendAuthNeeded(session *LegacySession, uin uint32) error {
	return h.send(session, ICQLegacySrvAuthNeeded, v4UINBody(uin))
}

// sendUserOnline reports a contact as online.
func (h *V4Handler) sendUserOnline(session *LegacySession, uin uint32, status uint32) error {
	session.MarkContactOnline(uin)
	return h.send(session, ICQLegacySrvUserOnline, v4UserOnlineBody(uin, v4Status(status), h.peerAddress(uin)))
}

// sendUserOffline reports a contact as offline.
func (h *V4Handler) sendUserOffline(session *LegacySession, uin uint32) error {
	session.MarkContactOffline(uin)
	return h.send(session, ICQLegacySrvUserOffline, v4UINBody(uin))
}

// sendUserStatus reports the new status of a contact. A contact that the client
// shows as offline is reported as online.
func (h *V4Handler) sendUserStatus(session *LegacySession, uin uint32, status uint32) error {
	if !session.MarkContactOnline(uin) {
		return h.sendUserOnline(session, uin, status)
	}
	return h.send(session, ICQLegacySrvUserStatus, v4StatusBody(uin, v4Status(status)))
}

// peerAddress returns the address at which V4 clients reach a user. A user who
// accepts no direct connections is reached through the server.
func (h *V4Handler) peerAddress(uin uint32) v4PeerAddress {
	peer := h.sessions.directPeer(uin, ICQLegacyVersionV4)
	if peer == nil {
		return v4PeerAddress{mode: v4ServerOnlyMode, version: v4ServerOnlyPeerVersion}
	}
	endpoint := h.sessions.endpointOf(peer)
	peer.mu.RLock()
	defer peer.mu.RUnlock()
	return v4PeerAddress{
		ip: endpoint.ip, port: endpoint.port, localIP: endpoint.localIP, mode: endpoint.mode,
		version: peer.DCVersion, subver: peer.DCSubversion,
	}
}

// sendOnlineMessage delivers a message in a form that V4 clients display.
func (h *V4Handler) sendOnlineMessage(session *LegacySession, fromUIN uint32, msgType uint16, text string) error {
	messages := v4Messages(v4ClientOf(session), msgType, text)
	if len(messages) == 0 {
		h.logger.Debug("message type has no V4 form", "to", session.UIN, "from", fromUIN, "type", msgType)
	}
	original := LegacyOfflineMessage{
		FromUIN: fromUIN, ToUIN: session.UIN, MsgType: msgType, Message: text, Timestamp: time.Now(),
	}
	return session.sendMessage(original, func() error {
		for _, msg := range messages {
			body := binary.LittleEndian.AppendUint16(v4UINBody(fromUIN), msg.msgType)
			if err := h.send(session, ICQLegacySrvSysMsgOnline, appendString(body, msg.text)); err != nil {
				return err
			}
		}
		return nil
	})
}

// handleMessage passes on a message (0x010E, 0x0456).
func (h *V4Handler) handleMessage(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType, text := r.uint32(), r.uint16(), r.string()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.routeMessage(session, target, msgType, text)
	return nil
}

// handleSetStatus changes the status of the user (0x04D8).
func (h *V4Handler) handleSetStatus(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	status := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.changeStatus(session, status)
	return nil
}

// handlePrivacyList replaces the invisible (0x06A4) or the visible (0x06AE) list
// of the user.
func (h *V4Handler) handlePrivacyList(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	if pkt.Command == ICQLegacyCmdVisibleList {
		h.changeVisibility(session, func() { session.SetVisibleList(uins) })
		return nil
	}
	h.changeVisibility(session, func() { session.SetInvisibleList(uins) })
	h.invisibleListArrived(session)
	h.releasePresence(session)
	return nil
}

// handlePrivacyChange adds a user to the invisible or the visible list or
// removes one (0x06B8).
func (h *V4Handler) handlePrivacyChange(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	target, list, add := r.uint32(), r.uint8(), r.uint8() != 0
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.changeVisibility(session, func() { session.changePrivacyList(target, list == v4PrivacyInvisible, add) })
	return nil
}

// handleOfflineMsgReq sends the stored messages (0x044C). The end of the list
// follows also when there are none. The messages are deleted when the client
// confirms them.
func (h *V4Handler) handleOfflineMsgReq(session *LegacySession, pkt *v4Packet) error {
	session.takeOfflineRequest()
	stored, err := h.service.GetOfflineMessages(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
	}
	for _, msg := range stored {
		if err := h.sendDatedMessage(session, ICQLegacySrvSysMsgOffline, msg); err != nil {
			return err
		}
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvSysMsgDone, nil)
}

// handleOfflineMsgAck deletes the stored messages after their delivery (0x0442).
func (h *V4Handler) handleOfflineMsgAck(session *LegacySession, _ *v4Packet) error {
	if err := h.service.AckOfflineMessages(context.Background(), session.UIN); err != nil {
		h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
	}
	return nil
}

// handleSearchUIN searches for a user by UIN (0x041A).
func (h *V4Handler) handleSearchUIN(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return h.sendSearchResults(session, pkt.RequestID, nil)
	}
	return h.sendSearchResults(session, pkt.RequestID, []uint32{target})
}

// handleSearchUser searches for users by name or email address (0x0424).
func (h *V4Handler) handleSearchUser(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	nick, first, last, email := h.text(session, &r), h.text(session, &r), h.text(session, &r), h.text(session, &r)
	if r.failed {
		h.malformed(session, pkt)
		return h.sendSearchResults(session, pkt.RequestID, nil)
	}
	results, err := h.service.SearchByName(context.Background(), session.UIN, nick, first, last, email)
	if err != nil {
		h.logger.Debug("V4 search failed", "uin", session.UIN, "err", err)
	}
	uins := make([]uint32, 0, len(results))
	for _, result := range results {
		uins = append(uins, result.UIN)
	}
	return h.sendSearchResults(session, pkt.RequestID, uins)
}

// sendSearchResults sends the users that exist, then the end of the search with
// a byte that is 1 when there were more results.
func (h *V4Handler) sendSearchResults(session *LegacySession, requestID uint16, uins []uint32) error {
	var tooMany byte
	if len(uins) > v4MaxSearchResults {
		uins, tooMany = uins[:v4MaxSearchResults], 1
	}
	for _, uin := range uins {
		info := h.userProfile(session.UIN, uin, session.textCharset(h.charset), v4ProfileLimits)
		if info == nil {
			continue
		}
		if err := h.reply(session, requestID, ICQLegacySrvSearchFound, v4NamesBody(v4UINBody(uin), info)); err != nil {
			return err
		}
	}
	return h.reply(session, requestID, ICQLegacySrvSearchDone, []byte{tooMany})
}

// handleInfoReq sends the basic info of a user (0x0460).
func (h *V4Handler) handleInfoReq(session *LegacySession, pkt *v4Packet) error {
	info := h.requestedProfile(session, pkt)
	if info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvInvalidUIN, nil)
	}
	body := v4NamesBody(v4UINBody(info.UIN), info)
	if info.WebAware {
		body = append(body, 1)
	} else {
		body = append(body, 0)
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvInfoReply, body)
}

// handleExtInfoReq sends the extended info of a user (0x046A).
func (h *V4Handler) handleExtInfoReq(session *LegacySession, pkt *v4Packet) error {
	info := h.requestedProfile(session, pkt)
	if info == nil {
		return h.reply(session, pkt.RequestID, ICQLegacySrvNoExtInfo, nil)
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvExtInfoReply, v4ExtInfoBody(info))
}

// requestedProfile returns the profile of the user whose UIN is the body of a
// request, or nil when there is no such user.
func (h *V4Handler) requestedProfile(session *LegacySession, pkt *v4Packet) *LegacyUserInfo {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	return h.userProfile(session.UIN, target, session.textCharset(h.charset), v4ProfileLimits)
}

// v4ExtInfoBody returns the body of the extended user info reply.
func v4ExtInfoBody(info *LegacyUserInfo) []byte {
	body := appendString(v4UINBody(info.UIN), info.City)
	body = binary.LittleEndian.AppendUint16(body, info.Country)
	body = append(body, info.TimeZone)
	body = appendString(body, info.State)
	body = binary.LittleEndian.AppendUint16(body, info.Age)
	body = append(body, info.Gender)
	for _, s := range []string{info.Phone, info.Homepage, info.About} {
		body = appendString(body, s)
	}
	return binary.LittleEndian.AppendUint32(body, *info.ZIP)
}

// basicInfo reads the names and the email address of the user.
func (h *V4Handler) basicInfo(session *LegacySession, r *bodyReader) LegacyUserInfo {
	return LegacyUserInfo{Nickname: h.text(session, r), FirstName: h.text(session, r), LastName: h.text(session, r), Email: h.text(session, r)}
}

// handleRegisterBasic stores the basic info and the privacy settings of a new
// user (0x04A6).
func (h *V4Handler) handleRegisterBasic(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	info := h.basicInfo(session, &r)
	authRequired, webAware := r.uint8() == 0, r.uint8() != 0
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
func (h *V4Handler) handleSetBasic(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	info := h.basicInfo(session, &r)
	err := errMalformedRequest
	if !r.failed {
		err = h.storeBasicInfo(session.UIN, info)
	}
	return h.result(session, pkt, err, ICQLegacySrvUpdatedBasicV4, ICQLegacySrvUpdateBasicFailV4)
}

// handleUpdateDetail stores the extended info of the user (0x04B0).
func (h *V4Handler) handleUpdateDetail(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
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
	zip := r.uint32()
	info.ZIP = &zip
	err := errMalformedRequest
	if !r.failed {
		err = h.storeExtInfo(session.UIN, info)
	}
	return h.result(session, pkt, err, ICQLegacySrvUpdatedDetail, ICQLegacySrvUpdateDetailFail)
}

// handleSetAuth stores the privacy settings of the user (0x0514): 0 =
// authorization required, 1 = anyone may add, then 1 = online presence shown on
// the web.
func (h *V4Handler) handleSetAuth(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	authRequired, webAware := r.uint8() == 0, r.uint8() != 0
	err := errMalformedRequest
	if !r.failed {
		err = h.storePermissions(session.UIN, authRequired, webAware)
	}
	return h.result(session, pkt, err, ICQLegacySrvAuthSet, ICQLegacySrvAuthSetFail)
}

// handleSetPassword changes the password of the user (0x049C).
func (h *V4Handler) handleSetPassword(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	err := errMalformedRequest
	if !r.failed && password != "" {
		err = h.service.SetPassword(context.Background(), session.UIN, "", password)
	}
	return h.result(session, pkt, err, ICQLegacySrvPasswordChanged, ICQLegacySrvSetBasicFail)
}

// handleUnregister closes the account whose UIN and password are given
// (0x0500), which may be another one than that of the session. Wrong passwords
// count as failed logins from the address of the client.
func (h *V4Handler) handleUnregister(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	target, password := r.uint32(), r.string()
	unused := make([]byte, 4)

	ctx := context.Background()
	ok, err := false, errMalformedRequest
	if !r.failed {
		ok, err = h.service.ValidateCredentials(ctx, session.Addr, target, password)
	}
	if err == nil && ok {
		err = h.service.Unregister(ctx, target, password)
	}
	if err != nil || !ok {
		h.logger.Info("V4 account deletion refused", "uin", session.UIN, "target", target, "err", err)
		return h.reply(session, pkt.RequestID, ICQLegacySrvUnregisterFail, unused)
	}

	if err := h.reply(session, pkt.RequestID, ICQLegacySrvUnregistered, unused); err != nil {
		return err
	}
	if deleted := h.sessions.GetSession(target); deleted != nil {
		h.sessions.expire([]*LegacySession{deleted})
	}
	return nil
}

// handleReverseConnect asks another client to open a peer connection to this
// one (0x015E). A request that cannot be passed on is answered with a failure.
func (h *V4Handler) handleReverseConnect(session *LegacySession, pkt *v4Packet) error {
	target, request, ok := parseV4PeerRequest(session.UIN, pkt.Data)
	if !ok {
		h.malformed(session, pkt)
		return nil
	}
	peer := h.sessions.directPeer(target, ICQLegacyVersionV4)
	if peer != nil && h.sessions.isVisibleTo(peer, session.UIN) {
		err := h.dispatcher.SendPeerRequest(peer, h.sessions.relayedRequest(peer, request))
		if err == nil {
			return nil
		}
		h.logger.Debug("failed to pass on V4 peer request", "uin", session.UIN, "to", target, "err", err)
	}
	return h.sendPeerRequestFailed(session, target, request.OwnPort, request.TargetPort)
}

// sendPeerRequest asks a client to open a peer connection (0x015E).
func (h *V4Handler) sendPeerRequest(session *LegacySession, request PeerRequest) error {
	return h.send(session, ICQLegacySrvReconnect, v4PeerRequestBody(request))
}

// handleReverseConnectFailed tells the requester of a peer connection that this
// client could not open it (0x0168).
func (h *V4Handler) handleReverseConnectFailed(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	requester := h.sessions.directPeer(r.uint32(), ICQLegacyVersionV4)
	ownPort, targetPort := r.uint32(), r.uint32()
	if r.failed || requester == nil {
		return nil
	}
	return h.dispatcher.SendPeerRequestFailed(requester, session.UIN, ownPort, targetPort)
}

// sendPeerRequestFailed reports a failed peer request (0x0168).
func (h *V4Handler) sendPeerRequestFailed(session *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error {
	return h.send(session, ICQLegacySrvReconnectFail, v4ReconnectFailBody(fromUIN, ownPort, targetPort))
}

// handleRandomSet stores the group in which others can find the user for a random
// chat (0x0564).
func (h *V4Handler) handleRandomSet(session *LegacySession, pkt *v4Packet) error {
	setRandomGroup(session, pkt.Data)
	return nil
}

// handleRandomFind answers a search for a random chat partner (0x056E). A record
// of zeros means that nobody was found.
func (h *V4Handler) handleRandomFind(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	group := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	body := v4UserOnlineBody(0, 0, v4PeerAddress{})
	if partner := h.randomPartner(session, group); partner != nil {
		body = v4UserOnlineBody(partner.UIN, v4Status(partner.GetStatus()), h.peerAddress(partner.UIN))
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvRandomFound, body)
}

// handleCatalogReq sends the record after the version of the client from the
// server list (0x04BA), the external programs (0x04C4), the tips (0x04CE)
// or the random chat groups (0x0640).
// The client asks again after each record.
func (h *V4Handler) handleCatalogReq(session *LegacySession, pkt *v4Packet) error {
	if v4ClientOf(session).windowsCE {
		return nil
	}
	r := bodyReader{data: pkt.Data}
	if pkt.Command == ICQLegacyCmdGetChatGroups {
		r.uint16() // kind of the list
	}
	body := h.nextCatalogPacket(pkt.Command, r.uint32(), v4CatalogClient, session.textCharset(h.charset))
	if r.failed || body == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvCatalog, body)
}

// handleUsageReport stores the usage report of the client (0x0532).
func (h *V4Handler) handleUsageReport(session *LegacySession, pkt *v4Packet) error {
	h.saveUsageReport(session, pkt.Data)
	return nil
}

// handleSignupWatchReq stores a request about a person who is not registered yet
// (0x0474, 0x047E).
func (h *V4Handler) handleSignupWatchReq(session *LegacySession, pkt *v4Packet) error {
	h.handleSignupWatch(session, pkt.Command, pkt.Data)
	return nil
}

// handleAnnouncementsReq sends the announcement after the last one of the client
// (0x04F6). The client asks again after each one.
func (h *V4Handler) handleAnnouncementsReq(session *LegacySession, pkt *v4Packet) error {
	r := bodyReader{data: pkt.Data}
	last := r.uint32()
	if r.failed || v4ClientOf(session).windowsCE {
		return nil
	}
	records := h.announcementsAfter(last)
	if len(records) == 0 {
		return nil
	}
	return h.send(session, ICQLegacySrvAnnouncement, announcementBody98a(records[0], session.textCharset(h.charset)))
}
