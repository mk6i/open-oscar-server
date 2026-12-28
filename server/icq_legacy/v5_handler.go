package icq_legacy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"golang.org/x/text/encoding"
)

const (
	// v5UnnumberedSeqNum is the sequence number of packets that the client
	// handles without counting them.
	v5UnnumberedSeqNum uint16 = 0xFFFF
	// v5InvisibleListFollows is a login status flag of a client that sends an
	// invisible list after the login.
	v5InvisibleListFollows uint32 = 0x00100000
	// v5ServerOnlyMode is the connection mode of a contact that is reached only
	// through the server.
	v5ServerOnlyMode uint8 = 6
	// v5ServerOnlyPeerVersion is the version of the peer protocol that is reported
	// for such a contact.
	v5ServerOnlyPeerVersion uint16 = 3
	// v5FullContactList is the number of contacts in every packet of a contact
	// list except the last one.
	v5FullContactList = 100
	// v5PrivacyInvisible is the list number of the invisible list, all others
	// mean the visible list.
	v5PrivacyInvisible uint8 = 1
	// v5UseAuthKey is a login reply flag. With it the client uses authentication
	// keys for peer connections and asks for the keys that it does not have.
	v5UseAuthKey uint8 = 0x08
	// v5PalmIdleTimeout is the silence after which a Palm session ends. The client
	// sends a keepalive every 120 seconds.
	v5PalmIdleTimeout = 180 * time.Second
)

// v5LoginWords98a are the 16-bit values after the address in the login reply for
// clients without numbered requests. The first four and the last are the newest
// ids of the server list, the system messages, the external applications, the
// tips and the random chat groups. With 0 the client requests none of them.
var v5LoginWords98a = [11]uint16{
	0, 0, 0, 0,
	120, // time limit for a reply (s)
	0,   // delay of the first requests (s)
	45,  // interval between keepalives (s)
	5,   // time limit for the acknowledgment of a keepalive (s)
	10,  // time after which a packet is sent again (s)
	5,   // number of repetitions before the client disconnects
	0,
}

// v5LoginWords are the 16-bit values at the start of the login reply for clients
// with numbered requests. The first one must be below 1000.
var v5LoginWords = [6]uint16{
	60, // time limit for a reply (s)
	0,  // delay of the first requests (s)
	45, // interval between keepalives (s)
	5,  // time limit for the acknowledgment of a keepalive (s)
	10, // time after which a packet is sent again (s)
	5,  // number of repetitions before the client disconnects
}

// V5Handler handles packets of ICQ 98a 1.30, 99a, 99b and 2000a Alpha and of the
// clients for Palm OS and Macintosh.
type V5Handler struct {
	BaseHandler
	charset encoding.Encoding
	replies *replyCache
	palm    *v5PalmUsers
	// peerKeySecret is the secret from which the authentication keys for peer
	// connections are made.
	peerKeySecret []byte
}

// NewV5Handler creates a new V5 protocol handler. The charset is the code page
// of the Windows clients.
func NewV5Handler(
	sessions *LegacySessionManager,
	service LegacyService,
	sender PacketSender,
	charset encoding.Encoding,
	logger *slog.Logger,
) *V5Handler {
	secret := make([]byte, sha256.Size)
	_, _ = rand.Read(secret)
	return &V5Handler{
		BaseHandler:   BaseHandler{sessions: sessions, service: service, sender: sender, logger: logger},
		charset:       charset,
		replies:       newReplyCache(),
		palm:          newV5PalmUsers(),
		peerKeySecret: secret,
	}
}

// Handle processes a V5 protocol packet.
func (h *V5Handler) Handle(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	pkt, err := parseV5Packet(packet)
	if err != nil {
		return fmt.Errorf("parsing V5 packet: %w", err)
	}
	if session != nil && (session.Version != ICQLegacyVersionV5 || session.SessionID != pkt.SessionID) {
		session = nil
	}

	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdRegisterList, ICQLegacyCmdGetDeps:
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdLogin:
		if session != nil && session.UIN == pkt.UIN && !session.markSeen(pkt.SeqNum) {
			return h.sendAck(addr, pkt)
		}
		return h.handleBeforeLogin(addr, pkt)
	case ICQLegacyCmdFirstLogin:
		return h.sendAck(addr, pkt)
	case ICQLegacyCmdKeepAlive2:
		if pkt.UIN == 0 {
			return h.sendAck(addr, pkt)
		}
	}

	if session == nil {
		if pkt.Command == ICQLegacyCmdAck || pkt.Command == ICQLegacyCmdLogoff || h.palm.isPalmUser(pkt.UIN) {
			return nil
		}
		return h.sendNotConnected(addr, pkt.SessionID)
	}
	if pkt.UIN != session.UIN {
		h.logger.Warn("dropping V5 packet: UIN does not match session",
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
	if handler := h.command(session, pkt.Command); handler != nil {
		return handler(session, pkt)
	}
	return nil
}

// command returns the handler of a command, or nil for a command that needs
// only an acknowledgment.
func (h *V5Handler) command(session *LegacySession, command uint16) func(*LegacySession, *v5Packet) error {
	if session.IsListHost() {
		return h.listHostCommand(command)
	}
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
	case ICQLegacyCmdReconnect:
		return h.handleReverseConnect
	case ICQLegacyCmdReconnectFail:
		return h.handleReverseConnectFailed
	case ICQLegacyCmdRandomSet:
		return h.handleRandomSet
	case ICQLegacyCmdRandomFind:
		return h.handleRandomFind
	case ICQLegacyCmdKeepAlive, ICQLegacyCmdKeepAlive2:
		return h.handleKeepAlive
	}
	if !session.v5Client().family.hasNumberedRequests() {
		return h.command98a(command)
	}
	switch command {
	case ICQLegacyCmdMetaUser:
		return h.handleRequest
	case ICQLegacyCmdPeerKey:
		return h.handlePeerKey
	case ICQLegacyCmdPeerCancel:
		return nil
	}
	return h.sendUnknownRequest
}

// v5Client returns what the login of the session says about the program.
func (s *LegacySession) v5Client() v5Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.v5
}

// IsListHost reports whether the session is that of the host of an ActiveList.
func (s *LegacySession) IsListHost() bool {
	return s.v5Client().family == v5FamilyListHost
}

// setV5InfoTime records that the user has changed the own details.
func (s *LegacySession) setV5InfoTime(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v5.infoTime = uint32(now.Unix())
}

// setV5DetailsTime records when details of a 2000a user have changed.
func (s *LegacySession) setV5DetailsTime(kind uint8, date uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case v5DetailsInfo:
		s.v5.infoTime = date
	case v5DetailsMoreInfo:
		s.v5.moreInfoTime = date
	case v5DetailsMoreStatus:
		s.v5.moreStatusTime = date
	}
}

// charsetOf returns the code page of the client.
func (h *V5Handler) charsetOf(session *LegacySession) encoding.Encoding {
	charset := session.textCharset(h.charset)
	if session.v5Client().family == v5FamilyMac {
		return v5MacCharset(charset)
	}
	return charset
}

// sendAck acknowledges a client packet. The Palm client compares the request id.
func (h *V5Handler) sendAck(addr *net.UDPAddr, pkt *v5Packet) error {
	return h.sender.SendPacket(addr, buildV5Packet(pkt.SessionID, ICQLegacySrvAck, pkt.SeqNum, pkt.RequestID, pkt.UIN, nil))
}

// sendNotConnected tells a client that it has no session (0x00F0).
func (h *V5Handler) sendNotConnected(addr *net.UDPAddr, sessionID uint32) error {
	return h.sender.SendPacket(addr, buildV5Packet(sessionID, ICQLegacySrvNotConnected, 0, 0, 0, nil))
}

// sendSessionEnded tells a client that stopped acknowledging packets that it has
// no session any more. The Palm client would stay offline after it, so it gets
// nothing and logs in again by itself.
func (h *V5Handler) sendSessionEnded(session *LegacySession) error {
	if session.v5Client().family == v5FamilyPalm {
		return nil
	}
	return h.sendNotConnected(session.Addr, session.SessionID)
}

// sendKick ends the session of a client (0x0028). The Palm client ignores this
// command and gets the one for a second login (0x00FA).
func (h *V5Handler) sendKick(session *LegacySession) error {
	command := ICQLegacySrvSetOffline
	if session.v5Client().family == v5FamilyPalm {
		command = ICQLegacySrvBusy
	}
	return h.sender.SendPacket(session.Addr,
		buildV5Packet(session.SessionID, command, v5UnnumberedSeqNum, 0, session.UIN, nil))
}

// reply answers the request with the given id with a numbered packet.
func (h *V5Handler) reply(session *LegacySession, requestID uint16, command uint16, body []byte) error {
	return h.sender.SendToSession(session,
		buildV5Packet(session.SessionID, command, session.NextServerSeqNum(), requestID, session.UIN, body))
}

// send sends a numbered packet that answers no request.
func (h *V5Handler) send(session *LegacySession, command uint16, body []byte) error {
	return h.reply(session, 0, command, body)
}

// sendUnknownRequest ends a request that the server does not know (0x001E).
func (h *V5Handler) sendUnknownRequest(session *LegacySession, pkt *v5Packet) error {
	h.logger.Debug("unknown V5 request", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command))
	return h.reply(session, pkt.RequestID, ICQLegacySrvBounce, nil)
}

// malformed logs a request whose body ends too early.
func (h *V5Handler) malformed(session *LegacySession, pkt *v5Packet) {
	h.logger.Debug("malformed V5 request", "uin", session.UIN, "command", fmt.Sprintf("0x%04X", pkt.Command))
}

// handleBeforeLogin processes a request that needs no session. A repeated copy
// gets the same reply without being executed again.
func (h *V5Handler) handleBeforeLogin(addr *net.UDPAddr, pkt *v5Packet) error {
	if err := h.sendAck(addr, pkt); err != nil {
		return err
	}

	ctx := context.Background()
	key := fmt.Sprintf("%s/%d/%d/%d/%d", addr, pkt.SessionID, pkt.Command, pkt.RequestID, pkt.UIN)
	if pkt.Command == ICQLegacyCmdLogin {
		// A client that logs in again may use the same session and request id.
		key += fmt.Sprintf("/%d", pkt.SeqNum)
	}
	var login *v5Login
	var session *LegacySession
	reply := h.replies.once(key, func() []byte {
		switch pkt.Command {
		case ICQLegacyCmdRegNewUser:
			return h.register(ctx, addr, pkt)
		case ICQLegacyCmdRegisterList:
			return h.registerList(ctx, addr, pkt)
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
// the new UIN. The client sends the details of the user after the login.
func (h *V5Handler) register(ctx context.Context, addr *net.UDPAddr, pkt *v5Packet) []byte {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	failed := buildV5Packet(pkt.SessionID, ICQLegacySrvRegistrationFail, v5UnnumberedSeqNum, pkt.RequestID, 0, nil)
	if r.failed || password == "" {
		h.logger.Debug("malformed V5 registration", "addr", addr.String())
		return failed
	}
	uin, err := h.service.RegisterNewUser(ctx, "", "", "", "", password)
	if err != nil {
		h.logger.Info("V5 registration refused", "addr", addr.String(), "err", err)
		return failed
	}
	return buildV5Packet(pkt.SessionID, ICQLegacySrvNewUIN, v5UnnumberedSeqNum, pkt.RequestID, uin, nil)
}

// checkPassword checks the password of an existing account (0x03F2) before the
// client logs in, and returns the reply.
func (h *V5Handler) checkPassword(ctx context.Context, addr *net.UDPAddr, pkt *v5Packet) []byte {
	r := bodyReader{data: pkt.Data}
	uin, password := r.uint32(), r.string()
	check := h.service.ValidateCredentials
	if !r.failed && h.isActiveList(ctx, uin) {
		check = h.service.CheckActiveListPassword
	}
	command := ICQLegacySrvPasswordWrong
	if r.failed {
		h.logger.Debug("malformed V5 password check", "addr", addr.String())
	} else if ok, err := check(ctx, addr, uin, password); err != nil {
		h.logger.Error("V5 password check failed", "uin", uin, "err", err)
	} else if ok {
		command = ICQLegacySrvUserDepsList
	}
	return buildV5Packet(pkt.SessionID, command, v5UnnumberedSeqNum, pkt.RequestID, uin, nil)
}

// login checks a login request (0x03E8) and creates its session. When the login
// is refused, it returns the refusal instead of a session.
func (h *V5Handler) login(ctx context.Context, addr *net.UDPAddr, pkt *v5Packet) (*v5Login, *LegacySession, []byte) {
	refusal := buildV5Packet(pkt.SessionID, ICQLegacySrvWrongPasswd, 0, pkt.RequestID, pkt.UIN, nil)
	login, ok := parseV5Login(pkt.Data)
	if !ok {
		h.logger.Debug("malformed V5 login", "uin", pkt.UIN, "addr", addr.String())
		return nil, nil, refusal
	}
	if login.build == v5ListHostBuild || h.isActiveList(ctx, pkt.UIN) {
		session, refusal := h.loginList(ctx, addr, pkt, login)
		return login, session, refusal
	}
	if login.family != v5FamilyPalm && h.sessions.refusesReturn(pkt.UIN, login.localIP, login.port) {
		return nil, nil, buildV5Packet(pkt.SessionID, ICQLegacySrvBusy, v5UnnumberedSeqNum, 0, pkt.UIN, nil)
	}
	if previous := h.sessions.GetSession(pkt.UIN); previous != nil && previous.Addr.String() == addr.String() {
		// The client started a new connection without ending the old one. A kick
		// would reach the new connection.
		h.sessions.expire([]*LegacySession{previous})
	}
	status := login.status &^ v5InvisibleListFollows

	result, err := h.service.AuthenticateUser(ctx, addr, AuthRequest{
		UIN:      pkt.UIN,
		Password: login.password,
		Status:   status,
		TCPPort:  login.port,
		Version:  ICQLegacyVersionV5,
	})
	if err != nil {
		h.logger.Error("V5 authentication error", "uin", pkt.UIN, "err", err)
		return nil, nil, refusal
	}
	if !result.Success {
		h.logger.Info("V5 login refused", "uin", pkt.UIN, "error_code", result.ErrorCode)
		return nil, nil, refusal
	}

	h.palm.setPalmUser(pkt.UIN, login.family == v5FamilyPalm)
	session, err := h.sessions.createSession(pkt.UIN, addr, ICQLegacyVersionV5, result.oscarSession,
		func(session *LegacySession) {
			session.SessionID = pkt.SessionID
			session.Status = status
			session.presenceHeld = login.status&v5InvisibleListFollows != 0
			session.v5 = login.v5Client
			session.DCSubversion, session.ClientBuild = login.peerSubver, uint32(login.build)
		})
	if err != nil {
		h.logger.Error("failed to create V5 session", "uin", pkt.UIN, "err", err)
		return nil, nil, refusal
	}
	session.markSeen(pkt.SeqNum)
	session.setSurvey(login.survey)
	session.SetDirectConnectionInfo(login.port, login.localIP, login.peerVer, login.mode)
	return login, session, nil
}

// completeLogin sends the login reply and tells the contacts of the user. For a
// client with an invisible list they are told when that list has arrived.
func (h *V5Handler) completeLogin(session *LegacySession, login *v5Login, requestID uint16) error {
	if session.IsListHost() {
		return h.completeListLogin(session, requestID)
	}
	if err := h.reply(session, requestID, ICQLegacySrvHello, h.loginReplyBody(login.family, session.Addr.IP)); err != nil {
		return err
	}
	h.logger.Info("V5 login successful", "uin", session.UIN, "build", login.build, "session_id", session.SessionID)
	if login.status&v5InvisibleListFollows != 0 {
		h.holdPresence(session, true)
		return nil
	}
	h.announceLogin(session)
	return nil
}

// loginReplyBody returns the body of the login reply for a client at an address.
func (h *V5Handler) loginReplyBody(family v5Family, ip net.IP) []byte {
	if !family.hasNumberedRequests() {
		words := v5LoginWords98a
		if family == v5Family98a {
			h.setNewestCatalogIDs(&words, v5CatalogClient98a)
		}
		body := append([]byte(nil), ipv4Bytes(ip)...)
		for _, word := range words {
			body = binary.LittleEndian.AppendUint16(body, word)
		}
		return body
	}
	var body []byte
	for _, word := range v5LoginWords {
		body = binary.LittleEndian.AppendUint16(body, word)
	}
	body = append(body, ipv4Bytes(ip)...)
	body = binary.LittleEndian.AppendUint32(body, 0)
	lists := []byte{0} // number of lists with a new version
	if family == v5Family99a {
		lists = h.appendListVersions(nil)
	}
	lists = append(lists, v5UseAuthKey)
	// the length includes its own two bytes
	body = binary.LittleEndian.AppendUint16(body, uint16(2+len(lists)))
	return append(body, lists...)
}

// handleContactList adds contacts to the list of the session (0x0406) and
// reports those that are online. Clients send a long list in several packets
// and expect one end-of-list reply for each. The stored messages follow the last
// packet, unless the client asks for them.
func (h *V5Handler) handleContactList(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
	}
	session.AddContacts(uins)
	users, err := h.addLists(session, uins)
	if err != nil {
		return err
	}

	result, err := h.service.ProcessContactList(context.Background(), session.Instance, ContactListRequest{
		UIN:      session.UIN,
		Contacts: users,
	})
	if err != nil {
		h.logger.Error("failed to process V5 contact list", "uin", session.UIN, "err", err)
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
	if len(uins) == v5FullContactList {
		return nil
	}
	client := session.v5Client()
	if !client.asksForOfflineMessages() {
		return h.deliverOfflineMessages(session)
	}
	if client.family == v5Family98a && session.takeOfflineRequest() {
		return h.pushOfflineMessages(session)
	}
	return nil
}

// handleKeepAlive delivers the stored messages when no contact list has ended:
// the list has a multiple of 100 contacts, or it is empty and the client is one
// that sends no empty list. A 99a or 99b client without a list is still in its
// registration wizard.
func (h *V5Handler) handleKeepAlive(session *LegacySession, _ *v5Packet) error {
	client := session.v5Client()
	if client.asksForOfflineMessages() {
		return nil
	}
	sendsEmptyList := client.family == v5Family99a || client.family == v5Family99b
	if sendsEmptyList && len(session.GetContactList()) == 0 {
		return nil
	}
	return h.deliverOfflineMessages(session)
}

// deliverOfflineMessages sends the stored messages once in a session.
func (h *V5Handler) deliverOfflineMessages(session *LegacySession) error {
	if !session.takeOfflineRequest() {
		return nil
	}
	return h.sendOfflineMessages(session)
}

// handleOfflineMsgReq sends the stored messages (0x044C).
func (h *V5Handler) handleOfflineMsgReq(session *LegacySession, _ *v5Packet) error {
	session.takeOfflineRequest()
	return h.sendOfflineMessages(session)
}

// sendOfflineMessages sends the stored messages and the end of the list, which
// follows also when there are none. The messages are deleted when the client
// confirms them.
func (h *V5Handler) sendOfflineMessages(session *LegacySession) error {
	stored, err := h.service.GetOfflineMessages(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
	}
	for _, msg := range stored {
		if err := h.sendDatedMessage(session, ICQLegacySrvSysMsgOffline, msg); err != nil {
			return err
		}
	}
	return h.send(session, ICQLegacySrvSysMsgDone, nil)
}

// pushOfflineMessages sends the stored messages as messages with a date
// (0x0208) to a client that logged in again by itself and does not ask for them.
func (h *V5Handler) pushOfflineMessages(session *LegacySession) error {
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

// handleOfflineMsgAck deletes the stored messages after their delivery (0x0442).
func (h *V5Handler) handleOfflineMsgAck(session *LegacySession, _ *v5Packet) error {
	if err := h.service.AckOfflineMessages(context.Background(), session.UIN); err != nil {
		h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
	}
	return nil
}

// messagesFor converts a message for the client of a session. It returns the
// sender that the client gets, which differs only for the Palm client.
func (h *V5Handler) messagesFor(session *LegacySession, fromUIN uint32, msgType uint16, text string) (uint32, []v5Message) {
	client := session.v5Client()
	switch client.family {
	case v5FamilyPalm:
		msgType, text = v5SystemText(fromUIN, msgType, text)
		plainType := msgType &^ multiRecipientFlag
		if plainType == ICQLegacyMsgWWP || plainType == ICQLegacyMsgEmailPager {
			fromUIN = v5PalmGatewayUIN
		}
		if plainType == ICQLegacyMsgAuthReq && client.build == v5PalmBuild {
			msgType, text = h.palm.addRequest(session.UIN, fromUIN, text)
		}
	case v5Family2000a:
		msgType, text = v5SystemText(fromUIN, msgType, text)
	case v5FamilyMac:
		text = convertMessage(session.textCharset(h.charset), h.charsetOf(session), msgType, text)
	}
	messages := v5Messages(client.family, msgType, text)
	if len(messages) == 0 {
		h.logger.Debug("message type has no V5 form", "to", session.UIN, "from", fromUIN, "type", msgType)
	}
	return fromUIN, messages
}

// appendV5Message adds the type, the text and the plugin data of a message.
func appendV5Message(body []byte, msg v5Message) []byte {
	body = binary.LittleEndian.AppendUint16(body, msg.msgType)
	return append(appendString(body, msg.text), msg.plugin...)
}

// sendDatedMessage sends a stored message with its send time.
func (h *V5Handler) sendDatedMessage(session *LegacySession, command uint16, msg LegacyOfflineMessage) error {
	fromUIN, parts := h.messagesFor(session, msg.FromUIN, msg.MsgType, msg.Message)
	for _, part := range parts {
		sent := msg.Timestamp
		body := binary.LittleEndian.AppendUint16(v5UINBody(fromUIN), uint16(sent.Year()))
		body = append(body, byte(sent.Month()), byte(sent.Day()), byte(sent.Hour()), byte(sent.Minute()))
		if err := h.send(session, command, appendV5Message(body, part)); err != nil {
			return err
		}
	}
	return nil
}

// sendOnlineMessage delivers a message in a form that V5 clients display.
func (h *V5Handler) sendOnlineMessage(session *LegacySession, fromUIN uint32, msgType uint16, text string) error {
	original := LegacyOfflineMessage{
		FromUIN: fromUIN, ToUIN: session.UIN, MsgType: msgType, Message: text, Timestamp: time.Now(),
	}
	sender, messages := h.messagesFor(session, fromUIN, msgType, text)
	return session.sendMessage(original, func() error {
		for _, msg := range messages {
			if err := h.send(session, ICQLegacySrvSysMsgOnline, appendV5Message(v5UINBody(sender), msg)); err != nil {
				return err
			}
		}
		return nil
	})
}

// handleMessage passes on a message (0x010E, 0x0456). The block of a plugin
// message stays behind its text.
func (h *V5Handler) handleMessage(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType, text := r.uint32(), r.uint16(), r.string()
	if msgType == v5ListMessage {
		msgType = r.uint16()
		r.uint32() // number of the list
	}
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	if msgType&^multiRecipientFlag == ICQLegacyMsgPlugin && len(r.data) > 0 {
		text += pluginSeparator + string(r.data)
	}

	client := session.v5Client()
	switch client.family {
	case v5FamilyPalm:
		if msgType == ICQLegacyMsgAuthDeny || msgType == ICQLegacyMsgAuthGrant {
			return h.handlePalmAnswer(session, target, msgType, text)
		}
	case v5FamilyMac:
		text = convertMessage(h.charsetOf(session), session.textCharset(h.charset), msgType, text)
		if v5DoublesApostrophes(msgType) {
			text = v5SingleApostrophes(text)
		}
	}
	if target != 0 {
		h.routeMessage(session, target, msgType, text)
	}
	return nil
}

// handleUserAdd adds one contact to the list of the session (0x053C) and
// reports it when it is online.
func (h *V5Handler) handleUserAdd(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed || target == 0 {
		h.malformed(session, pkt)
		return nil
	}
	session.AddContacts([]uint32{target})
	if users, err := h.addLists(session, []uint32{target}); err != nil || len(users) == 0 {
		return err
	}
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
func (h *V5Handler) sendAuthNeeded(session *LegacySession, uin uint32) error {
	return h.send(session, ICQLegacySrvAuthNeeded, v5UINBody(uin))
}

// sendUserOnline reports a contact as online.
func (h *V5Handler) sendUserOnline(session *LegacySession, uin uint32, status uint32) error {
	session.MarkContactOnline(uin)
	peer := h.peerAddress(uin)
	return h.send(session, ICQLegacySrvUserOnline, v5UserOnlineBody(
		session.v5Client().family, uin, v5PeerStatus(status, peer), peer, h.peerKey(session.UIN, uin)))
}

// sendUserOffline reports a contact as offline.
func (h *V5Handler) sendUserOffline(session *LegacySession, uin uint32) error {
	session.MarkContactOffline(uin)
	return h.send(session, ICQLegacySrvUserOffline, v5UINBody(uin))
}

// sendUserStatus reports the new status of a contact. A contact that the client
// shows as offline is reported as online.
func (h *V5Handler) sendUserStatus(session *LegacySession, uin uint32, status uint32) error {
	if !session.MarkContactOnline(uin) {
		return h.sendUserOnline(session, uin, status)
	}
	return h.send(session, ICQLegacySrvUserStatus, v5StatusBody(uin, v5PeerStatus(status, h.peerAddress(uin))))
}

// peerAddress returns the address at which V5 clients reach a user. A user who
// accepts no direct connections is reached through the server. Members connect to
// the host of an ActiveList over UDP, which the relay does not carry.
func (h *V5Handler) peerAddress(uin uint32) v5PeerAddress {
	if host := h.sessions.listHost(uin); host != nil {
		host.mu.RLock()
		defer host.mu.RUnlock()
		return v5PeerAddress{
			ip: host.Addr.IP, port: host.TCPPort, localIP: host.InternalIP, mode: host.DCType,
			version: host.DCVersion, subver: host.DCSubversion, features: host.v5.features,
		}
	}
	peer := h.sessions.directPeer(uin, ICQLegacyVersionV5)
	if peer == nil {
		address := v5PeerAddress{mode: v5ServerOnlyMode, version: v5ServerOnlyPeerVersion}
		if session := h.sessions.GetSession(uin); session != nil {
			address.infoTime = session.v5Client().infoTime
		}
		return address
	}
	endpoint := h.sessions.endpointOf(peer)
	peer.mu.RLock()
	defer peer.mu.RUnlock()
	webPort := peer.v5.webPort
	if h.sessions.relay != nil {
		webPort = 0 // the relay does not carry connections to the web server of a user
	}
	return v5PeerAddress{
		ip: endpoint.ip, port: endpoint.port, localIP: endpoint.localIP, mode: endpoint.mode,
		version: peer.DCVersion, subver: peer.DCSubversion,
		webPort: webPort, features: peer.v5.features, infoTime: peer.v5.infoTime,
		moreInfoTime: peer.v5.moreInfoTime, moreStatusTime: peer.v5.moreStatusTime,
	}
}

// peerKey returns the authentication key for connections between two users. It is
// the same for both of them and never 0 or 0xFFFFFFFF, which mean "no key".
func (h *V5Handler) peerKey(uin1, uin2 uint32) uint32 {
	mac := hmac.New(sha256.New, h.peerKeySecret)
	pair := binary.LittleEndian.AppendUint32(nil, min(uin1, uin2))
	mac.Write(binary.LittleEndian.AppendUint32(pair, max(uin1, uin2)))
	key := binary.LittleEndian.Uint32(mac.Sum(nil))
	if key == 0 || key == 0xFFFFFFFF {
		return 1
	}
	return key
}

// handlePeerKey sends the authentication key for connections to a user (0x06F4).
// The client waits for a reply also when the user is unknown or offline.
func (h *V5Handler) handlePeerKey(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	uin := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	return h.send(session, ICQLegacySrvPeerKey,
		binary.LittleEndian.AppendUint32(v5UINBody(uin), h.peerKey(session.UIN, uin)))
}

// handleSetStatus changes the status of the user (0x04D8).
func (h *V5Handler) handleSetStatus(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	status := r.uint32() &^ v5InvisibleListFollows
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	if status != session.GetStatus() {
		h.changeStatus(session, status)
	}
	if session.v5Client().family != v5Family2000a || len(r.data) < 5 {
		return nil
	}
	details := r.data
	session.setV5DetailsTime(r.uint8(), r.uint32())
	return h.sendDetails(session, details)
}

// sendDetails passes on changed details of a 2000a user to the contacts with the
// same client (0x01A4). The details start with their kind and date.
func (h *V5Handler) sendDetails(session *LegacySession, details []byte) error {
	var errs error
	status := v5PeerStatus(session.GetStatus(), h.peerAddress(session.UIN))
	for _, watcher := range h.sessions.VisibleWatchers(session) {
		if watcher.Version != ICQLegacyVersionV5 || watcher.v5Client().family != v5Family2000a {
			continue
		}
		body := append(v5StatusBody(session.UIN, status), details...)
		errs = errors.Join(errs, h.send(watcher, ICQLegacySrvUserStatus, body))
	}
	return errs
}

// handlePrivacyList replaces the invisible (0x06A4) or the visible (0x06AE) list
// of the user. The Macintosh client may announce either of them in its login.
func (h *V5Handler) handlePrivacyList(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	if pkt.Command == ICQLegacyCmdVisibleList {
		h.changeVisibility(session, func() { session.SetVisibleList(uins) })
		if session.v5Client().family != v5FamilyMac {
			return nil
		}
	} else {
		h.changeVisibility(session, func() { session.SetInvisibleList(uins) })
	}
	h.invisibleListArrived(session)
	h.releasePresence(session)
	return nil
}

// handlePrivacyChange adds a user to the invisible or the visible list or
// removes one (0x06B8).
func (h *V5Handler) handlePrivacyChange(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	target, list, add := r.uint32(), r.uint8(), r.uint8() != 0
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	h.changeVisibility(session, func() { session.changePrivacyList(target, list == v5PrivacyInvisible, add) })
	return nil
}

// handleReverseConnect asks another client to open a peer connection to this
// one (0x015E). A request that cannot be passed on is answered with a failure.
func (h *V5Handler) handleReverseConnect(session *LegacySession, pkt *v5Packet) error {
	target, request, extra, ok := parseV5PeerRequest(session.UIN, pkt.Data)
	if !ok {
		h.malformed(session, pkt)
		return nil
	}
	peer := h.sessions.directPeer(target, ICQLegacyVersionV5)
	understood := len(extra) == 0 || peer != nil && peer.v5Client().family == v5Family2000a
	if peer != nil && understood && h.sessions.isVisibleTo(peer, session.UIN) {
		request.Extra = extra
		err := h.dispatcher.SendPeerRequest(peer, h.sessions.relayedRequest(peer, request))
		if err == nil {
			return nil
		}
		h.logger.Debug("failed to pass on V5 peer request", "uin", session.UIN, "to", target, "err", err)
	}
	if len(extra) > 0 {
		// The 2000a client recognizes its request by the version and these bytes.
		body := v5ReconnectFailBody(target, request.OwnPort, request.TargetPort)
		body = binary.LittleEndian.AppendUint16(body, request.Version)
		return h.send(session, ICQLegacySrvReconnectFail, append(body, extra...))
	}
	return h.sendPeerRequestFailed(session, target, request.OwnPort, request.TargetPort)
}

// sendPeerRequest asks a client to open a peer connection (0x015E).
func (h *V5Handler) sendPeerRequest(session *LegacySession, request PeerRequest) error {
	if !session.v5Client().family.answersPeerRequests() && len(request.Extra) == 0 {
		return errNoPeerRequests
	}
	return h.send(session, ICQLegacySrvReconnect, v5PeerRequestBody(request))
}

// handleReverseConnectFailed tells the requester of a peer connection that this
// client could not open it (0x0168).
func (h *V5Handler) handleReverseConnectFailed(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	requester := h.sessions.directPeer(r.uint32(), ICQLegacyVersionV5)
	ownPort, targetPort := r.uint32(), r.uint32()
	if r.failed || requester == nil {
		return nil
	}
	if len(r.data) > 0 && requester.v5Client().family == v5Family2000a {
		body := append(v5ReconnectFailBody(session.UIN, ownPort, targetPort), r.data...)
		return h.send(requester, ICQLegacySrvReconnectFail, body)
	}
	return h.dispatcher.SendPeerRequestFailed(requester, session.UIN, ownPort, targetPort)
}

// sendPeerRequestFailed reports a failed peer request (0x0168).
func (h *V5Handler) sendPeerRequestFailed(session *LegacySession, fromUIN uint32, ownPort uint32, targetPort uint32) error {
	return h.send(session, ICQLegacySrvReconnectFail, v5ReconnectFailBody(fromUIN, ownPort, targetPort))
}

// handleRandomSet stores the group in which others can find the user for a random
// chat (0x0564).
func (h *V5Handler) handleRandomSet(session *LegacySession, pkt *v5Packet) error {
	setRandomGroup(session, pkt.Data)
	return nil
}

// handleRandomFind answers a search for a random chat partner (0x056E). A record
// of zeros means that nobody was found.
func (h *V5Handler) handleRandomFind(session *LegacySession, pkt *v5Packet) error {
	r := bodyReader{data: pkt.Data}
	group := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	family := session.v5Client().family
	body := v5RandomBody(family, 0, 0, v5PeerAddress{}, 0)
	if partner := h.randomPartner(session, group); partner != nil {
		peer := h.peerAddress(partner.UIN)
		body = v5RandomBody(family, partner.UIN, v5PeerStatus(partner.GetStatus(), peer),
			peer, h.peerKey(session.UIN, partner.UIN))
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvRandomFound, body)
}
