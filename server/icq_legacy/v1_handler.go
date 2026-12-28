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

// v1ProfileLimits are the lengths of the input fields for user info in V1 clients.
var v1ProfileLimits = profileLimits{
	nickname: 20, name: 20, email: 40, city: 50, state: 2, phone: 40, homepage: 100, about: 255,
}

// v1CatalogClient describes the catalogs of V1 clients. They keep showing an
// entry after its deletion, so they get no deletions.
var v1CatalogClient = catalogClient{maxProgramKind: state.ICQProgramGeneratedFile}

// V1Handler handles ICQ V1 protocol packets.
type V1Handler struct {
	BaseHandler
	charset encoding.Encoding
	replies *replyCache

	// passwordOKRepeats are the times after which a confirmed password is
	// confirmed again. The client ignores a confirmation that arrives before
	// its TCP listener is ready, and it does not ask again.
	passwordOKRepeats []time.Duration
}

// NewV1Handler creates a new V1 protocol handler. The charset is the code page
// of the clients.
func NewV1Handler(
	sessions *LegacySessionManager,
	service LegacyService,
	sender PacketSender,
	charset encoding.Encoding,
	logger *slog.Logger,
) *V1Handler {
	return &V1Handler{
		BaseHandler:       BaseHandler{sessions: sessions, service: service, sender: sender, logger: logger},
		charset:           charset,
		replies:           newReplyCache(),
		passwordOKRepeats: []time.Duration{time.Second, 3 * time.Second},
	}
}

// Handle processes a V1 protocol packet.
func (h *V1Handler) Handle(session *LegacySession, addr *net.UDPAddr, packet []byte) error {
	pkt, err := parseV1Packet(packet)
	if err != nil {
		return fmt.Errorf("parsing V1 packet: %w", err)
	}
	if session != nil && session.Version != ICQLegacyVersionV1 {
		session = nil
	}

	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdGetDeps:
		return h.handleBeforeLogin(addr, pkt, packet)
	case ICQLegacyCmdLogin:
		if session != nil && session.UIN == pkt.UIN {
			return h.sendAck(session, pkt.SeqNum)
		}
		return h.handleBeforeLogin(addr, pkt, packet)
	case ICQLegacyCmdFirstLogin:
		return h.sender.SendPacket(addr, buildV1Packet(ICQLegacySrvAck, pkt.SeqNum, nil))
	}

	if session == nil {
		if pkt.Command == ICQLegacyCmdAck || pkt.Command == ICQLegacyCmdLogoff {
			return nil
		}
		return h.sendNotConnected(addr)
	}
	if pkt.UIN != session.UIN {
		h.logger.Warn("dropping V1 packet: UIN does not match session",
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

	if !session.markSeen(pkt.SeqNum) {
		return h.sendAck(session, pkt.SeqNum)
	}

	if err := h.sendAck(session, pkt.SeqNum); err != nil {
		return err
	}
	if handler := h.command(pkt.Command); handler != nil {
		return handler(session, pkt)
	}
	return nil
}

// command returns the handler of a command, or nil for a command that needs
// only an acknowledgment.
func (h *V1Handler) command(command uint16) func(*LegacySession, *v1Packet) error {
	switch command {
	case ICQLegacyCmdContactList:
		return h.handleContactList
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
		return h.handleUpdateBasic
	case ICQLegacyCmdUpdateDetail:
		return h.handleUpdateDetail
	case ICQLegacyCmdSetPassword:
		return h.handleSetPassword
	case ICQLegacyCmdReconnect:
		return h.handleReverseConnect
	case ICQLegacyCmdReconnectFail:
		return h.handleReverseConnectFailed
	case ICQLegacyCmdGetServers, ICQLegacyCmdGetPrograms, ICQLegacyCmdGetTips:
		return h.handleCatalogReq
	case ICQLegacyCmdWatchSignup, ICQLegacyCmdAddMeAtSignup:
		return h.handleSignupWatchReq
	}
	return nil
}

// sendAck acknowledges a client packet.
func (h *V1Handler) sendAck(session *LegacySession, seqNum uint16) error {
	return h.sender.SendToSession(session, buildV1Packet(ICQLegacySrvAck, seqNum, nil))
}

// sendNotConnected tells a client that it has no session (0x00F0).
func (h *V1Handler) sendNotConnected(addr *net.UDPAddr) error {
	return h.sender.SendPacket(addr, buildV1Packet(ICQLegacySrvNotConnected, 0, nil))
}

// sendKick ends the session of a client (0x0028).
func (h *V1Handler) sendKick(session *LegacySession) error {
	return h.sender.SendPacket(session.Addr, buildV1Packet(ICQLegacySrvSetOffline, 0, v1UINBody(session.UIN)))
}

// send sends a numbered packet to a session.
func (h *V1Handler) send(session *LegacySession, command uint16, body []byte) error {
	return h.sender.SendToSession(session, buildV1Packet(command, session.NextServerSeqNum(), body))
}

// handleBeforeLogin processes a request that needs no session. A repeated copy
// gets the same reply without being executed again.
func (h *V1Handler) handleBeforeLogin(addr *net.UDPAddr, pkt *v1Packet, packet []byte) error {
	if err := h.sender.SendPacket(addr, buildV1Packet(ICQLegacySrvAck, pkt.SeqNum, nil)); err != nil {
		return err
	}

	ctx := context.Background()
	var session *LegacySession
	reply := h.replies.once(addr.String()+"/"+string(packet), func() []byte {
		switch pkt.Command {
		case ICQLegacyCmdRegNewUser:
			return h.register(ctx, addr, pkt)
		case ICQLegacyCmdGetDeps:
			return h.checkPassword(ctx, addr, pkt)
		}
		var refusal uint16
		if session, refusal = h.login(ctx, addr, pkt); session != nil {
			return nil
		}
		return buildV1Packet(refusal, 0, nil)
	})
	if session != nil {
		return h.completeLogin(session)
	}
	if reply == nil {
		return nil
	}
	return h.sender.SendPacket(addr, reply)
}

// register creates an account (0x03FC) and returns the reply with its UIN. The
// body is the password and two 32-bit values that carry no information.
func (h *V1Handler) register(ctx context.Context, addr *net.UDPAddr, pkt *v1Packet) []byte {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	if r.failed || password == "" {
		h.logger.Debug("malformed V1 registration", "addr", addr.String())
		return buildV1Packet(ICQLegacySrvRegistrationFail, 0, nil)
	}
	uin, err := h.service.RegisterNewUser(ctx, "", "", "", "", password)
	if err != nil {
		h.logger.Info("V1 registration refused", "addr", addr.String(), "err", err)
		return buildV1Packet(ICQLegacySrvRegistrationFail, 0, nil)
	}
	return buildV1Packet(ICQLegacySrvNewUIN, 0, v1UINBody(uin))
}

// checkPassword checks the password of an existing account (0x03F2) before the
// client logs in, and returns the reply.
func (h *V1Handler) checkPassword(ctx context.Context, addr *net.UDPAddr, pkt *v1Packet) []byte {
	r := bodyReader{data: pkt.Data}
	uin, password := r.uint32(), r.string()
	if r.failed {
		h.logger.Debug("malformed V1 password check", "addr", addr.String())
		return buildV1Packet(ICQLegacySrvPasswordWrong, 0, v1UINBody(uin))
	}
	ok, err := h.service.ValidateCredentials(ctx, addr, uin, password)
	if err != nil {
		h.logger.Error("V1 password check failed", "uin", uin, "err", err)
	}
	if !ok {
		return buildV1Packet(ICQLegacySrvPasswordWrong, 0, v1UINBody(uin))
	}

	reply := buildV1Packet(ICQLegacySrvUserDepsList, 0, v1UINBody(uin))
	for _, delay := range h.passwordOKRepeats {
		time.AfterFunc(delay, func() {
			if h.sessions.GetSessionByAddr(addr) == nil {
				_ = h.sender.SendPacket(addr, reply)
			}
		})
	}
	return reply
}

// login checks a login request (0x03E8) and creates its session. It returns
// nil when the login is refused.
func (h *V1Handler) login(ctx context.Context, addr *net.UDPAddr, pkt *v1Packet) (*LegacySession, uint16) {
	r := bodyReader{data: pkt.Data}
	port, password := r.uint32(), r.string()
	r.uint32() // constant 0x69
	localIP, mode, status := r.uint32(), r.uint8(), r.uint32()
	if r.failed {
		h.logger.Debug("malformed V1 login", "uin", pkt.UIN, "addr", addr.String())
		return nil, ICQLegacySrvWrongPasswd
	}
	if h.sessions.refusesReturn(pkt.UIN, localIP, port) {
		return nil, ICQLegacySrvBusy
	}

	result, err := h.service.AuthenticateUser(ctx, addr, AuthRequest{
		UIN:      pkt.UIN,
		Password: password,
		Status:   status,
		TCPPort:  port,
		Version:  ICQLegacyVersionV1,
	})
	if err != nil {
		h.logger.Error("V1 authentication error", "uin", pkt.UIN, "err", err)
		return nil, ICQLegacySrvWrongPasswd
	}
	if !result.Success {
		h.logger.Info("V1 login refused", "uin", pkt.UIN, "error_code", result.ErrorCode)
		return nil, ICQLegacySrvWrongPasswd
	}

	session, err := h.sessions.CreateSession(pkt.UIN, addr, ICQLegacyVersionV1, result.oscarSession)
	if err != nil {
		h.logger.Error("failed to create V1 session", "uin", pkt.UIN, "err", err)
		return nil, ICQLegacySrvWrongPasswd
	}
	session.markSeen(pkt.SeqNum)
	session.SetStatus(status)
	session.SetDirectConnectionInfo(port, localIP, ICQLegacyVersionV1, mode)
	session.Password = password
	return session, 0
}

// completeLogin sends the login reply and tells the contacts of the user.
func (h *V1Handler) completeLogin(session *LegacySession) error {
	if err := h.send(session, ICQLegacySrvHello, v1LoginReplyBody(session.UIN, session.Addr.IP)); err != nil {
		return err
	}
	h.logger.Info("V1 login successful", "uin", session.UIN, "session_id", session.SessionID)
	h.announceLogin(session)
	return nil
}

// handleContactList adds contacts to the list of the session (0x0406) and
// reports those that are online. Clients send a long list in several packets.
func (h *V1Handler) handleContactList(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	uins := r.uins()
	if r.failed {
		h.logger.Debug("malformed V1 contact list", "uin", session.UIN)
		return nil
	}
	session.AddContacts(uins)

	result, err := h.service.ProcessContactList(context.Background(), session.Instance, ContactListRequest{
		UIN:      session.UIN,
		Contacts: uins,
	})
	if err != nil {
		h.logger.Error("failed to process V1 contact list", "uin", session.UIN, "err", err)
		return nil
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
	return nil
}

// sendAuthNeeded tells the client that the user has no authorization from a
// contact (0x01B8). The client shows that contact as waiting for authorization.
func (h *V1Handler) sendAuthNeeded(session *LegacySession, uin uint32) error {
	return h.send(session, ICQLegacySrvAuthNeeded, v1UINBody(uin))
}

// sendUserOnline reports a contact as online with the address for connections
// between clients.
func (h *V1Handler) sendUserOnline(session *LegacySession, uin uint32, status uint32) error {
	session.MarkContactOnline(uin)
	body := v1UserOnlineBody(uin, v1Status(status), h.peerAddress(uin))
	return h.send(session, ICQLegacySrvUserOnline, body)
}

// sendUserOffline reports a contact as offline.
func (h *V1Handler) sendUserOffline(session *LegacySession, uin uint32) error {
	session.MarkContactOffline(uin)
	return h.send(session, ICQLegacySrvUserOffline, v1UINBody(uin))
}

// sendUserStatus reports the new status of a contact. A contact that the client
// shows as offline is reported as online.
func (h *V1Handler) sendUserStatus(session *LegacySession, uin uint32, status uint32) error {
	if !session.MarkContactOnline(uin) {
		return h.sendUserOnline(session, uin, status)
	}
	return h.send(session, ICQLegacySrvUserStatus, binary.LittleEndian.AppendUint32(v1UINBody(uin), v1Status(status)))
}

// peerAddress returns the address at which V1 clients reach a user.
func (h *V1Handler) peerAddress(uin uint32) v1PeerAddress {
	peer := h.sessions.directPeer(uin, ICQLegacyVersionV1)
	if peer == nil {
		return v1PeerAddress{mode: v1NoConnection}
	}
	endpoint := h.sessions.endpointOf(peer)
	return v1PeerAddress(endpoint)
}

// sendOnlineMessage delivers a message in a form that V1 clients display.
func (h *V1Handler) sendOnlineMessage(session *LegacySession, fromUIN uint32, msgType uint16, text string) error {
	messages := v1Messages(msgType, text)
	if len(messages) == 0 {
		h.logger.Debug("message type has no V1 form", "to", session.UIN, "from", fromUIN, "type", msgType)
	}
	original := LegacyOfflineMessage{
		FromUIN: fromUIN, ToUIN: session.UIN, MsgType: msgType, Message: text, Timestamp: time.Now(),
	}
	return session.sendMessage(original, func() error {
		for _, msg := range messages {
			if err := h.send(session, ICQLegacySrvSysMsgOnline, v1MessageBody(fromUIN, msg)); err != nil {
				return err
			}
		}
		return nil
	})
}

// handleMessage passes on a message (0x010E, 0x0456).
func (h *V1Handler) handleMessage(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	target, msgType, text := r.uint32(), r.uint16(), r.string()
	if r.failed {
		h.logger.Debug("malformed V1 message", "uin", session.UIN)
		return nil
	}
	h.routeMessage(session, target, msgType, text)
	return nil
}

// handleSetStatus changes the status of the user (0x04D8).
func (h *V1Handler) handleSetStatus(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	status := r.uint32()
	if !r.failed {
		h.changeStatus(session, status)
	}
	return nil
}

// handleOfflineMsgAck deletes the stored messages after their delivery (0x0442).
func (h *V1Handler) handleOfflineMsgAck(session *LegacySession, _ *v1Packet) error {
	if err := h.service.AckOfflineMessages(context.Background(), session.UIN); err != nil {
		h.logger.Error("failed to delete offline messages", "uin", session.UIN, "err", err)
	}
	return nil
}

// handleOfflineMsgReq sends the stored messages (0x044C). They are deleted when
// the client confirms the end of the list.
func (h *V1Handler) handleOfflineMsgReq(session *LegacySession, _ *v1Packet) error {
	stored, err := h.service.GetOfflineMessages(context.Background(), session.UIN)
	if err != nil {
		h.logger.Error("failed to get offline messages", "uin", session.UIN, "err", err)
		return nil
	}
	if len(stored) == 0 {
		return nil
	}
	for _, msg := range stored {
		for _, part := range v1Messages(msg.MsgType, msg.Message) {
			body := v1OfflineMessageBody(msg.FromUIN, msg.Timestamp, part)
			if err := h.send(session, ICQLegacySrvSysMsgOffline, body); err != nil {
				return err
			}
		}
	}
	return h.send(session, ICQLegacySrvSysMsgDone, nil)
}

// handleSearchUIN searches for a user by UIN (0x041A).
func (h *V1Handler) handleSearchUIN(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	searchID, target := r.uint16(), r.uint32()
	if r.failed {
		return nil
	}
	return h.sendSearchResults(session, searchID, []uint32{target})
}

// handleSearchUser searches for users by name or email address (0x0424).
func (h *V1Handler) handleSearchUser(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	searchID := r.uint16()
	nick, first, last, email := h.text(session, &r), h.text(session, &r), h.text(session, &r), h.text(session, &r)
	if r.failed {
		return nil
	}
	results, err := h.service.SearchByName(context.Background(), session.UIN, nick, first, last, email)
	if err != nil {
		h.logger.Debug("V1 search failed", "uin", session.UIN, "err", err)
	}
	uins := make([]uint32, 0, len(results))
	for _, result := range results {
		uins = append(uins, result.UIN)
	}
	return h.sendSearchResults(session, searchID, uins)
}

// sendSearchResults sends the users that exist, then the end of the search.
func (h *V1Handler) sendSearchResults(session *LegacySession, searchID uint16, uins []uint32) error {
	id := binary.LittleEndian.AppendUint16(nil, searchID)
	for _, uin := range uins {
		info := h.userProfile(session.UIN, uin, session.textCharset(h.charset), v1ProfileLimits)
		if info == nil {
			continue
		}
		body := append(id[:2:2], v1BasicInfoBody(info)...)
		if err := h.send(session, ICQLegacySrvSearchFound, body); err != nil {
			return err
		}
	}
	return h.send(session, ICQLegacySrvSearchDone, id)
}

// text reads a string in the code page of the client.
func (h *V1Handler) text(session *LegacySession, r *bodyReader) string {
	return decodeLegacyText(session.textCharset(h.charset), r.string())
}

// handleInfoReq sends the basic info of a user (0x0460).
func (h *V1Handler) handleInfoReq(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		return nil
	}
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), v1ProfileLimits)
	if info == nil {
		return h.send(session, ICQLegacySrvInvalidUIN, v1UINBody(target))
	}
	return h.send(session, ICQLegacySrvInfoReply, v1BasicInfoBody(info))
}

// handleExtInfoReq sends the extended info of a user (0x046A).
func (h *V1Handler) handleExtInfoReq(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	target := r.uint32()
	if r.failed {
		return nil
	}
	info := h.userProfile(session.UIN, target, session.textCharset(h.charset), v1ProfileLimits)
	if info == nil {
		return h.send(session, ICQLegacySrvNoExtInfo, v1UINBody(target))
	}
	return h.send(session, ICQLegacySrvExtInfoReply, v1ExtInfoBody(info))
}

// handleUpdateBasic stores the basic info of the user (0x04A6).
func (h *V1Handler) handleUpdateBasic(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	r.uint16() // always 0
	info := LegacyUserInfo{Nickname: h.text(session, &r), FirstName: h.text(session, &r), LastName: h.text(session, &r), Email: h.text(session, &r)}
	authRequired := r.uint8() == 0
	if r.failed {
		return h.send(session, ICQLegacySrvUpdateBasicFail, nil)
	}
	err := errors.Join(
		h.storeBasicInfo(session.UIN, info),
		h.service.SetAuthMode(context.Background(), session.UIN, authRequired),
	)
	if err != nil {
		h.logger.Error("failed to update basic info", "uin", session.UIN, "err", err)
		return h.send(session, ICQLegacySrvUpdateBasicFail, nil)
	}
	return h.send(session, ICQLegacySrvUpdatedBasic, nil)
}

// handleUpdateDetail stores the extended info of the user (0x04B0).
func (h *V1Handler) handleUpdateDetail(session *LegacySession, pkt *v1Packet) error {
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
	if r.failed {
		return h.send(session, ICQLegacySrvUpdateDetailFail, nil)
	}
	if err := h.storeExtInfo(session.UIN, info); err != nil {
		h.logger.Error("failed to update extended info", "uin", session.UIN, "err", err)
		return h.send(session, ICQLegacySrvUpdateDetailFail, nil)
	}
	return h.send(session, ICQLegacySrvUpdatedDetail, nil)
}

// handleSetPassword changes the password of the user (0x049C). A refused
// request is returned to the client, which has no other failure reply.
func (h *V1Handler) handleSetPassword(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	password := r.string()
	err := errors.New("malformed request")
	if !r.failed && password != "" {
		err = h.service.SetPassword(context.Background(), session.UIN, "", password)
	}
	if err != nil {
		h.logger.Info("V1 password change refused", "uin", session.UIN, "err", err)
		request := buildV1Packet(pkt.Command, pkt.SeqNum, append(v1UINBody(pkt.UIN), pkt.Data...))
		return h.send(session, ICQLegacySrvBounce, request)
	}
	session.Password = password
	return h.send(session, ICQLegacySrvPasswordChanged, nil)
}

// handleReverseConnect asks another client to open a peer connection to this
// one (0x015E). The requester waits without a time limit, so a request that
// cannot be passed on is answered with a failure.
func (h *V1Handler) handleReverseConnect(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	target, ip, port, mode := r.uint32(), r.uint32(), r.uint32(), r.uint32()
	if r.failed {
		return nil
	}
	peer := h.sessions.directPeer(target, ICQLegacyVersionV1)
	if peer != nil && h.sessions.isVisibleTo(peer, session.UIN) {
		err := h.dispatcher.SendPeerRequest(peer, h.sessions.relayedRequest(peer, PeerRequest{
			FromUIN: session.UIN, IP: ip, Port: port, Mode: uint8(mode), Version: ICQLegacyVersionV1,
		}))
		if err == nil {
			return nil
		}
		h.logger.Debug("failed to pass on V1 peer request", "uin", session.UIN, "to", target, "err", err)
	}
	return h.sendPeerRequestFailed(session, target)
}

// sendPeerRequest asks a client to open a peer connection (0x015E).
func (h *V1Handler) sendPeerRequest(session *LegacySession, request PeerRequest) error {
	body := v1UINBody(session.UIN)
	for _, value := range []uint32{request.FromUIN, request.IP, request.Port} {
		body = binary.LittleEndian.AppendUint32(body, value)
	}
	return h.send(session, ICQLegacySrvReconnect, append(body, request.Mode))
}

// handleReverseConnectFailed tells the requester of a peer connection that this
// client could not open it (0x0168).
func (h *V1Handler) handleReverseConnectFailed(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	requester := h.sessions.directPeer(r.uint32(), ICQLegacyVersionV1)
	if r.failed || requester == nil {
		return nil
	}
	return h.dispatcher.SendPeerRequestFailed(requester, session.UIN, 0, 0)
}

// sendPeerRequestFailed reports a failed peer request (0x0168).
func (h *V1Handler) sendPeerRequestFailed(session *LegacySession, fromUIN uint32) error {
	return h.send(session, ICQLegacySrvReconnectFail, v1UINBody(fromUIN))
}

// handleCatalogReq sends the record after the version of the client from the
// server list (0x04BA), the external programs (0x04C4) or the tips (0x04CE).
// The client asks again after each record.
func (h *V1Handler) handleCatalogReq(session *LegacySession, pkt *v1Packet) error {
	r := bodyReader{data: pkt.Data}
	body := h.nextCatalogPacket(pkt.Command, r.uint32(), v1CatalogClient, session.textCharset(h.charset))
	if r.failed || body == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvCatalog, body)
}

// handleSignupWatchReq stores a request about a person who is not registered yet
// (0x0474, 0x047E).
func (h *V1Handler) handleSignupWatchReq(session *LegacySession, pkt *v1Packet) error {
	h.handleSignupWatch(session, pkt.Command, pkt.Data)
	return nil
}
