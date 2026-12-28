package icq_legacy

import (
	"context"
	"encoding/binary"
	"strings"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	// groupwareBroadcast is the message type of a broadcast.
	groupwareBroadcast uint16 = 20
	// groupwareBroadcastBatch is the number of stored broadcasts in one answer.
	groupwareBroadcastBatch = 5
	// groupwareAdministrator has the fields before the text of a broadcast from
	// the administrator: nick, first name, last name, email and an unused one.
	groupwareAdministrator = "ICQ Admin" + fieldSeparator + fieldSeparator + fieldSeparator + fieldSeparator + "3" + fieldSeparator
)

// parseBroadcast reads the text of a broadcast: subject, text, URL and label of
// the button. The code of the Cyrillic letter "ю" is also that of the separator,
// so additional separators belong to the text.
func parseBroadcast(charset encoding.Encoding, text string) (state.ICQBroadcast, bool) {
	fields := strings.Split(text, fieldSeparator)
	last := len(fields) - 1
	if last < 3 {
		return state.ICQBroadcast{}, false
	}
	return state.ICQBroadcast{
		Subject: decodeLegacyText(charset, fields[0]),
		Text:    decodeLegacyText(charset, strings.Join(fields[1:last-1], fieldSeparator)),
		URL:     decodeLegacyText(charset, fields[last-1]),
		Button:  decodeLegacyText(charset, fields[last]),
	}, true
}

// broadcastFields returns the four fields of a broadcast in a code page. The text
// is cut when they are longer than maxLen bytes with their separators.
func broadcastFields(charset encoding.Encoding, broadcast state.ICQBroadcast, maxLen int) string {
	subject, text := encodeLegacyField(charset, broadcast.Subject), encodeLegacyField(charset, broadcast.Text)
	url, button := encodeLegacyField(charset, broadcast.URL), encodeLegacyField(charset, broadcast.Button)
	text = cutText(text, max(0, maxLen-len(subject)-len(url)-len(button)-3))
	return strings.Join([]string{subject, text, url, button}, fieldSeparator)
}

// handleBroadcast sends a broadcast to the online users (0x0618) and also stores
// it for the others (0x060E). The answer to users without the right to broadcast
// is the acknowledgment too, since the protocol has no other.
func (h *GroupwareHandler) handleBroadcast(session *LegacySession, pkt *v3Packet) error {
	ctx := context.Background()
	r := bodyReader{data: pkt.Data}
	department := r.uint32()
	msgType := r.uint16()
	text := readGroupwareText(&r, groupwareBroadcast)
	broadcast, ok := parseBroadcast(session.textCharset(h.charset), text)
	if r.failed || !ok || msgType != groupwareBroadcast {
		h.malformed(session, pkt)
		return nil
	}
	broadcast.Sender, broadcast.Department = session.UIN, department

	_, allowed, err := h.service.GroupwareAccount(ctx, session.UIN)
	if err == nil && !allowed {
		h.logger.Info("broadcast refused", "uin", session.UIN)
		return nil
	}
	stored := pkt.Command == ICQLegacyCmdBroadcastAll
	if err == nil && stored {
		broadcast, err = h.service.StoreBroadcast(ctx, broadcast)
	}
	var receivers []*LegacySession
	if err == nil {
		receivers, err = h.service.BroadcastReceivers(ctx, broadcast)
	}
	if err != nil {
		h.logger.Error("failed to send broadcast", "uin", session.UIN, "err", err)
		return nil
	}
	h.logger.Info("broadcast", "uin", session.UIN, "department", department, "stored", stored, "receivers", len(receivers))
	for _, receiver := range receivers {
		if err := h.deliverBroadcast(ctx, receiver, broadcast, stored); err != nil {
			h.logger.Debug("failed to deliver broadcast", "to", receiver.UIN, "err", err)
		}
	}
	return nil
}

// deliverBroadcast sends a broadcast to an online user. Other clients than
// Groupware get it as the server broadcast of their protocol.
func (h *GroupwareHandler) deliverBroadcast(ctx context.Context, to *LegacySession, broadcast state.ICQBroadcast, stored bool) error {
	charset := to.textCharset(h.charset)
	switch {
	case !to.Groupware:
		msgType, text := h.service.CompleteMessage(ctx, broadcast.Sender, charset, ICQLegacyMsgBroadcast,
			broadcastFields(charset, broadcast, groupwareMaxText))
		return h.dispatcher.SendOnlineMessage(to, broadcast.Sender, msgType, text)
	case !stored:
		body := binary.LittleEndian.AppendUint16(v3UINBody(broadcast.Sender), groupwareBroadcast)
		body = appendString(body, broadcastFields(charset, broadcast, groupwareMaxText))
		return h.reply(to, h.nextMessageID(), ICQLegacySrvBroadcastOnline, body)
	}
	if err := h.sendStoredBroadcast(to, broadcast); err != nil {
		return err
	}
	return h.send(to, ICQLegacySrvBroadcastsDone, []byte{0})
}

// sendStoredBroadcast sends a stored broadcast to a Groupware client (0x038E).
func (h *GroupwareHandler) sendStoredBroadcast(session *LegacySession, broadcast state.ICQBroadcast) error {
	var sender string
	if broadcast.Sender == state.ICQAdministrator {
		sender = groupwareAdministrator
	}
	body := binary.LittleEndian.AppendUint32(v3UINBody(broadcast.Sender), uint32(broadcast.Sent.Unix()))
	body = binary.LittleEndian.AppendUint16(body, groupwareBroadcast)
	body = appendString(body, sender+broadcastFields(session.textCharset(h.charset), broadcast, groupwareMaxText-len(sender)))
	if len(body) < groupwarePartLen {
		body = append(body, 0)
	}
	return h.reply(session, h.nextMessageID(), ICQLegacySrvBroadcast, body)
}

// handleBroadcastsReq sends the stored broadcasts after the last one that the
// client has shown (0x0604). A client that has shown none gets none. The end is
// reported only after a broadcast, with 1 when there are more.
func (h *GroupwareHandler) handleBroadcastsReq(session *LegacySession, pkt *v3Packet) error {
	r := bodyReader{data: pkt.Data}
	after := r.uint32()
	if r.failed {
		h.malformed(session, pkt)
		return nil
	}
	if after == 0 {
		return nil
	}
	broadcasts, err := h.service.BroadcastsAfter(context.Background(), session.UIN, time.Unix(int64(after), 0), groupwareBroadcastBatch+1)
	if err != nil {
		h.logger.Error("failed to get broadcasts", "uin", session.UIN, "err", err)
	}
	if len(broadcasts) == 0 {
		return nil
	}
	var more byte
	if len(broadcasts) > groupwareBroadcastBatch {
		broadcasts, more = broadcasts[:groupwareBroadcastBatch], 1
	}
	for _, broadcast := range broadcasts {
		if err := h.sendStoredBroadcast(session, broadcast); err != nil {
			return err
		}
	}
	return h.reply(session, pkt.RequestID, ICQLegacySrvBroadcastsDone, []byte{more})
}
