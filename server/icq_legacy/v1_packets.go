package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// v1NoConnection is the connection mode of a client that accepts no peer
// connections. V1 clients then offer to send through the server.
const v1NoConnection uint8 = 3

// v1Packet is a packet from a V1 client.
type v1Packet struct {
	Command uint16
	SeqNum  uint16
	UIN     uint32 // 0 for requests that do not start with the UIN of the client
	Data    []byte // the body after the UIN
}

// parseV1Packet reads the header of a client packet and the UIN of the client.
func parseV1Packet(packet []byte) (*v1Packet, error) {
	r := bodyReader{data: packet}
	r.uint16() // version
	pkt := &v1Packet{Command: r.uint16(), SeqNum: r.uint16()}
	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdGetDeps, ICQLegacyCmdFirstLogin:
	default:
		pkt.UIN = r.uint32()
	}
	if r.failed {
		return nil, errors.New("packet too short")
	}
	pkt.Data = r.data
	return pkt, nil
}

// v1PeerAddress says how other clients reach a V1 client.
type v1PeerAddress struct {
	ip      net.IP
	port    uint32
	localIP uint32 // in network byte order when written little-endian
	mode    uint8
}

// buildV1Packet builds a packet for a V1 client.
func buildV1Packet(command uint16, seqNum uint16, body []byte) []byte {
	return buildPacket(ICQLegacyVersionV1, command, seqNum, body)
}

// v1UINBody returns a body that holds only a UIN.
func v1UINBody(uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, uin)
}

// v1LoginReplyBody returns the body of the login reply: the UIN and the
// address of the client as the server sees it.
func v1LoginReplyBody(uin uint32, ip net.IP) []byte {
	return append(v1UINBody(uin), ipv4Bytes(ip)...)
}

// v1UserOnlineBody returns the 21-byte body of the contact online packet.
func v1UserOnlineBody(uin uint32, status uint32, peer v1PeerAddress) []byte {
	body := append(v1UINBody(uin), ipv4Bytes(peer.ip)...)
	body = binary.LittleEndian.AppendUint32(body, peer.port)
	body = binary.LittleEndian.AppendUint32(body, peer.localIP)
	body = append(body, peer.mode)
	return binary.LittleEndian.AppendUint32(body, status)
}

// v1MessageBody returns the body of a message delivered live.
func v1MessageBody(fromUIN uint32, msg legacyMessage) []byte {
	body := binary.LittleEndian.AppendUint16(v1UINBody(fromUIN), msg.msgType)
	return appendString(body, msg.text)
}

// v1OfflineMessageBody returns the body of a stored message with its send time.
func v1OfflineMessageBody(fromUIN uint32, sent time.Time, msg legacyMessage) []byte {
	body := binary.LittleEndian.AppendUint16(v1UINBody(fromUIN), uint16(sent.Year()))
	body = append(body, byte(sent.Month()), byte(sent.Day()), byte(sent.Hour()), byte(sent.Minute()))
	body = binary.LittleEndian.AppendUint16(body, msg.msgType)
	return appendString(body, msg.text)
}

// v1BasicInfoBody returns the UIN, the names, the email address and the
// authorization byte of a user: 0 = authorization required, 1 = anyone may add.
func v1BasicInfoBody(info *LegacyUserInfo) []byte {
	body := v1UINBody(info.UIN)
	for _, s := range []string{info.Nickname, info.FirstName, info.LastName, info.Email} {
		body = appendString(body, s)
	}
	if info.AuthRequired {
		return append(body, 0)
	}
	return append(body, 1)
}

// v1ExtInfoBody returns the body of the extended user info reply.
func v1ExtInfoBody(info *LegacyUserInfo) []byte {
	body := appendString(v1UINBody(info.UIN), info.City)
	body = binary.LittleEndian.AppendUint16(body, info.Country)
	body = append(body, info.TimeZone)
	body = appendString(body, info.State)
	body = binary.LittleEndian.AppendUint16(body, info.Age)
	body = append(body, info.Gender)
	for _, s := range []string{info.Phone, info.Homepage, info.About} {
		body = appendString(body, s)
	}
	return body
}
