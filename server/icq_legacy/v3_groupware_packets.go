package icq_legacy

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patrickmn/go-cache"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	// groupwarePartLen is the number of body bytes in one part of a long packet.
	groupwarePartLen = 470
	// groupwareMaxText is the longest message text in bytes, without the
	// terminating NUL.
	groupwareMaxText = 2303
	// groupwareMaxParts limits the parts of one client request.
	groupwareMaxParts = 16
	// groupwareMaxRequests limits the incomplete requests of all clients.
	groupwareMaxRequests = 1000
	// groupwareDepartmentsLen is the space in bytes for the departments in the
	// largest packet that the client accepts.
	groupwareDepartmentsLen = 670
	// groupwareNoCompany is the company name of a server that has none.
	groupwareNoCompany = "*"
	// groupwareNoDay is the day or month of birth that a user has not entered.
	groupwareNoDay uint8 = 0xFF
)

// fragmentJoiner collects the parts of long client requests (0x05D2).
type fragmentJoiner struct {
	mu       sync.Mutex
	requests *cache.Cache
}

func newFragmentJoiner() *fragmentJoiner {
	return &fragmentJoiner{requests: cache.New(time.Minute, time.Minute)}
}

// join adds a part and returns the whole request when all parts are there, or
// nil. A part starts with its index and the number of parts. The first part goes
// on with the header of the request. The last part may be empty.
func (j *fragmentJoiner) join(addr *net.UDPAddr, pkt *v3Packet) *v3Packet {
	r := bodyReader{data: pkt.Data}
	index, count := int(r.uint8()), int(r.uint8())
	if r.failed || index >= count || count > groupwareMaxParts {
		return nil
	}

	j.mu.Lock()
	defer j.mu.Unlock()
	key := fmt.Sprintf("%s/%d", addr, pkt.RequestID)
	parts := make([][]byte, count)
	if stored, ok := j.requests.Get(key); ok && len(stored.([][]byte)) == count {
		parts = stored.([][]byte)
	} else if j.requests.ItemCount() >= groupwareMaxRequests {
		return nil
	}
	parts[index] = append([]byte{}, r.data...)
	var whole []byte
	for _, part := range parts {
		if part == nil {
			j.requests.SetDefault(key, parts)
			return nil
		}
		whole = append(whole, part...)
	}
	j.requests.Delete(key)
	request, err := parseV3Packet(whole)
	if err != nil {
		return nil
	}
	return request
}

// groupwareJoinable reports whether the client can read a command that arrives
// in parts.
func groupwareJoinable(command uint16) bool {
	switch command {
	case ICQLegacySrvSysMsgOffline, ICQLegacySrvSysMsgOnline, ICQLegacySrvInfoReply, ICQLegacySrvUserInfoBasic,
		ICQLegacySrvUserInfoWork, ICQLegacySrvUserInfoWWeb, ICQLegacySrvUserInfoHome, ICQLegacySrvUserInfoHWeb,
		ICQLegacySrvBoard, ICQLegacySrvRegisterInfo, ICQLegacySrvBroadcast, ICQLegacySrvBroadcastOnline:
		return true
	}
	return false
}

// groupwareParts returns the bodies of the packets (0x0366) that carry a long
// packet in the given pieces. The first one holds the header of that packet.
func groupwareParts(command, requestID uint16, uin uint32, pieces [][]byte) [][]byte {
	parts := make([][]byte, len(pieces))
	for i, piece := range pieces {
		parts[i] = []byte{byte(i), byte(len(pieces))}
		if i == 0 {
			parts[i] = append(parts[i], buildV3Packet(command, 0, requestID, uin, nil)...)
		}
		parts[i] = append(parts[i], piece...)
	}
	return parts
}

// groupwareDepartments returns a list of departments: its version, the number of
// departments, their codes and names, and the company name. Departments that
// don't fit into one packet are left out, since the client can't read a longer
// list.
func groupwareDepartments(list state.ICQDepartmentList, charset encoding.Encoding) []byte {
	var count uint32
	var entries []byte
	for _, department := range list.Departments {
		entry := binary.LittleEndian.AppendUint32(nil, department.Code)
		entry = appendString(entry, encodeLegacyText(charset, department.Name))
		if len(entries)+len(entry) > groupwareDepartmentsLen {
			continue
		}
		entries = append(entries, entry...)
		count++
	}
	body := binary.LittleEndian.AppendUint32(nil, list.Version)
	body = binary.LittleEndian.AppendUint32(body, count)
	return appendString(append(body, entries...), groupwareNoCompany)
}

// readGroupwareText reads the text of a message. Contacts arrive as a binary
// list and are returned as the text of other clients: the count, then number and
// nick of each contact. The client cuts off the end of a text whose length is a
// multiple of the size of a part.
func readGroupwareText(r *bodyReader, msgType uint16) string {
	if msgType&^multiRecipientFlag != ICQLegacyMsgContacts {
		if len(r.data) >= 2 {
			if length := int(binary.LittleEndian.Uint16(r.data)); length > len(r.data)-2 {
				text := string(r.data[2:])
				r.data = nil
				return text
			}
		}
		return r.string()
	}
	r.uint32() // length of the list in bytes
	count := int(r.uint16())
	fields := []string{strconv.Itoa(count)}
	for range count {
		uin, nick := r.uint32(), r.string()
		if r.failed {
			return ""
		}
		fields = append(fields, strconv.FormatUint(uint64(uin), 10), nick)
	}
	return strings.Join(fields, fieldSeparator) + fieldSeparator
}

// appendGroupwareText appends the text of a message, for contacts as a binary
// list.
func appendGroupwareText(body []byte, msg legacyMessage) []byte {
	if msg.msgType != ICQLegacyMsgContacts {
		return appendString(body, msg.text)
	}
	fields := strings.Split(msg.text, fieldSeparator)
	var list []byte
	var count uint16
	for i := 1; i+1 < len(fields); i += 2 {
		uin, err := strconv.ParseUint(fields[i], 10, 32)
		if err != nil {
			continue
		}
		list = appendString(binary.LittleEndian.AppendUint32(list, uint32(uin)), fields[i+1])
		count++
	}
	body = binary.LittleEndian.AppendUint32(body, uint32(2+len(list)))
	body = binary.LittleEndian.AppendUint16(body, count)
	return append(body, list...)
}

// groupwareMessages converts a message for a Groupware client. Types without a
// window in that client become text or system messages, and long text is split.
// The result is empty for requests that work only between two connected clients,
// which would crash the client.
func groupwareMessages(msgType uint16, text string) []legacyMessage {
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if msgType == ICQLegacyMsgPlugin {
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}
	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 1:
	case 4, 6, 7, 8, 9, 11, 12, 13, 14, 19:
		return []legacyMessage{{msgType, cutText(text, groupwareMaxText)}}
	case 23:
		return broadcastMessages(0, fields, groupwareMaxText)
	default:
		text = joinNonEmpty(fields, "\r\n")
	}
	return splitText(text, groupwareMaxText)
}

// groupwareStatus maps a status to those that Groupware clients know: Online
// (0), Away (1) and Do Not Disturb (0x11).
func groupwareStatus(status uint32) uint32 {
	switch {
	case status&(ICQLegacyStatusDND|ICQLegacyStatusOccupied) != 0:
		return 0x11
	case status&(ICQLegacyStatusAway|ICQLegacyStatusNA) != 0:
		return ICQLegacyStatusAway
	}
	return ICQLegacyStatusOnline
}
