package icq_legacy

import (
	"encoding/binary"
	"fmt"
)

// ICQ Legacy Protocol Packet Structures
// Supports V2, V3, V4, and V5 protocols

// DetectProtocolVersion returns the protocol version from packet header
func DetectProtocolVersion(data []byte) (uint16, error) {
	if len(data) < 2 {
		return 0, fmt.Errorf("packet too short to detect version")
	}
	return binary.LittleEndian.Uint16(data[0:2]), nil
}

// LegacyUserInfo represents user information in legacy format
type LegacyUserInfo struct {
	UIN          uint32
	Nickname     string
	FirstName    string
	LastName     string
	Email        string
	AuthRequired bool
	City         string
	State        string
	Country      uint16
	TimeZone     uint8 // half-hours west of UTC
	Phone        string
	Homepage     string
	About        string
	Age          uint16
	Gender       uint8
	WebAware     bool
	ZIP          *uint32 // zipNotEntered when empty, nil for a client without this field
}
