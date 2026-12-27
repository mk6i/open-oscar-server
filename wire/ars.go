package wire

// ARSFrameHeader is the 12-byte header that starts every ARS (rendezvous
// proxy) negotiation frame. ARS frames go straight onto TCP, not inside FLAP.
type ARSFrameHeader struct {
	// Length counts the bytes after this field: 10 plus the payload length.
	Length uint16
	// Version is always ARS (0x044A).
	Version uint16
	// Type is one of the ARS frame types.
	Type uint16
	// Unknown is sent as 0. Pidgin reads only its first 16 bits and ignores
	// them.
	Unknown uint32
	// Flags is sent as 0. Pidgin ignores it.
	Flags uint16
}

// ARSFrameHeaderLen is the size of an encoded ARSFrameHeader.
const ARSFrameHeaderLen = 12

// ARS frame types.
const (
	ARSError   uint16 = 0x0001 // proxy → client: negotiation failed, payload ARSEventError
	ARSCreate  uint16 = 0x0002 // client → proxy: open a new proxy session, payload ARSEventCreate
	ARSCreated uint16 = 0x0003 // proxy → client: session opened, payload ARSEventCreated
	ARSJoin    uint16 = 0x0004 // client → proxy: join a session by PIN, payload ARSEventJoin
	ARSReady   uint16 = 0x0005 // proxy → client: both sides attached, empty payload
)

// ARS error codes, sent in ARSEventError.
const (
	ARSErrBadRequest            uint16 = 0x000D
	ARSErrInitialRequestTimeout uint16 = 0x0010
	ARSErrAcceptPeriodTimeout   uint16 = 0x001A
)

// ARSTLVCapability is the tag of the TLV that carries the 16-byte rendezvous
// capability UUID in ARSEventCreate and ARSEventJoin.
const ARSTLVCapability uint16 = 0x0001

// ARSEventCreate is the payload of an ARSCreate frame, sent by the client
// that opens the proxy session.
type ARSEventCreate struct {
	// ScreenName is the sender's own screen name, as the client has it
	// configured.
	ScreenName string `oscar:"len_prefix=uint8"`
	// Cookie is the rendezvous ICBM cookie.
	Cookie [8]byte
	// Capability is an ARSTLVCapability TLV holding the capability UUID.
	Capability TLV
}

// ARSEventCreated is the payload of an ARSCreated frame. The client passes
// PIN and IP to its peer in a rendezvous proposal (TLVs 0x0005 and 0x0002).
type ARSEventCreated struct {
	// PIN identifies the session to the joining client.
	PIN uint16
	// IP is the IPv4 address, on port 5190, that the joining client dials.
	IP [4]byte
}

// ARSEventJoin is the payload of an ARSJoin frame, sent by the client that
// joins a session opened by its peer.
type ARSEventJoin struct {
	// ScreenName is the joiner's own screen name.
	ScreenName string `oscar:"len_prefix=uint8"`
	// PIN is the value from TLV 0x0005 of the rendezvous proposal.
	PIN uint16
	// Cookie is the rendezvous ICBM cookie.
	Cookie [8]byte
	// Capability is an ARSTLVCapability TLV holding the capability UUID.
	Capability TLV
}

// ARSEventError is the payload of an ARSError frame.
type ARSEventError struct {
	// Code is one of the ARSErr* codes.
	Code uint16
}
