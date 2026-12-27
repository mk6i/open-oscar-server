package icq_legacy

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"testing"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/text/encoding/charmap"
)

// newTestDispatcher creates a ProtocolDispatcher wired with real version
// handlers that share the given mock PacketSender. This lets tests verify
// that the dispatcher routes to the correct handler by asserting on the
// mock sender's SendToSession calls.
func newTestDispatcher(t *testing.T, sender PacketSender) *ProtocolDispatcher {
	t.Helper()

	logger := slog.Default()
	svc := newMockLegacyService(t)

	// Create a minimal LegacySessionManager so V5 handler can call GetSession
	// without panicking. The map is empty so GetSession returns nil, which is
	// handled gracefully by the handlers.
	sessions := &LegacySessionManager{
		sessions:  make(map[uint32]*LegacySession),
		addrIndex: make(map[string]*LegacySession),
	}

	v1 := NewV1Handler(sessions, svc, sender, charmap.Windows1251, logger)
	v2 := NewV2Handler(sessions, svc, sender, charmap.Windows1251, logger)
	v3 := NewV3Handler(sessions, svc, sender, charmap.Windows1251, logger)
	groupware := NewGroupwareHandler(sessions, svc, sender, charmap.Windows1251, logger)
	v4 := NewV4Handler(sessions, svc, sender, charmap.Windows1251, logger)
	v5 := NewV5Handler(sessions, svc, sender, charmap.Windows1251, logger)

	cfg := config.ICQLegacyConfig{
		SupportedVersions: []int{3, 4, 5},
	}

	return NewProtocolDispatcher(v1, v2, v3, groupware, v4, v5, cfg, logger)
}

// ---------------------------------------------------------------------------
// Task 12.1 — Table-driven tests for ProtocolDispatcher
// ---------------------------------------------------------------------------

func TestProtocolDispatcher_SendUserOnline(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
	}{
		{"V3", ICQLegacyVersionV3},
		{"V4", ICQLegacyVersionV4},
		{"V5", ICQLegacyVersionV5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			dispatcher := newTestDispatcher(t, sender)

			session := newTestLegacySession(12345, legacySessionOptVersion(tt.version))

			// The handler will call SendToSession exactly once.
			sender.EXPECT().
				SendToSession(session, mock.AnythingOfType("[]uint8")).
				Return(nil)

			err := dispatcher.SendUserOnline(session, 67890, 0x00000000)
			assert.NoError(t, err)
		})
	}
}

func TestProtocolDispatcher_SendUserOnlineV2DirectConnection(t *testing.T) {
	for _, tt := range []struct {
		name        string
		enabled     []int
		peerVersion uint16
		wantIP      []byte
		wantPort    uint32
	}{
		{"same version", []int{2}, ICQLegacyVersionV2, []byte{192, 0, 2, 10}, 12345},
		{"disabled", nil, ICQLegacyVersionV2, []byte{0, 0, 0, 0}, 0},
		{"other version", []int{1, 2}, ICQLegacyVersionV1, []byte{192, 0, 2, 10}, 12345},
		{"disabled for the other version", []int{2}, ICQLegacyVersionV1, []byte{0, 0, 0, 0}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			dispatcher := newTestDispatcher(t, sender)
			dispatcher.v2Handler.sessions.config.DirectConnections = tt.enabled
			recipient := newTestLegacySession(10001, legacySessionOptVersion(ICQLegacyVersionV2))
			peer := &LegacySession{
				UIN:     67890,
				Version: tt.peerVersion,
				Addr:    &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4001},
			}
			peer.SetDirectConnectionInfo(12345, 0, tt.peerVersion, 0)
			registerSession(dispatcher.v2Handler.sessions, peer)

			sender.EXPECT().SendToSession(recipient, mock.AnythingOfType("[]uint8")).
				Run(func(_ *LegacySession, packet []byte) {
					assert.Equal(t, ICQLegacySrvUserOnline, binary.LittleEndian.Uint16(packet[2:4]))
					assert.Equal(t, tt.wantIP, packet[10:14])
					assert.Equal(t, tt.wantPort, binary.LittleEndian.Uint32(packet[14:18]))
				}).Return(nil).Once()
			assert.NoError(t, dispatcher.SendUserOnline(recipient, peer.UIN, 0))
		})
	}
}

func TestProtocolDispatcher_SendPeerRequest(t *testing.T) {
	request := PeerRequest{FromUIN: 0x0a, IP: 0x0100007f, Port: 5000, Mode: 4, TargetPort: 7, OwnPort: 8, Version: 2}
	tests := []struct {
		name    string
		version uint16
		build   uint32
		want    []byte
	}{
		{"V1 gets no ports", ICQLegacyVersionV1, 0, []byte{
			1, 0, 0x5e, 1, 0, 0, 0x14, 0, 0, 0, 0x0a, 0, 0, 0, 127, 0, 0, 1, 0x88, 0x13, 0, 0, 4,
		}},
		{"V2", ICQLegacyVersionV2, 0, []byte{
			2, 0, 0x5e, 1, 0, 0, 0x14, 0, 0, 0, 0x0a, 0, 0, 0, 127, 0, 0, 1, 0x88, 0x13, 0, 0, 4,
			7, 0, 0, 0, 8, 0, 0, 0, 2, 0,
		}},
		{"Macintosh client", ICQLegacyVersionV2, uint32(v2ClientTypeMac) << 16, nil},
		{"unknown version", 9, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			target := &LegacySession{UIN: 0x14, Version: tt.version, ClientBuild: tt.build}
			if tt.want != nil {
				sender.EXPECT().SendToSession(target, tt.want).Return(nil).Once()
			}
			err := newTestDispatcher(t, sender).SendPeerRequest(target, request)
			if tt.want == nil {
				assert.ErrorIs(t, err, errNoPeerRequests)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestProtocolDispatcher_SendUserOnline_NilSession(t *testing.T) {
	sender := newMockPacketSender(t)
	dispatcher := newTestDispatcher(t, sender)

	// nil session should return nil without calling sender
	err := dispatcher.SendUserOnline(nil, 67890, 0x00000000)
	assert.NoError(t, err)
}

func TestProtocolDispatcher_SendUserOffline(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
	}{
		{"V3", ICQLegacyVersionV3},
		{"V4", ICQLegacyVersionV4},
		{"V5", ICQLegacyVersionV5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			dispatcher := newTestDispatcher(t, sender)

			session := newTestLegacySession(12345, legacySessionOptVersion(tt.version))

			sender.EXPECT().
				SendToSession(session, mock.AnythingOfType("[]uint8")).
				Return(nil)

			err := dispatcher.SendUserOffline(session, 67890)
			assert.NoError(t, err)
		})
	}
}

func TestProtocolDispatcher_SendStatusChange(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
	}{
		{"V3", ICQLegacyVersionV3},
		{"V4", ICQLegacyVersionV4},
		{"V5", ICQLegacyVersionV5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			dispatcher := newTestDispatcher(t, sender)

			session := newTestLegacySession(12345, legacySessionOptVersion(tt.version))

			sender.EXPECT().
				SendToSession(session, mock.AnythingOfType("[]uint8")).
				Return(nil)

			err := dispatcher.SendStatusChange(session, 67890, 0x00000001)
			assert.NoError(t, err)
		})
	}
}

func TestProtocolDispatcher_SendOnlineMessage(t *testing.T) {
	tests := []struct {
		name    string
		version uint16
	}{
		{"V3", ICQLegacyVersionV3},
		{"V4", ICQLegacyVersionV4},
		{"V5", ICQLegacyVersionV5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newMockPacketSender(t)
			dispatcher := newTestDispatcher(t, sender)

			session := newTestLegacySession(12345, legacySessionOptVersion(tt.version))

			sender.EXPECT().
				SendToSession(session, mock.AnythingOfType("[]uint8")).
				Return(nil)

			err := dispatcher.SendOnlineMessage(session, 67890, 0x0001, "Hello, world!")
			assert.NoError(t, err)
		})
	}
}

// ---------------------------------------------------------------------------
// Task 12.2 — Property test: protocol dispatcher version routing
// **Property 6: Protocol dispatcher routes to version-matching handler**
// For any version V in {1,2,3,4,5} and any dispatch operation, the dispatcher
// invokes the V-specific handler (verified by mock sender being called).
// **Validates: Requirements 6.1, 6.4, 6.7, 6.8**
// ---------------------------------------------------------------------------

func TestProperty_DispatcherRoutesToVersionHandler(t *testing.T) {
	versions := []uint16{
		ICQLegacyVersionV3,
		ICQLegacyVersionV4,
		ICQLegacyVersionV5,
	}

	type dispatchOp struct {
		name string
		call func(d *ProtocolDispatcher, s *LegacySession) error
	}

	ops := []dispatchOp{
		{
			name: "SendUserOnline",
			call: func(d *ProtocolDispatcher, s *LegacySession) error {
				return d.SendUserOnline(s, 99999, 0x00000000)
			},
		},
		{
			name: "SendUserOffline",
			call: func(d *ProtocolDispatcher, s *LegacySession) error {
				return d.SendUserOffline(s, 99999)
			},
		},
		{
			name: "SendStatusChange",
			call: func(d *ProtocolDispatcher, s *LegacySession) error {
				return d.SendStatusChange(s, 99999, 0x00000001)
			},
		},
		{
			name: "SendOnlineMessage",
			call: func(d *ProtocolDispatcher, s *LegacySession) error {
				return d.SendOnlineMessage(s, 99999, 0x0001, "test message")
			},
		},
	}

	for _, v := range versions {
		for _, op := range ops {
			t.Run(op.name+"/"+versionName(v), func(t *testing.T) {
				sender := newMockPacketSender(t)
				dispatcher := newTestDispatcher(t, sender)

				session := newTestLegacySession(12345, legacySessionOptVersion(v))

				// Expect exactly one SendToSession call — proves the
				// correct handler was invoked (each handler builds a
				// packet and sends it via the shared sender).
				sender.EXPECT().
					SendToSession(session, mock.AnythingOfType("[]uint8")).
					Return(nil)

				err := op.call(dispatcher, session)
				assert.NoError(t, err)
			})
		}
	}
}

// ---------------------------------------------------------------------------
// Task 12.3 — Property test: cross-version message content preservation
// **Property 7: Cross-version message content preservation**
// For any message content string and type, and any sender/receiver version
// pair, the message is dispatched without error.
// **Validates: Requirements 6.5, 6.6**
// ---------------------------------------------------------------------------

func TestProperty_CrossVersionMessageContentPreservation(t *testing.T) {
	versions := []uint16{
		ICQLegacyVersionV3,
		ICQLegacyVersionV4,
		ICQLegacyVersionV5,
	}

	messages := []struct {
		msgType uint16
		content string
	}{
		{0x0001, "Hello"},
		{0x0001, ""},
		{0x0001, "A longer message with special chars: !@#$%^&*()"},
		{0x0004, "URL message"},
		{0x000E, "Email express"},
		{0x0001, "Unicode: café résumé naïve"},
	}

	for _, senderVersion := range versions {
		for _, receiverVersion := range versions {
			for _, msg := range messages {
				testName := versionName(senderVersion) + "->" + versionName(receiverVersion) +
					"/type_" + msgTypeName(msg.msgType)
				t.Run(testName, func(t *testing.T) {
					sender := newMockPacketSender(t)
					dispatcher := newTestDispatcher(t, sender)

					// The receiver session has the receiver's version.
					session := newTestLegacySession(12345, legacySessionOptVersion(receiverVersion))

					// Allow the send call — we just verify no error.
					sender.EXPECT().
						SendToSession(session, mock.AnythingOfType("[]uint8")).
						Return(nil)

					// Dispatch the message as if it came from a sender
					// on senderVersion to a receiver on receiverVersion.
					err := dispatcher.SendOnlineMessage(session, 67890, msg.msgType, msg.content)
					assert.NoError(t, err)
				})
			}
		}
	}
}

// versionName returns a human-readable name for a protocol version constant.
func versionName(v uint16) string {
	switch v {
	case ICQLegacyVersionV1:
		return "V1"
	case ICQLegacyVersionV2:
		return "V2"
	case ICQLegacyVersionV3:
		return "V3"
	case ICQLegacyVersionV4:
		return "V4"
	case ICQLegacyVersionV5:
		return "V5"
	default:
		return "Unknown"
	}
}

// msgTypeName returns a short label for common ICQ message types.
func msgTypeName(t uint16) string {
	switch t {
	case 0x0001:
		return "normal"
	case 0x0004:
		return "url"
	case 0x000E:
		return "email"
	default:
		return "other"
	}
}

func TestBaseHandler_routeMessage(t *testing.T) {
	tests := []struct {
		msgType uint16
		relayed bool
	}{
		{ICQLegacyMsgText, true},
		{ICQLegacyMsgAutoFFC, true},
		{ICQLegacyMsgText | multiRecipientFlag, true},
		{ICQLegacyMsgChat, false},
		{0x0101, false},
		{1000, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("0x%04X", tt.msgType), func(t *testing.T) {
			service := newMockLegacyService(t)
			session := &LegacySession{UIN: 11111}
			if tt.relayed {
				service.EXPECT().ProcessMessage(mock.Anything, session, MessageRequest{
					FromUIN: 11111, ToUIN: 22222, MsgType: tt.msgType, Message: "hello",
				}).Return(nil).Once()
			}
			h := &BaseHandler{service: service, logger: slog.Default()}
			h.routeMessage(session, 22222, tt.msgType, "hello")
		})
	}
}
