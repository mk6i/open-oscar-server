package foodgroup

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestOServiceService_ServiceRequest(t *testing.T) {
	chatRoom := state.NewChatRoom("the-chat-room", state.NewIdentScreenName(""), state.PrivateExchange)

	cases := []struct {
		// name is the unit test name
		name string
		// service is the OSCAR service type
		service uint16
		// listener is the connection listener
		listenerGroup config.ListenerGroup
		// instance is the session of the user requesting the chat service
		// info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent by the sender client
		inputSNAC wire.SNACMessage
		// expectSNACFrame is the SNAC frame sent from the server to the recipient
		// client
		expectOutput wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectErr is the expected error returned by the router
		expectErr error
	}{
		{
			name:          "request info for connecting to admin svc, return admin svc connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Admin,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Admin),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x07, // admin service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to alert svc, return alert svc connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Alert,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Alert),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x18, // alert service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to BART service, return BART connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.BART,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.BART),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x10, // bart service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to chat nav, return chat nav connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ChatNav,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.ChatNav),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x0d, // chatnav service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to chat room, return chat service and chat room metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Chat,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x01, wire.SNAC_0x01_0x04_TLVRoomInfo{
								Exchange:       chatRoom.Exchange(),
								Cookie:         chatRoom.Cookie(),
								InstanceNumber: chatRoom.InstanceNumber(),
							}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Chat),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-auth-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: func() mockParams {
				return mockParams{
					chatRoomRegistryParams: chatRoomRegistryParams{
						chatRoomByCookieParams: chatRoomByCookieParams{
							{
								cookie: chatRoom.Cookie(),
								room:   chatRoom,
							},
						},
					},
					cookieBakerParams: cookieBakerParams{
						cookieIssueParams: cookieIssueParams{
							{
								dataIn: []byte{
									0x00, 0x0e, // chat service,
									0x02, 'm', 'e', // screen name
									0x00, // no client ID
									0x11, '4', '-', '0', '-', 't', 'h', 'e', '-', 'c', 'h', 'a', 't', '-', 'r', 'o', 'o', 'm',
									0x0,                // multi conn flag
									0x0,                // kerberos flag
									0x01,               // session num
									0x0, 0x0, 0x0, 0x0, // no token ttl
									0x0, 0x0, // no client ID number
									0x0, 0x0, // no major version
									0x0, 0x0, // no minor version
								},
								cookieOut: []byte("the-auth-cookie"),
							},
						},
					},
				}
			}(),
		},
		{
			name:          "request info for connecting to BART service, return BART connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ODir,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.ODir),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x0F, // odir service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to non-existent chat room, return ErrChatRoomNotFound",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Chat,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x01, wire.SNAC_0x01_0x04_TLVRoomInfo{
								Exchange:       8,
								Cookie:         "the-chat-cookie",
								InstanceNumber: 16,
							}),
						},
					},
				},
			},
			mockParams: mockParams{
				chatRoomRegistryParams: chatRoomRegistryParams{
					chatRoomByCookieParams: chatRoomByCookieParams{
						{
							cookie: "the-chat-cookie",
							err:    state.ErrChatRoomNotFound,
						},
					},
				},
			},
			expectErr: state.ErrChatRoomNotFound,
		},
		{
			name:     "request info from a non-BOS service",
			service:  wire.Chat,
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ICBM,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotSupportedByHost,
				},
			},
		},
		{
			name:     "request info for ICBM service, return invalid SNAC err",
			service:  wire.BOS,
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ICBM,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeServiceUnavailable,
				},
			},
		},
		{
			name:          "request info for connecting to admin svc with SSL, return admin svc plaintext host with SSL state",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Admin,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Admin),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x07, // admin service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to alert svc with SSL, return alert svc SSL connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Alert,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Alert),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1235"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x18, // alert service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to BART service with SSL, return BART plaintext host with SSL state",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.BART,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.BART),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x10, // BART service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to chat nav with SSL, return chat nav SSL connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ChatNav,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.ChatNav),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1235"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x0d, // chatnav service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request info for connecting to chat room with SSL, return chat service SSL connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Chat,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x01, wire.SNAC_0x01_0x04_TLVRoomInfo{
								Exchange:       chatRoom.Exchange(),
								Cookie:         chatRoom.Cookie(),
								InstanceNumber: chatRoom.InstanceNumber(),
							}),
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Chat),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1235"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-auth-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: func() mockParams {
				return mockParams{
					chatRoomRegistryParams: chatRoomRegistryParams{
						chatRoomByCookieParams: chatRoomByCookieParams{
							{
								cookie: chatRoom.Cookie(),
								room:   chatRoom,
							},
						},
					},
					cookieBakerParams: cookieBakerParams{
						cookieIssueParams: cookieIssueParams{
							{
								dataIn: []byte{
									0x00, 0x0e, // chat service,
									0x02, 'm', 'e', // screen name
									0x00, // no client ID
									0x11, '4', '-', '0', '-', 't', 'h', 'e', '-', 'c', 'h', 'a', 't', '-', 'r', 'o', 'o', 'm',
									0x0,                // multi conn flag
									0x0,                // kerberos flag
									0x01,               // session num
									0x0, 0x0, 0x0, 0x0, // no token ttl
									0x0, 0x0, // no client ID number
									0x0, 0x0, // no major version
									0x0, 0x0, // no minor version
								},
								cookieOut: []byte("the-auth-cookie"),
							},
						},
					},
				}
			}(),
		},
		{
			name:          "request info for connecting to ODir service with SSL, return ODir SSL connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234", BOSAdvertisedHostSSL: "127.0.0.1:1235"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.ODir,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.ODir),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1235"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x02)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x0F, // ODir service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
		{
			name:          "request SSL service but listener doesn't support SSL, return plaintext connection metadata",
			service:       wire.BOS,
			listenerGroup: config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:1234"},
			instance:      newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x04_OServiceServiceRequest{
					FoodGroup: wire.Alert,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OserviceTLVTagsSSLUseSSL, []byte{}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.Alert),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:1234"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
			mockParams: mockParams{
				cookieBakerParams: cookieBakerParams{
					cookieIssueParams: cookieIssueParams{
						{
							dataIn: []byte{
								0x00, 0x18, // alert service
								0x02, 'm', 'e',
								0x0,                // no client ID
								0x0,                // no chat cookie
								0x0,                // multi conn flag
								0x0,                // kerberos flag
								0x01,               // session num
								0x0, 0x0, 0x0, 0x0, // no token ttl
								0x0, 0x0, // no client ID number
								0x0, 0x0, // no major version
								0x0, 0x0, // no minor version
							},
							cookieOut: []byte("the-cookie"),
						},
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			//
			// initialize dependencies
			//
			chatRoomManager := newMockChatRoomRegistry(t)
			for _, params := range tc.mockParams.chatRoomByCookieParams {
				chatRoomManager.EXPECT().
					ChatRoomByCookie(context.Background(), params.cookie).
					Return(params.room, params.err)
			}
			cookieIssuer := newMockCookieBaker(t)
			for _, params := range tc.mockParams.cookieIssueParams {
				cookieIssuer.EXPECT().
					Issue(params.dataIn, state.DefaultCookieTTL).
					Return(params.cookieOut, params.err)
			}
			chatMessageRelayer := newMockChatMessageRelayer(t)
			// only a linked account's response carries the disabled features
			cfg := config.Config{DisabledAIMFeatures: []string{"confirm_account"}}

			//
			// send input SNAC
			//
			svc := NewOServiceService(cfg, nil, slog.Default(), cookieIssuer, chatRoomManager, nil, nil, nil, wire.DefaultSNACRateLimits(), chatMessageRelayer, nil, nil, nil)

			outputSNAC, err := svc.ServiceRequest(context.Background(), tc.service, tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x01_0x04_OServiceServiceRequest), tc.listenerGroup)
			assert.ErrorIs(t, err, tc.expectErr)
			if tc.expectErr != nil {
				return
			}
			//
			// verify output
			//
			assert.Equal(t, tc.expectOutput, outputSNAC)
		})
	}
}

func TestOServiceService_ServiceRequest_LinkedAccountSignon(t *testing.T) {
	primaryUser := state.NewIdentScreenName("PrimaryUser")
	linkedUser := state.DisplayScreenName("LinkedUser")
	linkedUserIdent := state.NewIdentScreenName(string(linkedUser))

	// cookieDataFor returns the serialized ServerCookie bytes that fnIssueCookie
	// will pass to cookieIssuer.Issue, with the given MultiConnFlag.
	cookieDataFor := func(sn state.DisplayScreenName, flag wire.MultiConnFlag) []byte {
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(state.ServerCookie{
			Service:       wire.BOS,
			ScreenName:    sn,
			MultiConnFlag: uint8(flag),
		}, buf))
		return buf.Bytes()
	}

	makeBody := func(includeSUID bool, screenName string) wire.SNAC_0x01_0x04_OServiceServiceRequest {
		body := wire.SNAC_0x01_0x04_OServiceServiceRequest{
			FoodGroup: wire.OService,
		}
		if includeSUID {
			body.TLVList = append(body.TLVList,
				wire.NewTLVBE(uint16(0x0028), []byte("some-uuid-bytes")))
		}
		if screenName != "" {
			body.TLVList = append(body.TLVList,
				wire.NewTLVBE(uint16(0x01), []byte(screenName)))
		}
		return body
	}

	cases := []struct {
		name         string
		cfg          config.Config
		instance     *state.SessionInstance
		inputBody    wire.SNAC_0x01_0x04_OServiceServiceRequest
		feedbagItems []wire.FeedbagItem
		feedbagErr   error
		// setupCookie is whether to expect cookie issuance
		setupCookie     bool
		expectOutput    wire.SNACMessage
		wantErrContains string
		wantErr         error
	}{
		{
			name:         "linked account signon OK, returns BOS cookie with no MultiConnFlag",
			inputBody:    makeBody(true, string(linkedUser)),
			feedbagItems: []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdAlInfo, Name: linkedUserIdent.String()}},
			setupCookie:  true,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.OService),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:5190"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
		},
		{
			name:         "primary has MultiConnFlagsRecentClient, linked account cookie inherits flag",
			instance:     newTestInstance(state.DisplayScreenName(primaryUser.String()), sessOptMultiConnFlag(wire.MultiConnFlagsRecentClient)),
			inputBody:    makeBody(true, string(linkedUser)),
			feedbagItems: []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdAlInfo, Name: linkedUserIdent.String()}},
			setupCookie:  true,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.OService),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:5190"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
		},
		{
			name:         "primary has MultiConnFlagsSingleClient, linked account cookie inherits flag",
			instance:     newTestInstance(state.DisplayScreenName(primaryUser.String()), sessOptMultiConnFlag(wire.MultiConnFlagsSingleClient)),
			inputBody:    makeBody(true, string(linkedUser)),
			feedbagItems: []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdAlInfo, Name: linkedUserIdent.String()}},
			setupCookie:  true,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.OService),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:5190"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
						},
					},
				},
			},
		},
		{
			name:         "linked account signon OK, disabled AIM features in response",
			cfg:          config.Config{DisabledAIMFeatures: []string{"confirm_account", "web_alerts"}},
			inputBody:    makeBody(true, string(linkedUser)),
			feedbagItems: []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdAlInfo, Name: linkedUserIdent.String()}},
			setupCookie:  true,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceServiceResponse,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceTLVTagsGroupID, wire.OService),
							wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, "127.0.0.1:5190"),
							wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")),
							wire.NewTLVBE(wire.OServiceTLVTagsSSLState, uint8(0x00)),
							wire.NewTLVBE(wire.OServiceTLVTagsClientUIBits, uint32(0x12)),
						},
					},
				},
			},
		},
		{
			name:            "missing SUID TLV 0x0028, returns error",
			inputBody:       makeBody(false, string(linkedUser)),
			wantErrContains: "unknown OService request",
		},
		{
			name:            "missing screenname TLV 0x01, returns error",
			inputBody:       makeBody(true, ""),
			wantErrContains: "new session request missing linked screenname TLV 0x01",
		},
		{
			name:            "accounts not linked, returns error",
			inputBody:       makeBody(true, string(linkedUser)),
			wantErrContains: "linked account session requested but accounts are not linked",
		},
		{
			name:       "feedbag lookup error, error propagated",
			inputBody:  makeBody(true, string(linkedUser)),
			feedbagErr: io.EOF,
			wantErr:    io.EOF,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			instance := tc.instance
			if instance == nil {
				instance = newTestInstance(state.DisplayScreenName(primaryUser.String()))
			}

			cookieIssuer := newMockCookieBaker(t)
			if tc.setupCookie {
				cookieIssuer.EXPECT().
					Issue(cookieDataFor(linkedUser, instance.MultiConnFlag()), state.DefaultCookieTTL).
					Return([]byte("the-cookie"), nil)
			}

			feedbagManager := newMockFeedbagManager(t)
			if tc.inputBody.HasTag(0x0028) {
				if snBytes, ok := tc.inputBody.Bytes(0x01); ok && len(snBytes) > 0 {
					feedbagManager.EXPECT().
						Feedbag(matchContext(), primaryUser).
						Return(tc.feedbagItems, tc.feedbagErr)
				}
			}

			svc := NewOServiceService(tc.cfg, nil, slog.Default(), cookieIssuer, nil, nil, nil, nil,
				wire.DefaultSNACRateLimits(), nil, nil, nil, feedbagManager)

			listener := config.ListenerGroup{BOSAdvertisedHostPlain: "127.0.0.1:5190"}

			outputSNAC, err := svc.ServiceRequest(context.Background(), wire.BOS, instance,
				wire.SNACFrame{RequestID: 1234}, tc.inputBody, listener)

			if tc.wantErrContains != "" {
				assert.ErrorContains(t, err, tc.wantErrContains)
				return
			}
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.expectOutput, outputSNAC)
		})
	}
}

func TestOServiceService_SetUserInfoFields(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user whose info is being set
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from the client to the server
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC the server relays back to the instance that
		// made the change
		expectOutput wire.SNACMessage
		// broadcastMessage is the arrival/departure message sent to buddies
		broadcastMessage []struct {
			recipients []string
			msg        wire.SNACMessage
		}
		// interestedUserLookups contains all the users who have this user on
		// their buddy list
		interestedUserLookups map[string][]string
		// expectErr is the expected error returned
		expectErr error
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// checkSession validates the state of the session
		checkSession func(*testing.T, *state.Session)
	}{
		{
			name:     "set user status to visible aim < 6",
			instance: newTestInstance("me", sessOptSignonComplete, sessOptInvisible),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0000)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0000)
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.False(t, session.Invisible())
			},
		},
		{
			name:     "set user status to visible before sign-on, no arrival broadcast",
			instance: newTestInstance("me", sessOptInvisible),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0000)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0000)
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.False(t, session.Invisible())
			},
		},
		{
			name:     "set user status to invisible aim < 6",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0100)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0100)
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyDepartedParams: broadcastBuddyDepartedParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.True(t, session.Invisible())
			},
		},
		{
			name:     "set user status to invisible before sign-on, no departure broadcast",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0100)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0100)
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.True(t, session.Invisible())
			},
		},
		{
			name:     "set user status to visible aim >= 6",
			instance: newTestInstance("me", sessOptSignonComplete, sessOptInvisible, sessOptSetFoodGroupVersion(wire.OService, 4)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0000)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0000)
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.False(t, session.Invisible())
			},
		},
		{
			name:     "set user status to invisible aim >= 6",
			instance: newTestInstance("me", sessOptSignonComplete, sessOptSetFoodGroupVersion(wire.OService, 4)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0100)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok {
						return false
					}
					if len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == uint32(0x0100)
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyDepartedParams: broadcastBuddyDepartedParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.True(t, session.Invisible())
			},
		},
		{
			name:     "set busy status raises the unavailable flag",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusBusy),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusBusy && snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.NotZero(t, session.Instances()[0].UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
			},
		},
		{
			name:     "set away status raises the unavailable flag",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusAway),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					// The relayed flag follows the away status bit whether or not the
					// flag was raised, so checkSession is what pins the flag here.
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusAway
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusAway, instance.UserStatusBitmask())
			},
		},
		{
			name:     "set DND status raises the unavailable flag",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusDND),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusDND && snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusDND, instance.UserStatusBitmask())
			},
		},
		{
			name:     "set out status raises the unavailable flag",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusOut),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusOut && snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusOut, instance.UserStatusBitmask())
			},
		},
		{
			// Clients send combined masks, so an unavailable bit alongside invisible
			// raises the flag and still hides the user.
			name:     "set away and invisible status in one bitmask",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusAway|wire.OServiceUserStatusInvisible),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					return snac.UserInfo[0].IsInvisible() && snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyDepartedParams: broadcastBuddyDepartedParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusAway|wire.OServiceUserStatusInvisible, instance.UserStatusBitmask())
			},
		},
		{
			// The away message rides along with the status bitmask that set it, so
			// clearing the status clears the message too.
			name: "clear status lowers the unavailable flag and drops the away message",
			instance: newTestInstance("me", sessOptSignonComplete,
				sessOptUserStatusBitmask(wire.OServiceUserStatusAway),
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0000)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					return !snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.Zero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Zero(t, instance.UserStatusBitmask())
				msg, _ := instance.AwayMessage()
				assert.Empty(t, msg)
			},
		},
		{
			// An away message set through LocateService.SetInfo owns the flag,
			// because no unavailable status bit put it there.
			name: "clear status keeps the unavailable flag of a user with an away message",
			instance: newTestInstance("me", sessOptSignonComplete,
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, uint32(0x0000)),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					return snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				msg, _ := instance.AwayMessage()
				assert.Equal(t, "this is my away message!", msg)
			},
		},
		{
			// The user stays unavailable across the switch, so the away message set
			// with the old status survives.
			name: "switch from one unavailable status to another keeps the away message",
			instance: newTestInstance("me", sessOptSignonComplete,
				sessOptUserStatusBitmask(wire.OServiceUserStatusBusy),
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusAway),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusAway && snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusAway, instance.UserStatusBitmask())
				msg, _ := instance.AwayMessage()
				assert.Equal(t, "this is my away message!", msg)
			},
		},
		{
			// Invisible is not an unavailable status, so going invisible from away
			// lowers the flag and drops the message.
			name: "swap an unavailable status for invisible drops the away message",
			instance: newTestInstance("me", sessOptSignonComplete,
				sessOptUserStatusBitmask(wire.OServiceUserStatusAway),
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusInvisible),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					return snac.UserInfo[0].IsInvisible() && !snac.UserInfo[0].IsAway()
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyDepartedParams: broadcastBuddyDepartedParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				instance := session.Instances()[0]
				assert.Zero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				assert.Equal(t, wire.OServiceUserStatusInvisible, instance.UserStatusBitmask())
				msg, _ := instance.AwayMessage()
				assert.Empty(t, msg)
			},
		},
		{
			// Away state belongs to the status TLV, so a request without one leaves
			// the flag and the away message alone.
			name: "set status message",
			instance: newTestInstance("me", sessOptSignonComplete,
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, newTestStatusBARTID(t, "out to lunch")),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					b, hasBART := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
					if !hasBART {
						return false
					}
					var got wire.BARTID
					if err := wire.UnmarshalBE(&got, bytes.NewReader(b)); err != nil {
						return false
					}
					return got.Type == wire.BARTTypesStatusStr
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				status, hasStatus := session.BARTItem(wire.BARTTypesStatusStr)
				assert.True(t, hasStatus)
				assert.Equal(t, "out to lunch", statusMsgOf(t, status))
				instance := session.Instances()[0]
				assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				msg, _ := instance.AwayMessage()
				assert.Equal(t, "this is my away message!", msg)
			},
		},
		{
			// An empty status message is how a status is cleared. It has to keep
			// riding in the BART TLV: a client drops the status it shows for a buddy
			// only when it is sent an empty one.
			name:     "clear status message",
			instance: newTestInstance("me", sessOptSignonComplete, sessOptBARTItem(newTestStatusBARTID(t, "old"))),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, newTestStatusBARTID(t, "")),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					b, hasBART := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
					if !hasBART {
						return false
					}
					var got wire.BARTID
					if err := wire.UnmarshalBE(&got, bytes.NewReader(b)); err != nil {
						return false
					}
					text, err := got.StatusText()
					return err == nil && got.Type == wire.BARTTypesStatusStr && text == ""
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				status, hasStatus := session.BARTItem(wire.BARTTypesStatusStr)
				assert.True(t, hasStatus)
				assert.Empty(t, statusMsgOf(t, status))
			},
		},
		{
			// Two changed fields, one arrival: the client would otherwise see the
			// buddy blink twice.
			name:     "status bitmask and status message in one request",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusBusy),
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, newTestStatusBARTID(t, "on a call")),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					status, hasStatus := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
					return hasStatus && status == wire.OServiceUserStatusBusy &&
						snac.UserInfo[0].HasTag(wire.OServiceUserInfoBARTInfo)
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				status, hasStatus := session.BARTItem(wire.BARTTypesStatusStr)
				assert.True(t, hasStatus)
				assert.Equal(t, "on a call", statusMsgOf(t, status))
			},
		},
		{
			// A client can set both in one request, and the status must survive the
			// icon that precedes it in the list.
			name:     "set status message alongside a buddy icon",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, []wire.BARTID{
								{
									Type: wire.BARTTypesBuddyIcon,
									BARTInfo: wire.BARTInfo{
										Flags: wire.BARTFlagsData,
										Hash:  []byte{0x01, 0x02, 0x03},
									},
								},
								newTestStatusBARTID(t, "on a call"),
							}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					return ok && len(snac.UserInfo) > 0
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				status, hasStatus := session.BARTItem(wire.BARTTypesStatusStr)
				assert.True(t, hasStatus)
				assert.Equal(t, "on a call", statusMsgOf(t, status))
				_, hasIcon := session.BARTItem(wire.BARTTypesBuddyIcon)
				assert.False(t, hasIcon)
			},
		},
		{
			// A buddy icon reference travels in the same TLV, and only the BART
			// service stores those. Nothing changed here, so buddies hear nothing.
			name:     "ignore a BART item that is not a status message",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsData,
									Hash:  []byte{0x01, 0x02, 0x03},
								},
							}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					return ok && len(snac.UserInfo) > 0
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.Empty(t, session.BARTItems())
			},
		},
		{
			name:     "malformed BART item",
			instance: newTestInstance("me", sessOptSignonComplete),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, []byte{0x00}),
						},
					},
				},
			},
			expectErr: io.ErrUnexpectedEOF,
			checkSession: func(t *testing.T, session *state.Session) {
				_, hasStatus := session.BARTItem(wire.BARTTypesStatusStr)
				assert.False(t, hasStatus)
			},
		},
		{
			name:     "set ICQ direct connect info",
			instance: newTestInstance("1000003", sessOptSignonComplete, sessOptUserInfoFlag(wire.OServiceUserFlagICQ)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.OServiceUserInfoICQDC, wire.ICQDCInfo{
								DCType:       4,
								ProtoVersion: 10,
							}),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceUserInfoUpdate,
					// Pushes are unsolicited, so they carry the server request ID.
					RequestID: wire.ReqIDFromServer,
				},
				Body: func(val any) bool {
					snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
					if !ok || len(snac.UserInfo) == 0 {
						return false
					}
					dc, hasDC := snac.UserInfo[0].Bytes(wire.OServiceUserInfoICQDC)
					if !hasDC {
						return false
					}
					var got wire.ICQDCInfo
					if err := wire.UnmarshalBE(&got, bytes.NewReader(dc)); err != nil {
						return false
					}
					return got.DCType == 4 && got.ProtoVersion == 10
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				info := session.Instances()[0].ICQDCInfo()
				assert.Equal(t, uint8(4), info.DCType)
				assert.Equal(t, uint16(10), info.ProtoVersion)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tc.mockParams.broadcastBuddyArrivedParams {
				// One entry is one broadcast, so a duplicate fails the test.
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName(params.screenName.String()), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
						return userInfo.ScreenName == params.screenName.String()
					})).
					Return(params.err).
					Once()
			}
			for _, params := range tc.mockParams.broadcastBuddyDepartedParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyDeparted(mock.Anything, params.screenName).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			var relayedSNAC wire.SNACMessage
			if tc.expectErr == nil {
				// These sessions hold one instance, so the caller is the only
				// recipient either way. The fan-out has its own test.
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, tc.instance, mock.Anything).
					Run(func(ctx context.Context, instance *state.SessionInstance, msg wire.SNACMessage) {
						relayedSNAC = msg
					}).
					Once()
			}
			svc := OServiceService{
				cfg:              config.Config{},
				logger:           slog.Default(),
				buddyBroadcaster: buddyUpdateBroadcaster,
				messageRelayer:   messageRelayer,
			}
			err := svc.SetUserInfoFields(context.TODO(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields))
			assert.ErrorIs(t, err, tc.expectErr)
			if tc.expectErr != nil {
				return
			}
			assert.Equal(t, tc.expectOutput.Frame, relayedSNAC.Frame)
			if matcherFn, ok := tc.expectOutput.Body.(func(val any) bool); ok {
				assert.True(t, matcherFn(relayedSNAC.Body), "Body matcher function failed")
			} else {
				assert.Equal(t, tc.expectOutput.Body, relayedSNAC.Body)
			}

			tc.checkSession(t, tc.instance.Session())
		})
	}
}

// TestOServiceService_SetUserInfoFields_ClearUnavailableStatus verifies that
// clearing the status bitmask lowers the unavailable flag and drops the away
// message, whichever unavailable status bit the user was carrying.
func TestOServiceService_SetUserInfoFields_ClearUnavailableStatus(t *testing.T) {
	tests := []struct {
		name string
		// status is the status bitmask the user starts out with
		status uint32
	}{
		{name: "away", status: wire.OServiceUserStatusAway},
		{name: "busy", status: wire.OServiceUserStatusBusy},
		{name: "DND", status: wire.OServiceUserStatusDND},
		{name: "out", status: wire.OServiceUserStatusOut},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			instance := newTestInstance("me", sessOptSignonComplete,
				sessOptUserStatusBitmask(tt.status),
				sessOptCannedAwayMessage,
				sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable))

			messageRelayer := newMockMessageRelayer(t)
			messageRelayer.EXPECT().RelayToSelf(mock.Anything, instance, mock.Anything).Once()

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			buddyBroadcaster.EXPECT().
				BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName("me"), mock.Anything).
				Return(nil).
				Once()

			svc := OServiceService{
				cfg:              config.Config{},
				logger:           slog.Default(),
				buddyBroadcaster: buddyBroadcaster,
				messageRelayer:   messageRelayer,
			}

			inBody := wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusAvailable),
					},
				},
			}
			assert.NoError(t, svc.SetUserInfoFields(context.TODO(), instance, wire.SNACFrame{RequestID: 1234}, inBody))

			assert.Zero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
			assert.Zero(t, instance.UserStatusBitmask())
			msg, _ := instance.AwayMessage()
			assert.Empty(t, msg)
		})
	}
}

func TestOServiceService_RateParamsQuery(t *testing.T) {
	rateClasses := wire.NewRateLimitClasses([5]wire.RateClass{
		{
			ID:              1,
			WindowSize:      80,
			ClearLevel:      2500,
			AlertLevel:      2000,
			LimitLevel:      1500,
			DisconnectLevel: 800,
			MaxLevel:        6000,
		},
		{
			ID:              2,
			WindowSize:      80,
			ClearLevel:      3000,
			AlertLevel:      2000,
			LimitLevel:      1500,
			DisconnectLevel: 1000,
			MaxLevel:        6000,
		},
		{
			ID:              3,
			WindowSize:      20,
			ClearLevel:      5100,
			AlertLevel:      5000,
			LimitLevel:      4000,
			DisconnectLevel: 3000,
			MaxLevel:        6000,
		},
		{
			ID:              4,
			WindowSize:      20,
			ClearLevel:      5500,
			AlertLevel:      5300,
			LimitLevel:      4200,
			DisconnectLevel: 3000,
			MaxLevel:        8000,
		},
		{
			ID:              5,
			WindowSize:      10,
			ClearLevel:      5500,
			AlertLevel:      5300,
			LimitLevel:      4200,
			DisconnectLevel: 3000,
			MaxLevel:        8000,
		},
	})

	expectRateGroups := []struct {
		ID    uint16
		Pairs []struct {
			FoodGroup uint16
			SubGroup  uint16
		} `oscar:"count_prefix=uint16"`
	}{
		{
			ID: 1,
			Pairs: []struct {
				FoodGroup uint16
				SubGroup  uint16
			}{
				{FoodGroup: wire.OService, SubGroup: wire.OServiceErr},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceClientOnline},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceHostOnline},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceServiceRequest},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceServiceResponse},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceRateParamsQuery},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceRateParamsReply},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceRateParamsSubAdd},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceRateDelParamSub},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceRateParamChange},
				{FoodGroup: wire.OService, SubGroup: wire.OServicePauseReq},
				{FoodGroup: wire.OService, SubGroup: wire.OServicePauseAck},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceResume},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceUserInfoQuery},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceUserInfoUpdate},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceEvilNotification},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceIdleNotification},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceMigrateGroups},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceMotd},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceSetPrivacyFlags},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceWellKnownUrls},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceNoop},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceClientVersions},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceHostVersions},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceMaxConfigQuery},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceMaxConfigReply},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceStoreConfig},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceConfigQuery},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceConfigReply},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceSetUserInfoFields},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceProbeReq},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceProbeAck},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceBartReply},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceBartQuery2},
				{FoodGroup: wire.OService, SubGroup: wire.OServiceBartReply2},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateErr},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateRightsQuery},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateRightsReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateSetInfo},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateUserInfoReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateWatcherSubRequest},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateWatcherNotification},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateSetDirReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGetDirReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGroupCapabilityQuery},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGroupCapabilityReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateSetKeywordInfo},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateSetKeywordReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGetKeywordInfo},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGetKeywordReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateFindListByEmail},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateFindListReply},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateUserInfoQuery2},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyErr},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyRightsQuery},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyRightsReply},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyWatcherListQuery},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyWatcherListResponse},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyWatcherSubRequest},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyWatcherNotification},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyRejectNotification},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyArrived},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDeparted},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyAddTempBuddies},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDelTempBuddies},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMErr},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMAddParameters},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMDelParameters},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMParameterQuery},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMParameterReply},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMChannelMsgToClient},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMEvilRequest},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMEvilReply},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMMissedCalls},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMClientErr},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMHostAck},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMSinStored},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMSinListQuery},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMSinListReply},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMOfflineRetrieve},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMSinDelete},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMNotifyRequest},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMNotifyReply},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMClientEvent},
				{FoodGroup: wire.Advert, SubGroup: wire.AdvertErr},
				{FoodGroup: wire.Advert, SubGroup: wire.AdvertAdsQuery},
				{FoodGroup: wire.Advert, SubGroup: wire.AdvertAdsReply},
				{FoodGroup: wire.Invite, SubGroup: wire.InviteErr},
				{FoodGroup: wire.Invite, SubGroup: wire.InviteRequestQuery},
				{FoodGroup: wire.Invite, SubGroup: wire.InviteRequestReply},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminErr},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminInfoQuery},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminInfoReply},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminInfoChangeRequest},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminInfoChangeReply},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminAcctConfirmRequest},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminAcctConfirmReply},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminAcctDeleteRequest},
				{FoodGroup: wire.Admin, SubGroup: wire.AdminAcctDeleteReply},
				{FoodGroup: wire.Popup, SubGroup: wire.PopupErr},
				{FoodGroup: wire.Popup, SubGroup: wire.PopupDisplay},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyErr},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyRightsQuery},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyRightsReply},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenySetGroupPermitMask},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyBosErr},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyAddTempPermitListEntries},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyDelTempPermitListEntries},
				{FoodGroup: wire.UserLookup, SubGroup: wire.UserLookupErr},
				{FoodGroup: wire.UserLookup, SubGroup: wire.UserLookupFindByEmail},
				{FoodGroup: wire.UserLookup, SubGroup: wire.UserLookupFindReply},
				{FoodGroup: wire.Stats, SubGroup: wire.StatsErr},
				{FoodGroup: wire.Stats, SubGroup: wire.StatsSetMinReportInterval},
				{FoodGroup: wire.Stats, SubGroup: wire.StatsReportEvents},
				{FoodGroup: wire.Stats, SubGroup: wire.StatsReportAck},
				{FoodGroup: wire.Translate, SubGroup: wire.TranslateErr},
				{FoodGroup: wire.Translate, SubGroup: wire.TranslateRequest},
				{FoodGroup: wire.Translate, SubGroup: wire.TranslateReply},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavErr},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavRequestChatRights},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavRequestExchangeInfo},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavRequestRoomInfo},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavRequestMoreRoomInfo},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavRequestOccupantList},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavSearchForRoom},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavCreateRoom},
				{FoodGroup: wire.ChatNav, SubGroup: wire.ChatNavNavInfo},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatErr},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatRoomInfoUpdate},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatUsersJoined},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatUsersLeft},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatChannelMsgToClient},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatEvilRequest},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatEvilReply},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatClientErr},
				{FoodGroup: wire.ODir, SubGroup: wire.ODirErr},
				{FoodGroup: wire.ODir, SubGroup: wire.ODirInfoQuery},
				{FoodGroup: wire.ODir, SubGroup: wire.ODirInfoReply},
				{FoodGroup: wire.ODir, SubGroup: wire.ODirKeywordListQuery},
				{FoodGroup: wire.BART, SubGroup: wire.BARTErr},
				{FoodGroup: wire.BART, SubGroup: wire.BARTUploadQuery},
				{FoodGroup: wire.BART, SubGroup: wire.BARTDownloadQuery},
				{FoodGroup: wire.BART, SubGroup: wire.BARTDownload2Query},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagErr},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRightsQuery},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRightsReply},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagQuery},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagQueryIfModified},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagReply},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagUse},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagInsertItem},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagUpdateItem},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteItem},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagInsertClass},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagUpdateClass},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteClass},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagStatus},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagReplyNotModified},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteUser},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagStartCluster},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagEndCluster},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagAuthorizeBuddy},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagPreAuthorizeBuddy},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagPreAuthorizedBuddy},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRemoveMe},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRemoveMe2},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRequestAuthorizeToHost},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRequestAuthorizeToClient},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRespondAuthorizeToHost},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRespondAuthorizeToClient},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagBuddyAdded},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRequestAuthorizeToBadog},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRespondAuthorizeToBadog},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagBuddyAddedToBadog},
				{FoodGroup: wire.Feedbag, SubGroup: 0x0020},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagTestSnac},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagForwardMsg},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagIsAuthRequiredQuery},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagIsAuthRequiredReply},
				{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRecentBuddyUpdate},
				{FoodGroup: wire.Feedbag, SubGroup: 0x0026},
				{FoodGroup: wire.Feedbag, SubGroup: 0x0027},
				{FoodGroup: wire.Feedbag, SubGroup: 0x0028},
				{FoodGroup: wire.ICQ, SubGroup: wire.ICQErr},
				{FoodGroup: wire.ICQ, SubGroup: wire.ICQDBQuery},
				{FoodGroup: wire.ICQ, SubGroup: wire.ICQDBReply},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPErr},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPLoginRequest},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPRegisterRequest},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPChallengeRequest},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPAsasnRequest},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPSecuridRequest},
				{FoodGroup: wire.BUCP, SubGroup: wire.BUCPRegistrationImageRequest},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertErr},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertSetAlertRequest},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertGetSubsRequest},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertNotifyCapabilities},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertNotify},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertGetRuleRequest},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertGetFeedRequest},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertRefreshFeed},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertEvent},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertQogSnac},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertRefreshFeedStock},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertNotifyTransport},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertSetAlertRequestV2},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertNotifyAck},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertNotifyDisplayCapabilities},
				{FoodGroup: wire.Alert, SubGroup: wire.AlertUserOnline},
			},
		},
		{
			ID: 2,
			Pairs: []struct {
				FoodGroup uint16
				SubGroup  uint16
			}{
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyAddBuddies},
				{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDelBuddies},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyAddPermListEntries},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyDelPermListEntries},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyAddDenyListEntries},
				{FoodGroup: wire.PermitDeny, SubGroup: wire.PermitDenyDelDenyListEntries},
				{FoodGroup: wire.Chat, SubGroup: wire.ChatChannelMsgToHost},
			},
		},
		{
			ID: 3,
			Pairs: []struct {
				FoodGroup uint16
				SubGroup  uint16
			}{
				{FoodGroup: wire.Locate, SubGroup: wire.LocateUserInfoQuery},
				{FoodGroup: wire.ICBM, SubGroup: wire.ICBMChannelMsgToHost},
			},
		},
		{
			ID: 4,
			Pairs: []struct {
				FoodGroup uint16
				SubGroup  uint16
			}{
				{FoodGroup: wire.Locate, SubGroup: wire.LocateSetDirInfo},
				{FoodGroup: wire.Locate, SubGroup: wire.LocateGetDirInfo},
			},
		},
		{
			ID: 5,
			Pairs: []struct {
				FoodGroup uint16
				SubGroup  uint16
			}{},
		},
	}

	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user requesting the chat service
		// info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent by the sender client
		inputSNAC wire.SNACMessage
		// expectSNACFrame is the SNAC frame sent from the server to the recipient
		// client
		expectOutput wire.SNACMessage
		// expectErr is the expected error returned by the router
		expectErr error
		// timeNow returns the current time
		timeNow func() time.Time
	}{
		{
			name:     "get rate limits for AIM > 1.x clients",
			instance: newTestInstance("me", sessOptSetFoodGroupVersion(wire.OService, 3), sessOptSetRateClasses(rateClasses)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 1234},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceRateParamsReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x07_OServiceRateParamsReply{
					RateClasses: []wire.RateParamsSNAC{
						{
							ID:              1,
							WindowSize:      80,
							ClearLevel:      2500,
							AlertLevel:      2000,
							LimitLevel:      1500,
							DisconnectLevel: 800,
							MaxLevel:        6000,
							CurrentLevel:    6000,
							V2Params: &struct {
								LastTime      uint32
								DroppingSNACs uint8
							}{
								LastTime:      999,
								DroppingSNACs: 0x00,
							},
						},
						{
							ID:              2,
							WindowSize:      80,
							ClearLevel:      3000,
							AlertLevel:      2000,
							LimitLevel:      1500,
							DisconnectLevel: 1000,
							MaxLevel:        6000,
							CurrentLevel:    6000,
							V2Params: &struct {
								LastTime      uint32
								DroppingSNACs uint8
							}{
								LastTime:      999,
								DroppingSNACs: 0x00,
							},
						},
						{
							ID:              3,
							WindowSize:      20,
							ClearLevel:      5100,
							AlertLevel:      5000,
							LimitLevel:      4000,
							DisconnectLevel: 3000,
							MaxLevel:        6000,
							CurrentLevel:    6000,
							V2Params: &struct {
								LastTime      uint32
								DroppingSNACs uint8
							}{
								LastTime:      999,
								DroppingSNACs: 0x00,
							},
						},
						{
							ID:              4,
							WindowSize:      20,
							ClearLevel:      5500,
							AlertLevel:      5300,
							LimitLevel:      4200,
							DisconnectLevel: 3000,
							MaxLevel:        8000,
							CurrentLevel:    8000,
							V2Params: &struct {
								LastTime      uint32
								DroppingSNACs uint8
							}{
								LastTime:      999,
								DroppingSNACs: 0x00,
							},
						},
						{
							ID:              5,
							WindowSize:      10,
							ClearLevel:      5500,
							AlertLevel:      5300,
							LimitLevel:      4200,
							DisconnectLevel: 3000,
							MaxLevel:        8000,
							CurrentLevel:    8000,
							V2Params: &struct {
								LastTime      uint32
								DroppingSNACs uint8
							}{
								LastTime:      999,
								DroppingSNACs: 0x00,
							},
						},
					},
					RateGroups: expectRateGroups,
				},
			},
			timeNow: func() time.Time {
				return time.Unix(1000, 0)
			},
		},
		{
			name:     "get rate limits for AIM 1.x client",
			instance: newTestInstance("me", sessClientID("AOL Instant Messenger (TM), version 1."), sessOptSetRateClasses(rateClasses)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 1234},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceRateParamsReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x01_0x07_OServiceRateParamsReply{
					RateClasses: []wire.RateParamsSNAC{
						{
							ID:              1,
							WindowSize:      80,
							ClearLevel:      2500,
							AlertLevel:      2000,
							LimitLevel:      1500,
							DisconnectLevel: 800,
							MaxLevel:        6000,
						},
						{
							ID:              2,
							WindowSize:      80,
							ClearLevel:      3000,
							AlertLevel:      2000,
							LimitLevel:      1500,
							DisconnectLevel: 1000,
							MaxLevel:        6000,
						},
						{
							ID:              3,
							WindowSize:      20,
							ClearLevel:      5100,
							AlertLevel:      5000,
							LimitLevel:      4000,
							DisconnectLevel: 3000,
							MaxLevel:        6000,
						},
						{
							ID:              4,
							WindowSize:      20,
							ClearLevel:      5500,
							AlertLevel:      5300,
							LimitLevel:      4200,
							DisconnectLevel: 3000,
							MaxLevel:        8000,
						},
						{
							ID:              5,
							WindowSize:      10,
							ClearLevel:      5500,
							AlertLevel:      5300,
							LimitLevel:      4200,
							DisconnectLevel: 3000,
							MaxLevel:        8000,
						},
					},
					RateGroups: expectRateGroups,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := OServiceService{
				cfg:            config.Config{},
				logger:         slog.Default(),
				snacRateLimits: wire.DefaultSNACRateLimits(),
				timeNow:        tc.timeNow,
			}
			have := svc.RateParamsQuery(context.Background(), tc.instance, tc.inputSNAC.Frame)
			assert.ElementsMatch(t, tc.expectOutput.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[0].Pairs,
				have.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[0].Pairs)
			assert.ElementsMatch(t, tc.expectOutput.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[1].Pairs,
				have.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[1].Pairs)
			assert.ElementsMatch(t, tc.expectOutput.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[2].Pairs,
				have.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[2].Pairs)
			assert.ElementsMatch(t, tc.expectOutput.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[3].Pairs,
				have.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[3].Pairs)
			assert.ElementsMatch(t, tc.expectOutput.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[4].Pairs,
				have.Body.(wire.SNAC_0x01_0x07_OServiceRateParamsReply).RateGroups[4].Pairs)
		})
	}
}

func TestOServiceService_HostOnline(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// service is the OSCAR service type
		service uint16
		// expectSNACFrame is the SNAC frame sent from the server to the recipient
		// client
		expectOutput wire.SNACMessage
	}{
		{
			name:    "Admin service",
			service: wire.Admin,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.OService,
						wire.Admin,
					},
				},
			},
		},
		{
			name:    "Alert service",
			service: wire.Alert,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.Alert,
						wire.OService,
					},
				},
			},
		},
		{
			name:    "BART service",
			service: wire.BART,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.BART,
						wire.OService,
					},
				},
			},
		},
		{
			name:    "BOS service",
			service: wire.BOS,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.Alert,
						wire.BART,
						wire.Buddy,
						wire.Feedbag,
						wire.ICBM,
						wire.ICQ,
						wire.Locate,
						wire.OService,
						wire.PermitDeny,
						wire.UserLookup,
						wire.Invite,
						wire.Popup,
						wire.Stats,
					},
				},
			},
		},
		{
			name:    "Chat service",
			service: wire.Chat,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.OService,
						wire.Chat,
					},
				},
			},
		},
		{
			name:    "ChatNav service",
			service: wire.ChatNav,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.ChatNav,
						wire.OService,
					},
				},
			},
		},
		{
			name:    "ODir service",
			service: wire.ODir,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceHostOnline,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x03_OServiceHostOnline{
					FoodGroups: []uint16{
						wire.ODir,
						wire.OService,
					},
				},
			},
		},
		{
			name:    "Oops, unsupported service",
			service: wire.Kerberos,
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceErr,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewOServiceService(config.Config{}, nil, slog.Default(), nil, nil, nil, nil, nil, wire.DefaultSNACRateLimits(), nil, nil, nil, nil)
			have := svc.HostOnline(tc.service)
			assert.Equal(t, tc.expectOutput, have)
		})
	}
}

func TestOServiceService_ClientVersions(t *testing.T) {
	want := []wire.SNACMessage{
		{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostVersions,
				RequestID: 1234,
			},
			Body: wire.SNAC_0x01_0x18_OServiceHostVersions{
				Versions: []uint16{5, 6, 7, 8},
			},
		},
		{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceMotd,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x01_0x13_OServiceMOTD{
				MessageType: 0x0004,
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.OServiceTLVTagsMOTDMessage, "Welcome to Open OSCAR Server"),
					},
				},
			},
		},
	}

	cases := []struct {
		// name is the unit test name
		name string
		// cfg is the app configuration
		cfg config.Config
		// clientID is the client identity sent at login
		clientID string
		// expectOutput is the list of SNACs sent from the server to the client
		expectOutput []wire.SNACMessage
	}{
		{
			name:         "DisableAIMToday is false, MOTD only",
			clientID:     "AOL Instant Messenger, version 5.9.3702/WIN32",
			expectOutput: want,
		},
		{
			name: "DisableAIMToday is true, client is not AIM, MOTD only",
			cfg: config.Config{
				DisableAIMToday: true,
			},
			clientID:     "ICQBasic",
			expectOutput: want,
		},
		{
			name: "DisableAIMToday is true, client is AIM, client settings follow the MOTD",
			cfg: config.Config{
				DisableAIMToday: true,
			},
			clientID: "AOL Instant Messenger, version 5.9.3702/WIN32",
			expectOutput: append(want, wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceMotd,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x13_OServiceMOTD{
					MessageType: 0x0005,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x01, []byte{}),
						},
					},
				},
			}),
		},
		{
			name: "Buddy List picture is set, client is not AIM, MOTD only",
			cfg: config.Config{
				BuddyListPictureHash: "d41d8cd98f00b204e9800998ecf8427e",
			},
			clientID:     "ICQBasic",
			expectOutput: want,
		},
		{
			name: "Buddy List picture is set, client is AIM, client settings follow the MOTD",
			cfg: config.Config{
				BuddyListPictureHash: "d41d8cd98f00b204e9800998ecf8427e",
			},
			clientID: "AOL Instant Messenger, version 5.9.3702/WIN32",
			expectOutput: append(want, wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceMotd,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x13_OServiceMOTD{
					MessageType: 0x0005,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x05, uint32(4)),
						},
					},
				},
			}),
		},
		{
			name: "both are set, client is AIM, one message has both settings",
			cfg: config.Config{
				DisableAIMToday:      true,
				BuddyListPictureHash: "d41d8cd98f00b204e9800998ecf8427e",
			},
			clientID: "AOL Instant Messenger, version 5.9.3702/WIN32",
			expectOutput: append(want, wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.OService,
					SubGroup:  wire.OServiceMotd,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x01_0x13_OServiceMOTD{
					MessageType: 0x0005,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(0x01, []byte{}),
							wire.NewTLVBE(0x05, uint32(4)),
						},
					},
				},
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := OServiceService{
				cfg:    tc.cfg,
				logger: slog.Default(),
			}

			instance := newTestInstance("me", sessClientID(tc.clientID))
			have := svc.ClientVersions(context.Background(), instance, wire.SNACFrame{
				RequestID: 1234,
			}, wire.SNAC_0x01_0x17_OServiceClientVersions{
				Versions: []uint16{5, 6, 7, 8},
			})

			assert.Equal(t, tc.expectOutput, have)
		})
	}
}

// userInfoBlocks returns the user info blocks UserInfoQuery reports for instance.
func userInfoBlocks(instance *state.SessionInstance) wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate {
	msg := OServiceService{}.UserInfoQuery(context.Background(), instance, wire.SNACFrame{})
	return msg.Body.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
}

func TestOServiceService_UserInfoQuery_UserInfoBlocks(t *testing.T) {
	memberSince := time.Unix(1_700_000_000, 0)
	profileUpdated := time.Unix(1_700_100_000, 0)
	signonTime := time.Now().Add(-3 * time.Second)

	t.Run("OService version < 4 without profile", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptMemberSince(memberSince),
			sessOptSignonTime(signonTime))
		signon := session.SignonTime()
		onlineLowerBound := uint32(time.Since(signon).Seconds())

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 1)

		memberVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoMemberSince)
		require.True(t, ok)
		require.Equal(t, uint32(memberSince.Unix()), memberVal)

		signonVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSignonTOD)
		require.True(t, ok)
		require.Equal(t, uint32(signon.Unix()), signonVal)

		onlineVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoOnlineTime)
		require.True(t, ok)
		require.GreaterOrEqual(t, onlineVal, onlineLowerBound)
		require.LessOrEqual(t, onlineVal-onlineLowerBound, uint32(2))

		// The account block always carries a sig time, zero when no profile is set.
		sigVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSigTime)
		require.True(t, ok)
		require.Equal(t, uint32(0), sigVal)

		// A client that does not speak the multi-instance fields is told nothing
		// about the session's other connections.
		require.False(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoPrimaryInstance))
		require.False(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoMySubscriptions))
		require.False(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoExternalIP))
		require.False(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoExternalIPStr))
	})

	t.Run("includes profile update time when set", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptMemberSince(memberSince),
			sessOptSignonTime(signonTime),
			sessOptProfile(state.UserProfile{UpdateTime: profileUpdated}),
			sessOptSetFoodGroupVersion(wire.OService, 4))
		signon := session.SignonTime()
		onlineLowerBound := uint32(time.Since(signon).Seconds())

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)

		memberVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoMemberSince)
		require.True(t, ok)
		require.Equal(t, uint32(memberSince.Unix()), memberVal)

		signonVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSignonTOD)
		require.True(t, ok)
		require.Equal(t, uint32(signon.Unix()), signonVal)

		onlineVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoOnlineTime)
		require.True(t, ok)
		require.GreaterOrEqual(t, onlineVal, onlineLowerBound)
		require.LessOrEqual(t, onlineVal-onlineLowerBound, uint32(2))

		// Signature time is in the account block, not the instance block
		sigVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSigTime)
		require.True(t, ok)
		require.Equal(t, uint32(profileUpdated.Unix()), sigVal)

		require.False(t, got.UserInfo[1].HasTag(wire.OServiceUserInfoSigTime))

		require.True(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoPrimaryInstance))
	})

	t.Run("appends additional instance info when food group version >= 4", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptMemberSince(memberSince),
			sessOptSignonTime(signonTime),
			sessOptSetFoodGroupVersion(wire.OService, 4))
		signon := session.SignonTime()
		onlineLowerBound := uint32(time.Since(signon).Seconds())

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)

		memberVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoMemberSince)
		require.True(t, ok)
		require.Equal(t, uint32(memberSince.Unix()), memberVal)

		signonVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSignonTOD)
		require.True(t, ok)
		require.Equal(t, uint32(signon.Unix()), signonVal)

		onlineVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoOnlineTime)
		require.True(t, ok)
		require.GreaterOrEqual(t, onlineVal, onlineLowerBound)
		require.LessOrEqual(t, onlineVal-onlineLowerBound, uint32(2))

		// The account block always carries a sig time, zero without a profile.
		sigVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSigTime)
		require.True(t, ok)
		require.Equal(t, uint32(0), sigVal)

		primaryBytes, ok := got.UserInfo[0].Bytes(wire.OServiceUserInfoPrimaryInstance)
		require.True(t, ok)
		require.Equal(t, []byte{0x01}, primaryBytes)

		instanceBytes, ok := got.UserInfo[1].Bytes(wire.OServiceUserInfoMyInstanceNum)
		require.True(t, ok)
		require.Equal(t, []byte{0x01}, instanceBytes)

		require.Equal(t, got.UserInfo[0].ScreenName, got.UserInfo[1].ScreenName)
	})

	t.Run("includes info for all instances when session has 2 instances", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptMemberSince(memberSince),
			sessOptSignonTime(signonTime),
			sessOptSetFoodGroupVersion(wire.OService, 4))
		// Add a second instance to the session
		session.Session().AddInstance()
		signon := session.SignonTime()
		onlineLowerBound := uint32(time.Since(signon).Seconds())

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 3)

		memberVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoMemberSince)
		require.True(t, ok)
		require.Equal(t, uint32(memberSince.Unix()), memberVal)

		signonVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSignonTOD)
		require.True(t, ok)
		require.Equal(t, uint32(signon.Unix()), signonVal)

		onlineVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoOnlineTime)
		require.True(t, ok)
		require.GreaterOrEqual(t, onlineVal, onlineLowerBound)
		require.LessOrEqual(t, onlineVal-onlineLowerBound, uint32(2))

		// The account block always carries a sig time, zero without a profile.
		sigVal, ok := got.UserInfo[0].Uint32BE(wire.OServiceUserInfoSigTime)
		require.True(t, ok)
		require.Equal(t, uint32(0), sigVal)

		// The oldest instance is the primary one
		primaryBytes, ok := got.UserInfo[0].Bytes(wire.OServiceUserInfoPrimaryInstance)
		require.True(t, ok)
		require.Equal(t, []byte{0x01}, primaryBytes)

		// First instance block
		instance1Bytes, ok := got.UserInfo[1].Bytes(wire.OServiceUserInfoMyInstanceNum)
		require.True(t, ok)
		require.Equal(t, []byte{0x01}, instance1Bytes)
		require.Equal(t, got.UserInfo[0].ScreenName, got.UserInfo[1].ScreenName)

		// Second instance block
		instance2Bytes, ok := got.UserInfo[2].Bytes(wire.OServiceUserInfoMyInstanceNum)
		require.True(t, ok)
		require.Equal(t, []byte{0x02}, instance2Bytes)
		require.Equal(t, got.UserInfo[0].ScreenName, got.UserInfo[2].ScreenName)
	})

	t.Run("marks instance user flags unavailable when session is away", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable),
			sessOptSetFoodGroupVersion(wire.OService, 4))

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)
		flags, ok := got.UserInfo[1].Uint16BE(wire.OServiceUserInfoUserFlags)
		require.True(t, ok)
		require.Equal(t, wire.OServiceUserFlagOSCARFree|wire.OServiceUserFlagUnavailable, flags)
	})

	t.Run("marks instance status invisible when current instance is invisible", func(t *testing.T) {
		session := newTestInstance("me",
			sessOptInvisible,
			sessOptSetFoodGroupVersion(wire.OService, 4))

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)
		status, ok := got.UserInfo[1].Uint32BE(wire.OServiceUserInfoStatus)
		require.True(t, ok)
		require.Equal(t, wire.OServiceUserStatusInvisible, status)
	})

	t.Run("shares buddy icon across blocks and reports sig time at account level", func(t *testing.T) {
		icon := wire.BARTID{
			Type: 1,
			BARTInfo: wire.BARTInfo{
				Flags: 1,
				Hash:  []byte{0xAA, 0xBB, 0xCC},
			},
		}
		session := newTestInstance("me",
			sessOptSetFoodGroupVersion(wire.OService, 4),
			sessOptBARTItem(icon),
			sessOptProfile(state.UserProfile{UpdateTime: profileUpdated}))
		session.Session().AddInstance()

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 3)
		require.True(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoBARTInfo))
		require.True(t, got.UserInfo[1].HasTag(wire.OServiceUserInfoBARTInfo))
		require.True(t, got.UserInfo[2].HasTag(wire.OServiceUserInfoBARTInfo))

		require.True(t, got.UserInfo[0].HasTag(wire.OServiceUserInfoSigTime))
		require.False(t, got.UserInfo[1].HasTag(wire.OServiceUserInfoSigTime))
		require.False(t, got.UserInfo[2].HasTag(wire.OServiceUserInfoSigTime))
	})

	t.Run("sends the buddy icon and the status message in one BART list", func(t *testing.T) {
		icon := wire.BARTID{
			Type: wire.BARTTypesBuddyIcon,
			BARTInfo: wire.BARTInfo{
				Flags: 1,
				Hash:  []byte{0xAA, 0xBB, 0xCC},
			},
		}
		status := newTestStatusBARTID(t, "at lunch")
		session := newTestInstance("me",
			sessOptSetFoodGroupVersion(wire.OService, 4),
			sessOptBARTItem(icon),
			sessOptBARTItem(status))

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)
		b, hasBART := got.UserInfo[1].Bytes(wire.OServiceUserInfoBARTInfo)
		require.True(t, hasBART)

		var gotIDs []wire.BARTID
		r := bytes.NewReader(b)
		for r.Len() > 0 {
			var id wire.BARTID
			require.NoError(t, wire.UnmarshalBE(&id, r))
			gotIDs = append(gotIDs, id)
		}
		require.Equal(t, []wire.BARTID{icon, status}, gotIDs)
	})

	t.Run("sends the status message without a buddy icon", func(t *testing.T) {
		status := newTestStatusBARTID(t, "at lunch")
		session := newTestInstance("me",
			sessOptSetFoodGroupVersion(wire.OService, 4),
			sessOptBARTItem(status))

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)
		b, hasBART := got.UserInfo[1].Bytes(wire.OServiceUserInfoBARTInfo)
		require.True(t, hasBART)

		var gotID wire.BARTID
		require.NoError(t, wire.UnmarshalBE(&gotID, bytes.NewReader(b)))
		require.Equal(t, status, gotID)
	})

	t.Run("sends a small buddy icon, whose BART type is zero", func(t *testing.T) {
		smallIcon := wire.BARTID{
			Type: wire.BARTTypesBuddyIconSmall,
			BARTInfo: wire.BARTInfo{
				Flags: 1,
				Hash:  []byte{0x10, 0x20, 0x30},
			},
		}
		session := newTestInstance("me",
			sessOptSetFoodGroupVersion(wire.OService, 4),
			sessOptBARTItem(smallIcon))

		got := userInfoBlocks(session)

		require.Len(t, got.UserInfo, 2)
		b, hasBART := got.UserInfo[1].Bytes(wire.OServiceUserInfoBARTInfo)
		require.True(t, hasBART)

		var gotID wire.BARTID
		require.NoError(t, wire.UnmarshalBE(&gotID, bytes.NewReader(b)))
		require.Equal(t, smallIcon, gotID)
	})
}

func TestOServiceService_UserInfoQuery(t *testing.T) {
	tests := []struct {
		name     string
		instance *state.SessionInstance
		// wantBlocks is the number of user info blocks the reply carries: the
		// account block, plus one per instance for a client that asked for them.
		wantBlocks int
	}{
		{
			name:       "happy path windows aim < 6",
			instance:   newTestInstance("me"),
			wantBlocks: 1,
		},
		{
			name:       "happy path windows aim >= 6",
			instance:   newTestInstance("me", sessOptSetFoodGroupVersion(wire.OService, 4)),
			wantBlocks: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := OServiceService{
				cfg:    config.Config{},
				logger: slog.Default(),
			}
			have := svc.UserInfoQuery(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234})

			assert.Equal(t, wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceUserInfoUpdate,
				RequestID: 1234,
			}, have.Frame)

			body, ok := have.Body.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
			require.True(t, ok)
			require.Len(t, body.UserInfo, tt.wantBlocks)
			for _, info := range body.UserInfo {
				assert.Equal(t, "me", info.ScreenName)
			}
		})
	}
}

func TestOServiceService_IdleNotification(t *testing.T) {
	tests := []struct {
		name     string
		instance *state.SessionInstance
		bodyIn   wire.SNAC_0x01_0x11_OServiceIdleNotification
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "set idle from active",
			instance: newTestInstance("me"),
			bodyIn: wire.SNAC_0x01_0x11_OServiceIdleNotification{
				IdleTime: 90,
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
		},
		{
			name:     "set active from idle",
			instance: newTestInstance("me", sessOptIdle(90*time.Second)),
			bodyIn: wire.SNAC_0x01_0x11_OServiceIdleNotification{
				IdleTime: 0,
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastBuddyArrivedParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName(params.screenName.String()), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
						return userInfo.ScreenName == params.screenName.String()
					})).
					Return(params.err)
			}
			svc := OServiceService{
				cfg:              config.Config{},
				logger:           slog.Default(),
				buddyBroadcaster: buddyUpdateBroadcaster,
			}
			haveErr := svc.IdleNotification(context.TODO(), tt.instance, tt.bodyIn)
			assert.ErrorIs(t, tt.wantErr, haveErr)
		})
	}
}

func TestOServiceService_ClientOnline(t *testing.T) {
	chatRoom := state.NewChatRoom("the-chat-room", state.NewIdentScreenName("creator"), state.PrivateExchange)
	chatter1 := newTestInstance("chatter-1", sessOptChatRoomCookie(chatRoom.Cookie()))
	chatter2 := newTestInstance("chatter-2", sessOptChatRoomCookie(chatRoom.Cookie()))

	tests := []struct {
		// name is the name of the test
		name string
		// joiningChatter is the session of the arriving user
		instance *state.SessionInstance
		// bodyIn is the SNAC body sent from the arriving user's client to the
		// server
		bodyIn wire.SNAC_0x01_0x02_OServiceClientOnline
		// service is the OSCAR service type
		service uint16
		// wantErr is the expected error from the handler
		wantErr error
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// validateSess verifies the session state after the handler has run
		validateSess func(t *testing.T, instance *state.SessionInstance)
		// cfg is the config to use for this test. Zero value uses default config.Config{}
		cfg config.Config
	}{
		{
			name:     "notify that BOS user is online",
			instance: newTestInstance("me", sessOptCannedSignonTime),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
			},
		},
		{
			name:     "ICQBasic client, feedbag already active, notify that BOS user is online",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessClientID("ICQBasic"), sessOptFeedbagActive),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
			},
		},
		{
			name:     "ICQBasic client, feedbag not active, defer buddy broadcast to feedbag use",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessClientID("ICQBasic")),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
			},
		},
		{
			name:     "notify that BOS user is online via Kerberos auth, does not have stored profile",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessOptKerberosAuth),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
				profileManagerParams: profileManagerParams{
					retrieveProfileParams: retrieveProfileParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     state.UserProfile{},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.True(t, instance.Session().Profile().IsZero())
			},
		},
		{
			name:     "notify that BOS user is online via Kerberos auth, has stored profile",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessOptKerberosAuth),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceUserInfoUpdate,
								},
								// The runner matches on the frame; the block itself is
								// covered by the UserInfoQuery tests.
							},
						},
					},
				},
				profileManagerParams: profileManagerParams{
					retrieveProfileParams: retrieveProfileParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result: state.UserProfile{
								ProfileText: "profile-result",
								MIMEType:    `text/aolrtf; charset="us-ascii"`,
								UpdateTime:  time.Unix(100000, 0),
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.False(t, instance.Session().Profile().IsZero(), "profile update  time is non-zero")
				assert.Equal(t, "profile-result", instance.Session().Profile().ProfileText, "profile text matches")
				assert.Equal(t, `text/aolrtf; charset="us-ascii"`, instance.Session().Profile().MIMEType, "profile mimetype matches")
			},
		},
		{
			name:     "notify that BOS user is online with 0 offline messages, no notification sent",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessOptOfflineMsgCount(0)),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.Equal(t, 0, instance.OfflineMsgCount())
			},
		},
		{
			name:     "notify that BOS user is online with offline messages, send notification and reset count",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessOptOfflineMsgCount(3)),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: func() wire.SNACMessage {
								msg, err := systemMessage(defaultSystemMsgScreenName, "You just received 3 IM(s) while you were offline. If you "+
									"do not wish to receive offline messages, please go to "+
									"<a href=\"https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1&pp=ygUJcmljayByb2xsoAcB\">IM Settings</a>.")
								require.NoError(t, err)
								return msg
							}(),
						},
					},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					setOfflineMsgCountParams: setOfflineMsgCountParams{
						{
							screenName: state.NewIdentScreenName("me"),
							count:      0,
							err:        nil,
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.Equal(t, 0, instance.OfflineMsgCount())
			},
		},
		{
			name:     "ICQ user with offline messages, no offline message notification sent",
			instance: newTestInstance("100001", sessOptCannedSignonTime, sessOptOfflineMsgCount(3), sessOptUIN(100001)),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("100001"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.Equal(t, uint32(100001), instance.UIN())
				assert.Equal(t, 3, instance.OfflineMsgCount())
			},
		},
		{
			name: "notify that BOS user is logged in to multiple locations",
			instance: func() *state.SessionInstance {
				instance1 := newTestInstance("me")
				instance1.SetSignonComplete()
				instance2 := instance1.Session().AddInstance()
				instance2.SetSignonComplete()
				instance3 := instance1.Session().AddInstance()
				// instance 3 is not yet signed on
				return instance3
			}(),
			bodyIn:  wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service: wire.BOS,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: func() wire.SNACMessage {
								msg, err := systemMessage(defaultSystemMsgScreenName, "Your screen name (me) is now signed into Open OSCAR Server in 3 locations. Click "+
									"<a href=\"https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1&pp=ygUJcmljayByb2xsoAcB\">here</a> "+
									"for more information.")
								require.NoError(t, err)
								return msg
							}(),
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().Instance(3).SignonComplete())
			},
		},
		{
			name: "notify that BOS user is logged in to multiple locations, SystemMsgScreenName is set",
			instance: func() *state.SessionInstance {
				instance1 := newTestInstance("me")
				instance1.SetSignonComplete()
				instance2 := instance1.Session().AddInstance()
				instance2.SetSignonComplete()
				instance3 := instance1.Session().AddInstance()
				// instance 3 is not yet signed on
				return instance3
			}(),
			bodyIn:  wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service: wire.BOS,
			cfg: config.Config{
				SystemMsgScreenName: "AIM Bot",
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: func() wire.SNACMessage {
								msg, err := systemMessage("AIM Bot", "Your screen name (me) is now signed into Open OSCAR Server in 3 locations. Click "+
									"<a href=\"https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1&pp=ygUJcmljayByb2xsoAcB\">here</a> "+
									"for more information.")
								require.NoError(t, err)
								return msg
							}(),
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().Instance(3).SignonComplete())
			},
		},
		{
			name: "BOS user is logged in to multiple locations, DisableMultiLoginNotif is true, no notification sent",
			instance: func() *state.SessionInstance {
				instance1 := newTestInstance("me")
				instance1.SetSignonComplete()
				instance2 := instance1.Session().AddInstance()
				instance2.SetSignonComplete()
				instance3 := instance1.Session().AddInstance()
				// instance 3 is not yet signed on
				return instance3
			}(),
			bodyIn:  wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service: wire.BOS,
			cfg: config.Config{
				DisableMultiLoginNotif: true,
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
					// relayToOtherInstancesParams is intentionally omitted - notification should not be sent
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().Instance(3).SignonComplete())
			},
		},
		{
			name:     "notify that BOS user is online with offline messages, SetOfflineMsgCount fails",
			instance: newTestInstance("me", sessOptCannedSignonTime, sessOptOfflineMsgCount(2)),
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.BOS,
			wantErr:  assert.AnError,
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Stats,
									SubGroup:  wire.StatsSetMinReportInterval,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
									MinReportInterval: 1,
								},
							},
						},
					},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					setOfflineMsgCountParams: setOfflineMsgCountParams{
						{
							screenName: state.NewIdentScreenName("me"),
							count:      0,
							err:        assert.AnError,
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
				assert.Equal(t, 2, instance.OfflineMsgCount())
			},
		},
		{
			name:     "upon joining, send chat room metadata and participant list to joining user; alert arrival to existing participants",
			instance: chatter1,
			bodyIn:   wire.SNAC_0x01_0x02_OServiceClientOnline{},
			service:  wire.Chat,
			mockParams: mockParams{
				chatMessageRelayerParams: chatMessageRelayerParams{
					chatRelayToAllExceptParams: chatRelayToAllExceptParams{
						{
							screenName: state.NewIdentScreenName("chatter-1"),
							cookie:     chatRoom.Cookie(),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Chat,
									SubGroup:  wire.ChatUsersJoined,
								},
								Body: wire.SNAC_0x0E_0x03_ChatUsersJoined{
									Users: []wire.TLVUserInfo{
										chatter1.Session().TLVUserInfo(),
									},
								},
							},
						},
					},
					chatAllSessionsParams: chatAllSessionsParams{
						{
							cookie: chatRoom.Cookie(),
							sessions: []*state.Session{
								chatter1.Session(),
								chatter2.Session(),
							},
						},
					},
					chatRelayToScreenNameParams: chatRelayToScreenNameParams{
						{
							cookie:     chatRoom.Cookie(),
							screenName: chatter1.IdentScreenName(),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Chat,
									SubGroup:  wire.ChatRoomInfoUpdate,
								},
								Body: wire.SNAC_0x0E_0x02_ChatRoomInfoUpdate{
									Exchange:       chatRoom.Exchange(),
									Cookie:         chatRoom.Cookie(),
									InstanceNumber: chatRoom.InstanceNumber(),
									DetailLevel:    chatRoom.DetailLevel(),
									TLVBlock: wire.TLVBlock{
										TLVList: chatRoom.TLVList(),
									},
								},
							},
						},
						{
							cookie:     chatRoom.Cookie(),
							screenName: chatter1.IdentScreenName(),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Chat,
									SubGroup:  wire.ChatUsersJoined,
								},
								Body: wire.SNAC_0x0E_0x03_ChatUsersJoined{
									Users: []wire.TLVUserInfo{
										chatter1.Session().TLVUserInfo(),
										chatter2.Session().TLVUserInfo(),
									},
								},
							},
						},
					},
				},
				chatRoomRegistryParams: chatRoomRegistryParams{
					chatRoomByCookieParams: chatRoomByCookieParams{
						{
							cookie: chatRoom.Cookie(),
							room:   chatRoom,
						},
					},
				},
			},
			validateSess: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.SignonComplete())
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastVisibilityParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastVisibility(matchContext(), matchSession(params.from), params.filter, params.doSendDepartures).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().
					RelayToScreenName(matchContext(), params.screenName, params.message)
			}
			for _, params := range tt.mockParams.relayToSelfParams {
				messageRelayer.EXPECT().
					RelayToSelf(matchContext(), mock.Anything, mock.MatchedBy(func(msg wire.SNACMessage) bool {
						return msg.Frame.FoodGroup == params.message.Frame.FoodGroup &&
							msg.Frame.SubGroup == params.message.Frame.SubGroup
					}))
			}
			for _, params := range tt.mockParams.relayToOtherInstancesParams {
				messageRelayer.EXPECT().
					RelayToOtherInstances(matchContext(), matchSession(params.screenName), params.message)
			}
			chatRoomManager := newMockChatRoomRegistry(t)
			for _, params := range tt.mockParams.chatRoomByCookieParams {
				chatRoomManager.EXPECT().
					ChatRoomByCookie(context.Background(), params.cookie).
					Return(params.room, params.err)
			}
			chatMessageRelayer := newMockChatMessageRelayer(t)
			for _, params := range tt.mockParams.chatRelayToAllExceptParams {
				chatMessageRelayer.EXPECT().
					RelayToAllExcept(matchContext(), params.cookie, params.screenName, params.message)
			}
			for _, params := range tt.mockParams.chatAllSessionsParams {
				chatMessageRelayer.EXPECT().
					AllSessions(params.cookie).
					Return(params.sessions)
			}
			for _, params := range tt.mockParams.chatRelayToScreenNameParams {
				chatMessageRelayer.EXPECT().
					RelayToScreenName(matchContext(), params.cookie, params.screenName, params.message)
			}
			profileManager := newMockProfileManager(t)
			for _, params := range tt.mockParams.retrieveProfileParams {
				profileManager.EXPECT().
					Profile(matchContext(), params.screenName).
					Return(params.result, params.err)
			}
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tt.mockParams.setOfflineMsgCountParams {
				offlineMessageManager.EXPECT().
					SetOfflineMsgCount(matchContext(), params.screenName, params.count).
					Return(params.err)
			}

			svc := NewOServiceService(tt.cfg, messageRelayer, slog.Default(), nil, chatRoomManager, nil, nil, nil, wire.DefaultSNACRateLimits(), chatMessageRelayer, profileManager, offlineMessageManager, nil)
			svc.buddyBroadcaster = buddyUpdateBroadcaster
			haveErr := svc.ClientOnline(context.Background(), tt.service, tt.bodyIn, tt.instance)
			assert.ErrorIs(t, haveErr, tt.wantErr)

			tt.validateSess(t, tt.instance)
		})
	}
}

func TestOServiceService_SetPrivacyFlags(t *testing.T) {
	svc := OServiceService{
		cfg:    config.Config{},
		logger: slog.Default(),
	}
	body := wire.SNAC_0x01_0x14_OServiceSetPrivacyFlags{
		PrivacyFlags: wire.OServicePrivacyFlagMember | wire.OServicePrivacyFlagIdle,
	}
	svc.SetPrivacyFlags(context.Background(), body)
}

func TestOServiceService_MonitorRateLimits(t *testing.T) {
	now := time.Now()

	sess := state.NewSession()
	sess.SetRateClasses(now, wire.DefaultRateLimitClasses())
	inst1 := sess.AddInstance()
	inst2 := sess.AddInstance()

	classID := wire.RateLimitClassID(3)
	sess.SubscribeRateLimits([]wire.RateLimitClassID{classID})

	// A clock shared with the monitor goroutine so the test controls when
	// ObserveRateChanges sees recovery.
	var clockMu sync.Mutex
	clockNow := now
	setClock := func(v time.Time) {
		clockMu.Lock()
		defer clockMu.Unlock()
		clockNow = v
	}

	svc := OServiceService{
		logger:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
		rateLimitMonitorInterval: time.Millisecond,
		timeNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return clockNow
		},
	}

	recv := func(inst *state.SessionInstance) wire.SNAC_0x01_0x0A_OServiceRateParamsChange {
		t.Helper()
		select {
		case msg := <-inst.ReceiveMessage():
			assert.Equal(t, wire.OServiceRateParamChange, msg.Frame.SubGroup)
			body, ok := msg.Body.(wire.SNAC_0x01_0x0A_OServiceRateParamsChange)
			if !ok {
				t.Fatalf("unexpected body type %T", msg.Body)
			}
			return body
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for a relayed rate limit SNAC")
			return wire.SNAC_0x01_0x0A_OServiceRateParamsChange{}
		}
	}

	// Drive the IM class into the limited state.
	driveTime := now
	var status wire.RateLimitStatus
	for i := 0; status != wire.RateLimitStatusLimited; i++ {
		if i > 100 {
			t.Fatal("class never reached the limited state")
		}
		driveTime = driveTime.Add(time.Millisecond)
		status = sess.EvaluateRateLimit(driveTime, classID)
	}
	setClock(driveTime)

	// Stop the monitor at test end by closing the account's session.
	t.Cleanup(func() {
		inst1.CloseInstance()
		inst2.CloseInstance()
	})
	go svc.MonitorRateLimits(context.Background(), sess)

	// The transition is observed once for the account and broadcast to every
	// instance — the multi-connection bug the monitor fixes.
	for _, inst := range []*state.SessionInstance{inst1, inst2} {
		body := recv(inst)
		assert.Equal(t, uint16(3), body.Code) // limited
		assert.Equal(t, uint16(classID), body.Rate.ID)
	}

	// After a long idle gap the moving average clears; both instances are told.
	setClock(driveTime.Add(time.Minute))
	for _, inst := range []*state.SessionInstance{inst1, inst2} {
		body := recv(inst)
		assert.Equal(t, uint16(4), body.Code) // clear
	}
}

// The monitor is started from a RunOnce block owned by whichever connection
// signed on first. That connection departing must not take rate limit eventing
// down with it.
func TestOServiceService_MonitorRateLimits_outlivesTheInstanceThatStartedIt(t *testing.T) {
	now := time.Now()

	sess := state.NewSession()
	sess.SetRateClasses(now, wire.DefaultRateLimitClasses())
	inst1 := sess.AddInstance()

	classID := wire.RateLimitClassID(3)
	sess.SubscribeRateLimits([]wire.RateLimitClassID{classID})

	var clockMu sync.Mutex
	clockNow := now
	setClock := func(v time.Time) {
		clockMu.Lock()
		defer clockMu.Unlock()
		clockNow = v
	}

	svc := OServiceService{
		logger:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
		rateLimitMonitorInterval: time.Millisecond,
		timeNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return clockNow
		},
	}

	// The first instance on the account starts the monitor, as RunOnce does.
	go svc.MonitorRateLimits(context.Background(), sess)

	// A second connection joins, then the one that started the monitor departs.
	inst2 := sess.AddInstance()
	t.Cleanup(inst2.CloseInstance)
	inst1.CloseInstance()
	require.False(t, sess.IsClosed(), "the account is still online via inst2")

	recv := func() wire.SNAC_0x01_0x0A_OServiceRateParamsChange {
		t.Helper()
		select {
		case msg := <-inst2.ReceiveMessage():
			assert.Equal(t, wire.OServiceRateParamChange, msg.Frame.SubGroup)
			body, ok := msg.Body.(wire.SNAC_0x01_0x0A_OServiceRateParamsChange)
			if !ok {
				t.Fatalf("unexpected body type %T", msg.Body)
			}
			return body
		case <-time.After(2 * time.Second):
			t.Fatal("surviving instance got no rate limit update after the starting instance left")
			return wire.SNAC_0x01_0x0A_OServiceRateParamsChange{}
		}
	}

	driveTime := now
	var status wire.RateLimitStatus
	for i := 0; status != wire.RateLimitStatusLimited; i++ {
		if i > 100 {
			t.Fatal("class never reached the limited state")
		}
		driveTime = driveTime.Add(time.Millisecond)
		status = sess.EvaluateRateLimit(driveTime, classID)
	}
	setClock(driveTime)

	body := recv()
	assert.Equal(t, uint16(3), body.Code) // limited
	assert.Equal(t, uint16(classID), body.Rate.ID)

	// Recovery reaches the surviving instance too.
	setClock(driveTime.Add(time.Minute))
	assert.Equal(t, uint16(4), recv().Code) // clear
}

// The monitor's lifetime tracks the account, not the connection that started it:
// the WebAPI server runs it with a server-lifetime context, so closing the
// session is the only thing that stops it once the account has signed off.
func TestOServiceService_MonitorRateLimits_exitsWhenAccountEmpty(t *testing.T) {
	sess := state.NewSession()
	sess.SetRateClasses(time.Now(), wire.DefaultRateLimitClasses())
	inst := sess.AddInstance()

	svc := OServiceService{
		logger:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
		rateLimitMonitorInterval: time.Millisecond,
		timeNow:                  time.Now,
	}

	done := make(chan struct{})
	go func() {
		// A context that is never cancelled — like the WebAPI server's
		// shutdownCtx before shutdown — so only Session.Closed() can stop it.
		svc.MonitorRateLimits(context.Background(), sess)
		close(done)
	}()

	// While an instance is present, the monitor keeps running.
	select {
	case <-done:
		t.Fatal("monitor exited while an instance was still present")
	case <-time.After(20 * time.Millisecond):
	}

	// Closing the account's last instance closes the session; the monitor exits.
	inst.CloseInstance()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not exit after the account's last instance left")
	}
}

func TestOServiceService_RateParamsSubAdd(t *testing.T) {
	svc := OServiceService{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), // silence logs
	}

	classes := [5]wire.RateClass{
		{
			ID:              1,
			WindowSize:      80,
			ClearLevel:      2500,
			AlertLevel:      2000,
			LimitLevel:      1500,
			DisconnectLevel: 800,
			MaxLevel:        6000,
		},
		{
			ID:              2,
			WindowSize:      80,
			ClearLevel:      3000,
			AlertLevel:      2000,
			LimitLevel:      1500,
			DisconnectLevel: 1000,
			MaxLevel:        6000,
		},
		{
			ID:              3,
			WindowSize:      20,
			ClearLevel:      5100,
			AlertLevel:      5000,
			LimitLevel:      4000,
			DisconnectLevel: 3000,
			MaxLevel:        6000,
		},
		{
			ID:              4,
			WindowSize:      20,
			ClearLevel:      5500,
			AlertLevel:      5300,
			LimitLevel:      4200,
			DisconnectLevel: 3000,
			MaxLevel:        8000,
		},
		{
			ID:              5,
			WindowSize:      10,
			ClearLevel:      5500,
			AlertLevel:      5300,
			LimitLevel:      4200,
			DisconnectLevel: 3000,
			MaxLevel:        8000,
		},
	}

	t.Run("happy path", func(t *testing.T) {
		classes := classes

		instance := newTestInstance("me")
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		deltas, _ := instance.Session().ObserveRateChanges(time.Now())
		assert.Len(t, deltas, 0)

		// expect 3 rate limit class changes
		classes[0].MaxLevel = 8888
		classes[1].MaxLevel = 8888
		classes[2].MaxLevel = 8888
		classes[3].MaxLevel = 8888
		classes[4].MaxLevel = 8888
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		snac := wire.SNAC_0x01_0x08_OServiceRateParamsSubAdd{
			ClassIDs: []uint16{2, 5},
		}
		svc.RateParamsSubAdd(context.Background(), instance, snac)

		deltas, _ = instance.Session().ObserveRateChanges(time.Now())
		assert.Len(t, deltas, 2)

		// expect 5 rate limit class changes
		classes[0].MaxLevel = 9999
		classes[1].MaxLevel = 9999
		classes[2].MaxLevel = 9999
		classes[3].MaxLevel = 9999
		classes[4].MaxLevel = 9999
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		snac = wire.SNAC_0x01_0x08_OServiceRateParamsSubAdd{
			ClassIDs: []uint16{1, 3, 4},
		}
		svc.RateParamsSubAdd(context.Background(), instance, snac)

		deltas, _ = instance.Session().ObserveRateChanges(time.Now())
		assert.Len(t, deltas, 5)
	})

	t.Run("empty subscribe list", func(t *testing.T) {
		classes := classes

		instance := newTestInstance("me")
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		deltas, _ := instance.Session().ObserveRateChanges(time.Now())
		assert.Len(t, deltas, 0)

		// expect 3 rate limit class changes
		classes[0].MaxLevel = 8888
		classes[1].MaxLevel = 8888
		classes[2].MaxLevel = 8888
		classes[3].MaxLevel = 8888
		classes[4].MaxLevel = 8888
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		snac := wire.SNAC_0x01_0x08_OServiceRateParamsSubAdd{
			ClassIDs: []uint16{},
		}
		svc.RateParamsSubAdd(context.Background(), instance, snac)

		deltas, _ = instance.Session().ObserveRateChanges(time.Now())
		assert.Empty(t, deltas)
	})

	t.Run("class IDs out of range", func(t *testing.T) {
		classes := classes

		instance := newTestInstance("me")
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		deltas, _ := instance.Session().ObserveRateChanges(time.Now())
		assert.Len(t, deltas, 0)

		// expect 3 rate limit class changes
		classes[0].MaxLevel = 8888
		classes[1].MaxLevel = 8888
		classes[2].MaxLevel = 8888
		classes[3].MaxLevel = 8888
		classes[4].MaxLevel = 8888
		instance.Session().SetRateClasses(time.Now(), wire.NewRateLimitClasses(classes))

		snac := wire.SNAC_0x01_0x08_OServiceRateParamsSubAdd{
			ClassIDs: []uint16{0, 6},
		}
		svc.RateParamsSubAdd(context.Background(), instance, snac)

		deltas, _ = instance.Session().ObserveRateChanges(time.Now())
		assert.Empty(t, deltas)
	})
}

func TestSessionUserInfo(t *testing.T) {
	addr := netip.AddrPortFrom(netip.MustParseAddr("192.168.1.2"), 5190)

	t.Run("a client that does not speak multi-instance is told about one session", func(t *testing.T) {
		instance := newTestInstance("me", sessRemoteAddr(addr))

		got := sessionUserInfo(instance, false)

		assert.False(t, got.HasTag(wire.OServiceUserInfoMySubscriptions))
		assert.False(t, got.HasTag(wire.OServiceUserInfoExternalIP))
		assert.False(t, got.HasTag(wire.OServiceUserInfoExternalIPStr))
		assert.False(t, got.HasTag(wire.OServiceUserInfoPrimaryInstance))
	})

	t.Run("a multi-instance client is told which connection is primary", func(t *testing.T) {
		instance := newTestInstance("me", sessRemoteAddr(addr))
		second := instance.Session().AddInstance()

		// The oldest connection is the primary one, whichever instance asks.
		for _, cur := range []*state.SessionInstance{instance, second} {
			got := sessionUserInfo(cur, true)

			assert.True(t, got.HasTag(wire.OServiceUserInfoMySubscriptions))
			primary, ok := got.Bytes(wire.OServiceUserInfoPrimaryInstance)
			require.True(t, ok)
			assert.Equal(t, []byte{instance.Num()}, primary)
		}
	})

	t.Run("capabilities are the union across instances", func(t *testing.T) {
		instance := newTestInstance("me")
		instance.SetCaps([][16]byte{wire.CapChat})
		second := instance.Session().AddInstance()
		second.SetCaps([][16]byte{wire.CapFileTransfer})

		got := sessionUserInfo(instance, false)

		b, ok := got.Bytes(wire.OServiceUserInfoOscarCaps)
		require.True(t, ok)
		assert.Len(t, b, 32)
		assert.Contains(t, string(b), string(wire.CapChat[:]))
		assert.Contains(t, string(b), string(wire.CapFileTransfer[:]))
	})

	t.Run("the away flag is raised only when every connection is away", func(t *testing.T) {
		instance := newTestInstance("me", sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable))
		second := instance.Session().AddInstance()

		// One connection is still available, so the account is not away — the flag
		// the away instance carries has to be stripped from the account block.
		got := sessionUserInfo(instance, false)
		assert.False(t, got.IsAway())

		second.SetUserInfoFlag(wire.OServiceUserFlagUnavailable)
		got = sessionUserInfo(instance, false)
		assert.True(t, got.IsAway())
	})

	t.Run("the wireless flag is raised only when every connection is mobile", func(t *testing.T) {
		instance := newTestInstance("me", sessOptUserInfoFlag(wire.OServiceUserFlagWireless))
		second := instance.Session().AddInstance()

		got := sessionUserInfo(instance, false)
		flags, _ := got.Uint16BE(wire.OServiceUserInfoUserFlags)
		assert.Zero(t, flags&wire.OServiceUserFlagWireless)

		second.SetUserInfoFlag(wire.OServiceUserFlagWireless)
		got = sessionUserInfo(instance, false)
		flags, _ = got.Uint16BE(wire.OServiceUserInfoUserFlags)
		assert.NotZero(t, flags&wire.OServiceUserFlagWireless)
	})

	t.Run("the idle time is reported only when every connection is idle", func(t *testing.T) {
		instance := newTestInstance("me", sessOptIdle(10*time.Minute))
		second := instance.Session().AddInstance()

		got := sessionUserInfo(instance, false)
		assert.False(t, got.HasTag(wire.OServiceUserInfoIdleTime))

		second.SetIdle(1 * time.Minute)
		got = sessionUserInfo(instance, false)
		idle, ok := got.Uint16BE(wire.OServiceUserInfoIdleTime)
		require.True(t, ok)
		// The most recent instance to go idle sets the clock.
		assert.LessOrEqual(t, idle, uint16(1))
	})

	t.Run("direct connect info is reported for ICQ accounts only", func(t *testing.T) {
		aimInfo := sessionUserInfo(newTestInstance("me"), false)
		assert.False(t, aimInfo.HasTag(wire.OServiceUserInfoICQDC))

		icqInfo := sessionUserInfo(newTestInstance("100003", sessOptUserInfoFlag(wire.OServiceUserFlagICQ)), false)
		assert.True(t, icqInfo.HasTag(wire.OServiceUserInfoICQDC))
	})
}

func TestInstanceUserInfo(t *testing.T) {
	t.Run("describes the connection rather than the account", func(t *testing.T) {
		instance := newTestInstance("me",
			sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable),
			sessOptIdle(5*time.Minute))
		instance.SetCaps([][16]byte{wire.CapChat})
		second := instance.Session().AddInstance()
		second.SetCaps([][16]byte{wire.CapFileTransfer})

		// The account is neither away nor idle, since the second connection is
		// available, but this connection reports its own state.
		got := instanceUserInfo(instance)

		assert.True(t, got.IsAway())
		idle, ok := got.Uint16BE(wire.OServiceUserInfoIdleTime)
		require.True(t, ok)
		assert.GreaterOrEqual(t, idle, uint16(5))

		num, ok := got.Bytes(wire.OServiceUserInfoMyInstanceNum)
		require.True(t, ok)
		assert.Equal(t, []byte{instance.Num()}, num)

		// Capabilities are this connection's, not the union.
		b, ok := got.Bytes(wire.OServiceUserInfoOscarCaps)
		require.True(t, ok)
		assert.Len(t, b, 16)

		gotSecond := instanceUserInfo(second)
		assert.False(t, gotSecond.IsAway())
		assert.False(t, gotSecond.HasTag(wire.OServiceUserInfoIdleTime))
		num, ok = gotSecond.Bytes(wire.OServiceUserInfoMyInstanceNum)
		require.True(t, ok)
		assert.Equal(t, []byte{second.Num()}, num)
	})

	t.Run("the buddy icon and status message are shared by every connection", func(t *testing.T) {
		icon := wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: []byte{0xAA}}}
		instance := newTestInstance("me", sessOptBARTItem(icon))
		second := instance.Session().AddInstance()

		first := instanceUserInfo(instance)
		assert.True(t, first.HasTag(wire.OServiceUserInfoBARTInfo))
		other := instanceUserInfo(second)
		assert.True(t, other.HasTag(wire.OServiceUserInfoBARTInfo))
	})
}

func TestAppendExternalIP(t *testing.T) {
	tests := []struct {
		name string
		// addr is the connection's remote address, unset for no connection.
		addr    string
		wantIP  []byte
		wantStr string
	}{
		{
			name: "a connection with no address reports none",
		},
		{
			// The TLVs carry a 4-byte address, so there is nothing to report.
			name: "an IPv6 connection reports none",
			addr: "[2001:db8::1]:5190",
		},
		{
			name:    "an IPv4 connection reports both forms",
			addr:    "192.168.1.2:5190",
			wantIP:  []byte{192, 168, 1, 2},
			wantStr: "192.168.1.2",
		},
		{
			// An IPv4 address arriving on a dual-stack listener is unmapped first.
			name:    "an IPv4-mapped connection reports the IPv4 form",
			addr:    "[::ffff:192.168.1.2]:5190",
			wantIP:  []byte{192, 168, 1, 2},
			wantStr: "192.168.1.2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			instance := newTestInstance("me")
			if tt.addr != "" {
				addrPort := netip.MustParseAddrPort(tt.addr)
				instance.SetRemoteAddr(&addrPort)
			}

			var tlvs wire.TLVList
			appendExternalIP(&tlvs, instance)

			block := wire.TLVUserInfo{TLVBlock: wire.TLVBlock{TLVList: tlvs}}
			if tt.wantIP == nil {
				assert.False(t, block.HasTag(wire.OServiceUserInfoExternalIP))
				assert.False(t, block.HasTag(wire.OServiceUserInfoExternalIPStr))
				return
			}

			ip, ok := block.Bytes(wire.OServiceUserInfoExternalIP)
			require.True(t, ok)
			assert.Equal(t, tt.wantIP, ip)

			str, ok := block.String(wire.OServiceUserInfoExternalIPStr)
			require.True(t, ok)
			assert.Equal(t, tt.wantStr, str)
		})
	}
}

func TestSendUserInfoUpdate(t *testing.T) {
	t.Run("the update reaches the given connection only", func(t *testing.T) {
		instance := newTestInstance("me")
		instance.Session().AddInstance()

		var got wire.SNACMessage
		relayer := newMockMessageRelayer(t)
		relayer.EXPECT().
			RelayToSelf(mock.Anything, instance, mock.Anything).
			Run(func(_ context.Context, _ *state.SessionInstance, msg wire.SNACMessage) {
				got = msg
			}).
			Once()

		sendUserInfoUpdate(context.Background(), relayer, instance)

		assert.Equal(t, wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceUserInfoUpdate,
			RequestID: wire.ReqIDFromServer,
		}, got.Frame)

		// The web API bridge reads this body by type, so the block travels wrapped.
		body, ok := got.Body.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
		require.True(t, ok)
		require.Len(t, body.UserInfo, 1)
		assert.Equal(t, "me", body.UserInfo[0].ScreenName)
		// A push never carries the multi-instance fields, whatever the client asked
		// for on a query.
		assert.False(t, body.UserInfo[0].HasTag(wire.OServiceUserInfoPrimaryInstance))
	})

	t.Run("the update reaches every connection of the account", func(t *testing.T) {
		instance := newTestInstance("me", sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable))
		second := instance.Session().AddInstance()

		got := map[*state.SessionInstance]wire.SNACMessage{}
		relayer := newMockMessageRelayer(t)
		for _, cur := range []*state.SessionInstance{instance, second} {
			target := cur
			relayer.EXPECT().
				RelayToSelf(mock.Anything, target, mock.Anything).
				Run(func(_ context.Context, _ *state.SessionInstance, msg wire.SNACMessage) {
					got[target] = msg
				}).
				Once()
		}

		sendUserInfoUpdateToAll(context.Background(), relayer, instance)

		require.Len(t, got, 2)
		// Each connection is told its own status bits, not the account's: the
		// account-wide block would report the away connection as available.
		for target, msg := range got {
			body, ok := msg.Body.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
			require.True(t, ok)
			require.Len(t, body.UserInfo, 1)
			status, ok := body.UserInfo[0].Uint32BE(wire.OServiceUserInfoStatus)
			require.True(t, ok)
			assert.Equal(t, target.UserStatusBitmask(), status)
		}
	})
}

// A status message belongs to the account, so every connection hears about it. A
// status bitmask belongs to one connection, so only that connection does.
func TestOServiceService_SetUserInfoFields_MultiInstance(t *testing.T) {
	tests := []struct {
		name   string
		inBody wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields
		// wantOtherNotified reports whether the second connection is told.
		wantOtherNotified bool
	}{
		{
			name: "a status message reaches every connection",
			inBody: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, newTestStatusBARTID(t, "on a call")),
					},
				},
			},
			wantOtherNotified: true,
		},
		{
			name: "a status bitmask reaches the calling connection only",
			inBody: wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.OServiceUserInfoStatus, wire.OServiceUserStatusBusy),
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newTestInstance("me", sessOptSignonComplete)
			other := sender.Session().AddInstance()

			messageRelayer := newMockMessageRelayer(t)
			// No expectation for the second connection unless the case calls for
			// one: an unexpected relay fails the test.
			messageRelayer.EXPECT().RelayToSelf(mock.Anything, sender, mock.Anything).Once()
			if tt.wantOtherNotified {
				messageRelayer.EXPECT().RelayToSelf(mock.Anything, other, mock.Anything).Once()
			}

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			buddyBroadcaster.EXPECT().
				BroadcastBuddyArrived(mock.Anything, mock.Anything, mock.Anything).
				Return(nil).
				Once()

			svc := OServiceService{
				cfg:              config.Config{},
				logger:           slog.Default(),
				buddyBroadcaster: buddyBroadcaster,
				messageRelayer:   messageRelayer,
			}

			assert.NoError(t, svc.SetUserInfoFields(context.TODO(), sender, wire.SNACFrame{RequestID: 1234}, tt.inBody))
		})
	}
}
