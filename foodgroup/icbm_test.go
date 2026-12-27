package foodgroup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

func TestICBMService_ChannelMsgToHost(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user sending the message
		instance *state.SessionInstance
		// inputSNAC is the SNAC frame sent from the server to the recipient
		// client
		inputSNAC wire.SNACMessage
		// expectOutput is the expected return SNAC value.
		expectOutput *wire.SNACMessage
		// wantErr is the expected error (nil for success)
		wantErr error
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectForwardICQAuthEvents indicates whether ChannelMsgToHost should
		// delegate ICQ channel-4 auth events to forwardICQAuthEvents.
		expectForwardICQAuthEvents bool
		// expectForwardRecipient is the expected recipient passed to
		// forwardICQAuthEvents when expectForwardICQAuthEvents is true.
		expectForwardRecipient state.IdentScreenName
		// expectForwardAuthMsg is the expected auth message passed to
		// forwardICQAuthEvents when expectForwardICQAuthEvents is true.
		expectForwardAuthMsg wire.ICBMCh4Message
		// timeNow returns the current time
		timeNow func() time.Time
	}{
		{
			name:     "transmit message from sender to recipient, ack message back to sender",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10), sessOptWantTypingEvents),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
											{
												Tag:   wire.ICBMTLVWantEvents,
												Value: []byte{},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVRequestHostAck,
								Value: []byte{},
							},
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMHostAck,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x0C_ICBMHostAck{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
				},
			},
		},
		{
			name:     "transmit message from sender to recipient, don't ack message back to sender",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10), sessOptWantTypingEvents),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
											{
												Tag:   wire.ICBMTLVWantEvents,
												Value: []byte{},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "transmit message from sender to recipient, don't ack message back to sender, don't want typing events",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "strip store directive from message relayed to online recipient",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			// Only the server stamps a send time, and only on a replay out of the
			// offline store. Forwarding the sender's would let them pass a live
			// message off as a stored one and date it at will.
			name:     "strip sender-supplied send time from message relayed to online recipient",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User: state.NewIdentScreenName("recipient-screen-name"),
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(time.Unix(1700000000, 0).Unix())),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "don't transmit message from sender to recipient because sender has blocked recipient",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      true,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVRequestHostAck,
								Value: []byte{},
							},
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeInLocalPermitDeny,
				},
			},
		},
		{
			name:     "don't transmit message from sender to recipient because recipient has blocked sender",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     true,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVRequestHostAck,
								Value: []byte{},
							},
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
		{
			name:     "don't transmit message from sender to recipient because recipient doesn't exist",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVRequestHostAck,
								Value: []byte{},
							},
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
		{
			name:     "don't store offline message for channel with no offline representation",
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("11111111"),
							them: state.NewIdentScreenName("22222222"),
							result: state.Relationship{
								User: state.NewIdentScreenName("22222222"),
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("22222222"),
							result:     nil,
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelRendezvous,
					ScreenName: "22222222",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
		{
			name:     "send offline message to ICQ recipient",
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "22222222",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectOutput: nil,
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("11111111"),
							them: state.NewIdentScreenName("22222222"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("22222222"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("22222222"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "22222222",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("22222222"),
								Sender:    state.NewIdentScreenName("11111111"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("22222222"),
							results:    []wire.FeedbagItem{},
						},
					},
				},
			},
		},
		{
			name:     "send offline message to recipient with accept offline IM flag set",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMHostAck,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x0C_ICBMHostAck{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
				},
			},
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "recipient-screen-name",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("recipient-screen-name"),
								Sender:    state.NewIdentScreenName("sender-screen-name"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
							countOut: 1,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "reject offline message when recipient has opted out of offline messages",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 1}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "send offline message when offline IM preference is not valid",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMHostAck,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x0C_ICBMHostAck{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
				},
			},
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "recipient-screen-name",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("recipient-screen-name"),
								Sender:    state.NewIdentScreenName("sender-screen-name"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
							countOut: 1,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 7}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "send rendezvous request for file transfer, expect IP TLV override",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10),
				sessRemoteAddr(netip.AddrPortFrom(netip.MustParseAddr("129.168.0.1"), 0))),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelRendezvous,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
												Type:       wire.ICBMRdvMessagePropose,
												Capability: wire.CapFileTransfer,
												TLVRestBlock: wire.TLVRestBlock{
													TLVList: wire.TLVList{
														wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4000)),
														wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, net.ParseIP("129.168.0.1").To4()),
														wire.NewTLVBE(wire.ICBMRdvTLVTagsVerifiedIP, net.ParseIP("129.168.0.1").To4()),
													},
												},
											}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelRendezvous,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
								Type:       wire.ICBMRdvMessagePropose,
								Capability: wire.CapFileTransfer,
								TLVRestBlock: wire.TLVRestBlock{
									TLVList: wire.TLVList{
										wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4000)),
										wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, net.ParseIP("127.0.0.1").To4()),
									},
								},
							}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name: "send rendezvous rejection for file transfer, expect no IP TLV override",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10),
				sessRemoteAddr(netip.AddrPortFrom(netip.MustParseAddr("129.168.0.1"), 0))),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelRendezvous,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
												Type:       wire.ICBMRdvMessageCancel,
												Capability: wire.CapFileTransfer,
											}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelRendezvous,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
								Type:       wire.ICBMRdvMessageCancel,
								Capability: wire.CapFileTransfer,
							}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "send rendezvous request for file transfer without IP in session, expect no IP TLV override",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelRendezvous,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
												Type:       wire.ICBMRdvMessagePropose,
												Capability: wire.CapFileTransfer,
												TLVRestBlock: wire.TLVRestBlock{
													TLVList: wire.TLVList{
														wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4000)),
														wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, net.ParseIP("127.0.0.1").To4()),
													},
												},
											}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelRendezvous,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
								Type:       wire.ICBMRdvMessagePropose,
								Capability: wire.CapFileTransfer,
								TLVRestBlock: wire.TLVRestBlock{
									TLVList: wire.TLVList{
										wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4000)),
										wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, net.ParseIP("127.0.0.1").To4()),
									},
								},
							}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "relay Xtraz XStatus message",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelRendezvous,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
												Type:       wire.ICBMRdvMessagePropose,
												Capability: wire.CapXtrazScript,
												TLVRestBlock: wire.TLVRestBlock{
													TLVList: wire.TLVList{
														wire.NewTLVBE(0x2711, []byte("xtraz-xml-payload")),
													},
												},
											}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelRendezvous,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVData, wire.ICBMCh2Fragment{
								Type:       wire.ICBMRdvMessagePropose,
								Capability: wire.CapXtrazScript,
								TLVRestBlock: wire.TLVRestBlock{
									TLVList: wire.TLVList{
										wire.NewTLVBE(0x2711, []byte("xtraz-xml-payload")),
									},
								},
							}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "transmit message to recipient with all sessions inactive - use RelayToScreenName",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptAllInactive).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "transmit message to recipient with some active sessions - use RelayToScreenNameActiveOnly",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptSomeActive, sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "transmit message to recipient with closed session - use RelayToScreenName",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptClosed).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "transmit message to recipient with mixed session states - use RelayToScreenNameActiveOnly",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptWarning(20), sessOptMixedStates, sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptWarning(10)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{
												Tag:   wire.ICBMTLVData,
												Value: []byte{1, 2, 3, 4},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{
								Tag:   wire.ICBMTLVData,
								Value: []byte{1, 2, 3, 4},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "send offline message when inbox is full, return ICBM error with subcode",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ErrorTLVErrorSubcode, wire.ICBMSubErrOfflineIMExceedMax),
						},
					},
				},
			},
			wantErr: nil,
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "recipient-screen-name",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("recipient-screen-name"),
								Sender:    state.NewIdentScreenName("sender-screen-name"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
							err: state.ErrOfflineInboxFull,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "send offline message when SaveMessage returns generic error",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      assert.AnError,
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "recipient-screen-name",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("recipient-screen-name"),
								Sender:    state.NewIdentScreenName("sender-screen-name"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
							err: assert.AnError,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "send offline message when SaveMessage returns ErrNoUser, return ICBM error",
			instance: newTestInstance("sender-screen-name", sessOptWarning(10)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
							wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
			wantErr: nil,
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{},
				},
				offlineMessageManagerParams: offlineMessageManagerParams{
					saveMessageParams: saveMessageParams{
						{
							offlineMessageIn: state.OfflineMessage{
								Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
									ChannelID:  wire.ICBMChannelIM,
									ScreenName: "recipient-screen-name",
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVRequestHostAck, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3, 4}),
										},
									},
								},
								Recipient: state.NewIdentScreenName("recipient-screen-name"),
								Sender:    state.NewIdentScreenName("sender-screen-name"),
								Sent:      time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC),
							},
							err: state.ErrNoUser,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
											{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "ICQ channel feedbag ch4: auth_ok",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("200002"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("200002"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							result:     newTestInstance("200002", sessOptFeedbagEnabled, sessOptSignonComplete).Session(),
						},
					},
				},
			},
			expectForwardICQAuthEvents: true,
			expectForwardRecipient:     state.NewIdentScreenName("200002"),
			expectForwardAuthMsg: wire.ICBMCh4Message{
				UIN:         100001,
				MessageType: wire.ICBMMsgTypeAuthOK,
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "200002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthOK,
							}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      nil,
		},
		{
			name:     "ICQ channel non-feedbag ch4: auth_ok",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("200002"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("200002"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							result:     newTestInstance("200002", sessOptSignonComplete).Session(),
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: state.NewIdentScreenName("100001"), buddy: state.NewIdentScreenName("200002")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelICQ,
									TLVUserInfo: newTestInstance("100001", sessOptUIN(100001)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
												UIN:         100001,
												MessageType: wire.ICBMMsgTypeAuthOK,
											}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "200002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthOK,
							}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      nil,
		},
		{
			name:     "ICQ channel feedbag ch4: auth_deny",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("200002"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("200002"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							result:     newTestInstance("200002", sessOptFeedbagEnabled, sessOptSignonComplete).Session(),
						},
					},
				},
			},
			expectForwardICQAuthEvents: true,
			expectForwardRecipient:     state.NewIdentScreenName("200002"),
			expectForwardAuthMsg: wire.ICBMCh4Message{
				UIN:         100001,
				MessageType: wire.ICBMMsgTypeAuthDeny,
				Message:     "no thanks",
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "200002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthDeny,
								Message:     "no thanks",
							}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      nil,
		},
		{
			name:     "ICQ channel feedbag ch4: added",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("200002"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("200002"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							result:     newTestInstance("200002", sessOptFeedbagEnabled, sessOptSignonComplete).Session(),
						},
					},
				},
			},
			expectForwardICQAuthEvents: true,
			expectForwardRecipient:     state.NewIdentScreenName("200002"),
			expectForwardAuthMsg: wire.ICBMCh4Message{
				UIN:         100001,
				MessageType: wire.ICBMMsgTypeAdded,
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "200002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAdded,
							}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      nil,
		},
		{
			name:     "ICQ channel feedbag ch4: auth_req",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("200002"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("200002"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("200002"),
							result:     newTestInstance("200002", sessOptFeedbagEnabled, sessOptSignonComplete).Session(),
						},
					},
				},
			},
			expectForwardICQAuthEvents: true,
			expectForwardRecipient:     state.NewIdentScreenName("200002"),
			expectForwardAuthMsg: wire.ICBMCh4Message{
				UIN:         100001,
				MessageType: wire.ICBMMsgTypeAuthReq,
				Message:     "hi",
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "200002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message:     "hi",
							}),
						},
					},
				},
			},
			expectOutput: nil,
			wantErr:      nil,
		},
		{
			name:     "unicode sender to legacy ICQ recipient, only the message text TLV is transcoded",
			instance: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("sender-screen-name"),
							them:   state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{User: state.NewIdentScreenName("recipient-screen-name")},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptSignonComplete, sessOptUIN(100003)).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentList(t, "\xef\xf0\xe8\xe2\xe5\xf2")), // "привет" in Windows-1251
											wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
							wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "unicode sender to legacy AIM recipient, message is delivered as sent",
			instance: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("sender-screen-name"),
							them:   state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{User: state.NewIdentScreenName("recipient-screen-name")},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptSignonComplete).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
											wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
							wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "unicode sender to legacy ICQ recipient, message text TLV that fails to transcode is delivered as sent",
			instance: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("sender-screen-name"),
							them:   state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{User: state.NewIdentScreenName("recipient-screen-name")},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptSignonComplete, sessOptUIN(100003)).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
									ChannelID:   wire.ICBMChannelIM,
									TLVUserInfo: newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)).Session().TLVUserInfo(),
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											{Tag: wire.ICBMTLVAOLIMData, Value: []byte{0x01, 0x01, 0x00}},
										},
									},
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelIM,
					ScreenName: "recipient-screen-name",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							{Tag: wire.ICBMTLVAOLIMData, Value: []byte{0x01, 0x01, 0x00}},
						},
					},
				},
			},
			expectOutput: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, item := range tc.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().
					Relationship(matchContext(), item.me, item.them).
					Return(item.result, item.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, item := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(item.screenName).
					Return(item.result)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, item := range tc.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().
					RelayToScreenName(mock.Anything, item.screenName, item.message)
			}
			for _, item := range tc.mockParams.relayToScreenNameActiveOnlyParams {
				messageRelayer.EXPECT().
					RelayToScreenNameActiveOnly(mock.Anything, item.screenName, item.message)
			}
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tc.mockParams.saveMessageParams {
				offlineMessageManager.EXPECT().
					SaveMessage(matchContext(), params.offlineMessageIn).
					Return(params.countOut, params.err)
			}
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tc.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, params.err)
			}
			for _, params := range tc.mockParams.feedbagUpsertParams {
				feedbagManager.EXPECT().
					FeedbagUpsert(matchContext(), params.screenName, params.items).
					Return(nil)
			}
			buddyBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tc.mockParams.broadcastBuddyArrivedParams {
				buddyBroadcaster.EXPECT().
					BroadcastBuddyArrived(matchContext(), state.NewIdentScreenName(params.screenName.String()), mock.Anything).
					Return(params.err)
			}
			for _, params := range tc.mockParams.broadcastVisibilityParams {
				buddyBroadcaster.EXPECT().
					BroadcastVisibility(mock.Anything, matchSession(params.from), params.filter, params.doSendDepartures).
					Return(params.err)
			}
			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tc.mockParams.recordPreAuthParams {
				contactPreAuth.EXPECT().
					RecordPreAuth(matchContext(), params.owner, params.buddy).
					Return(params.err)
			}

			svc := ICBMService{
				relationshipFetcher:  relationshipFetcher,
				messageRelayer:       messageRelayer,
				offlineMessageSaver:  offlineMessageManager,
				sessionRetriever:     sessionRetriever,
				timeNow:              tc.timeNow,
				convoTracker:         newConvoTracker(),
				feedbagManager:       feedbagManager,
				contactPreAuthorizer: contactPreAuth,
				buddyBroadcaster:     buddyBroadcaster,
				legacyCharset:        charmap.Windows1251,
				logger:               discardLogger,
			}
			var forwardCalled bool
			svc.forwardICQAuthEvents = func(ctx context.Context, sender state.IdentScreenName, recipient state.IdentScreenName, authMsg wire.ICBMCh4Message) error {
				forwardCalled = true
				assert.Equal(t, tc.instance.IdentScreenName(), sender)
				assert.Equal(t, tc.expectForwardRecipient, recipient)
				assert.Equal(t, tc.expectForwardAuthMsg, authMsg)
				return nil
			}

			outputSNAC, err := svc.ChannelMsgToHost(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x04_0x06_ICBMChannelMsgToHost))
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.expectOutput, outputSNAC)
			assert.Equal(t, tc.expectForwardICQAuthEvents, forwardCalled)
		})
	}
}

func mustICBMFragmentList(t *testing.T, text string) []wire.ICBMCh1Fragment {
	t.Helper()
	frags, err := wire.ICBMFragmentListASCII(text)
	assert.NoError(t, err)
	return frags
}

func mustICBMFragmentListUnicode(t *testing.T, text string) []wire.ICBMCh1Fragment {
	t.Helper()
	frags, err := wire.ICBMFragmentListUnicode(text)
	assert.NoError(t, err)
	return frags
}

// TestTranscodeMessage covers transcodeMessage, which is invoked from
// ChannelMsgToHost (icbm.go) to recode ICBM channel 1/MIME message text
// between UTF-8 (sent as UCS-2BE, wire.ICBMMessageEncodingUnicode) and
// Windows-1251 (sent mislabeled as ASCII/Latin-1, per ICQ convention) when
// the sender and recipient disagree on wire.CapUTF8Messages support.
func TestTranscodeMessage(t *testing.T) {
	senderUnicode := newTestInstance("sender-screen-name", sessOptCaps(wire.CapUTF8Messages)).Session()
	senderLegacy := newTestInstance("sender-screen-name", sessOptCaps()).Session()
	recipUnicode := newTestInstance("recip-screen-name", sessOptCaps(wire.CapUTF8Messages)).Session()
	recipLegacy := newTestInstance("recip-screen-name", sessOptCaps()).Session()

	mustMarshalBE := func(t *testing.T, v any) []byte {
		t.Helper()
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(v, buf))
		return buf.Bytes()
	}

	// msgTLV builds an ICBMTLVAOLIMData TLV containing a single message text
	// fragment (ID 1) tagged with the given charset, carrying the raw bytes
	// as-is (no charset-specific encoding applied).
	msgTLV := func(charset uint16, text []byte) wire.TLV {
		frags := []wire.ICBMCh1Fragment{
			{
				ID:      1,
				Version: 1,
				Payload: mustMarshalBE(t, wire.ICBMCh1Message{
					Charset:  charset,
					Language: 0,
					Text:     text,
				}),
			},
		}
		return wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)
	}

	toCharset := func(t *testing.T, enc encoding.Encoding, s string) []byte {
		t.Helper()
		b, err := enc.NewEncoder().Bytes([]byte(s))
		assert.NoError(t, err)
		return b
	}

	toWindows1251 := func(t *testing.T, s string) []byte {
		t.Helper()
		return toCharset(t, charmap.Windows1251, s)
	}

	// unicodeTLV builds the TLV a UTF8-capable client sends for a channel 1
	// message, mirroring wire.ICBMFragmentListUnicode.
	unicodeTLV := func(t *testing.T, s string) wire.TLV {
		t.Helper()
		frags, err := wire.ICBMFragmentListUnicode(s)
		assert.NoError(t, err)
		return wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)
	}

	// windows1251TLV builds the TLV transcodeMessage emits when it recodes
	// text down to Windows-1251, mirroring wire.ICBMFragmentList.
	windows1251TLV := func(t *testing.T, windows1251Bytes []byte) wire.TLV {
		t.Helper()
		frags, err := wire.ICBMFragmentListASCII(string(windows1251Bytes))
		assert.NoError(t, err)
		return wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)
	}

	noMsgFragmentTLV := wire.NewTLVBE(wire.ICBMTLVAOLIMData, []wire.ICBMCh1Fragment{
		{ID: 5, Version: 1, Payload: []byte{1, 1, 2}}, // 5 = capabilities, no message text fragment
	})

	tests := []struct {
		name        string
		charset     encoding.Encoding
		sender      *state.Session
		recip       *state.Session
		tlv         wire.TLV
		expectTLV   wire.TLV
		wantErr     bool
		wantErrText string
	}{
		{
			name:      "both sender and recipient speak unicode, tlv passed through unchanged",
			sender:    senderUnicode,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello")),
			expectTLV: msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello")),
		},
		{
			name:      "neither sender nor recipient speaks unicode, tlv passed through unchanged",
			sender:    senderLegacy,
			recip:     recipLegacy,
			tlv:       msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello")),
			expectTLV: msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello")),
		},
		{
			name:        "no message text fragment present",
			sender:      senderUnicode,
			recip:       recipLegacy,
			tlv:         noMsgFragmentTLV,
			wantErr:     true,
			wantErrText: "unable to find ICBM fragment #1",
		},
		{
			name:      "ASCII charset with pure ASCII text, tlv passed through unchanged",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello world")),
			expectTLV: msgTLV(wire.ICBMMessageEncodingASCII, []byte("hello world")),
		},
		{
			name:      "Latin1 charset smuggling Windows-1251 text, recipient does not speak unicode, tlv passed through unchanged",
			sender:    senderUnicode,
			recip:     recipLegacy,
			tlv:       msgTLV(wire.ICBMMessageEncodingLatin1, toWindows1251(t, "привет")),
			expectTLV: msgTLV(wire.ICBMMessageEncodingLatin1, toWindows1251(t, "привет")),
		},
		{
			name:      "Latin1 charset smuggling Windows-1251 text, recipient speaks unicode, decodes to a unicode fragment",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingLatin1, toWindows1251(t, "привет")),
			expectTLV: unicodeTLV(t, "привет"),
		},
		{
			name:      "ASCII charset carrying UTF-8 text (mICQ/climm), recipient speaks unicode, kept as UTF-8",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingASCII, []byte("пишу для проверки")),
			expectTLV: unicodeTLV(t, "пишу для проверки"),
		},
		{
			name:      "Latin1 charset carrying UTF-8 text, recipient speaks unicode, kept as UTF-8",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingLatin1, []byte("привет café")),
			expectTLV: unicodeTLV(t, "привет café"),
		},
		{
			name:      "Unicode charset, recipient speaks unicode, tlv passed through unchanged",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       unicodeTLV(t, "hello"),
			expectTLV: unicodeTLV(t, "hello"),
		},
		{
			name:      "Unicode charset, recipient does not speak unicode, encodes to Windows-1251",
			sender:    senderUnicode,
			recip:     recipLegacy,
			tlv:       unicodeTLV(t, "привет"),
			expectTLV: windows1251TLV(t, toWindows1251(t, "привет")),
		},
		{
			name:      "Unicode charset, recipient does not speak unicode, encodes to configured KOI8-R",
			charset:   charmap.KOI8R,
			sender:    senderUnicode,
			recip:     recipLegacy,
			tlv:       unicodeTLV(t, "привет"),
			expectTLV: windows1251TLV(t, toCharset(t, charmap.KOI8R, "привет")),
		},
		{
			name:      "Latin1 charset smuggling KOI8-R text, recipient speaks unicode, decodes with configured KOI8-R",
			charset:   charmap.KOI8R,
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(wire.ICBMMessageEncodingLatin1, toCharset(t, charmap.KOI8R, "привет")),
			expectTLV: unicodeTLV(t, "привет"),
		},
		{
			name:      "Unicode charset text has no Windows-1251 representation, replaced with ?",
			sender:    senderUnicode,
			recip:     recipLegacy,
			tlv:       unicodeTLV(t, "中文"),
			expectTLV: windows1251TLV(t, []byte("??")),
		},
		{
			name:      "Unicode charset text partially representable in Windows-1251, only unsupported runes replaced",
			sender:    senderUnicode,
			recip:     recipLegacy,
			tlv:       unicodeTLV(t, "привет café"),
			expectTLV: windows1251TLV(t, append(toWindows1251(t, "привет "), []byte("caf?")...)),
		},
		{
			name:      "unrecognized charset is decoded from Windows-1251 to unicode unconditionally",
			sender:    senderLegacy,
			recip:     recipUnicode,
			tlv:       msgTLV(0xBEEF, toWindows1251(t, "привет")),
			expectTLV: unicodeTLV(t, "привет"),
		},
		{
			name:        "tlv value fails to unmarshal as ICBM fragments",
			sender:      senderUnicode,
			recip:       recipLegacy,
			tlv:         wire.TLV{Tag: wire.ICBMTLVAOLIMData, Value: []byte{0x01, 0x01, 0x00}},
			wantErr:     true,
			wantErrText: "unable to unmarshal ICBM message",
		},
		{
			name:   "message text fragment payload fails to unmarshal",
			sender: senderUnicode,
			recip:  recipLegacy,
			tlv: wire.NewTLVBE(wire.ICBMTLVAOLIMData, []wire.ICBMCh1Fragment{
				{ID: 1, Version: 1, Payload: []byte{0x00}},
			}),
			wantErr:     true,
			wantErrText: "unable to unmarshal ICBM message",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			charset := tt.charset
			if charset == nil {
				charset = charmap.Windows1251
			}
			got, err := transcodeICQMessage(charset, tt.recip.HasCap(wire.CapUTF8Messages), tt.tlv)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrText)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.expectTLV, got)
		})
	}
}

func TestICBMService_ClientEvent(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// senderScreenName is the screen name of the user sending the event
		senderScreenName state.DisplayScreenName
		// inputSNAC is the SNAC sent by the sender client
		inputSNAC wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectError indicates whether an error is expected
		expectError bool
	}{
		{
			name:             "transmit typing event (event=2) from sender to recipient",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMClientEvent,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
									Cookie:     12345678,
									ChannelID:  42,
									ScreenName: "sender-screen-name",
									Event:      2, // typing
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     12345678,
					ChannelID:  42,
					ScreenName: "recipient-screen-name",
					Event:      2, // typing
				},
			},
		},
		{
			name:             "transmit text typed event (event=1) from sender to recipient",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMClientEvent,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
									Cookie:     87654321,
									ChannelID:  1,
									ScreenName: "sender-screen-name",
									Event:      1, // text typed
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 5678,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     87654321,
					ChannelID:  1,
					ScreenName: "recipient-screen-name",
					Event:      1, // text typed
				},
			},
		},
		{
			name:             "transmit stopped typing event (event=0) from sender to recipient",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMClientEvent,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
									Cookie:     98765432,
									ChannelID:  5,
									ScreenName: "sender-screen-name",
									Event:      0, // stopped typing
								},
							},
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 9999,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     98765432,
					ChannelID:  5,
					ScreenName: "recipient-screen-name",
					Event:      0, // stopped typing
				},
			},
		},
		{
			name:             "don't transmit typing event because sender has blocked recipient",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      true,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     12345678,
					ChannelID:  42,
					ScreenName: "recipient-screen-name",
					Event:      2, // typing
				},
			},
		},
		{
			name:             "don't transmit typing event because recipient has blocked sender",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     true,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     12345678,
					ChannelID:  42,
					ScreenName: "recipient-screen-name",
					Event:      2, // typing
				},
			},
		},
		{
			name:             "return error when relationship fetcher fails",
			senderScreenName: "sender-screen-name",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("sender-screen-name"),
							them:   state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{},
							err:    errors.New("database connection failed"),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameActiveOnlyParams: relayToScreenNameActiveOnlyParams{},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
					Cookie:     12345678,
					ChannelID:  42,
					ScreenName: "recipient-screen-name",
					Event:      2, // typing
				},
			},
			expectError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, item := range tc.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().
					Relationship(matchContext(), item.me, item.them).
					Return(item.result, item.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, item := range tc.mockParams.relayToScreenNameActiveOnlyParams {
				messageRelayer.EXPECT().
					RelayToScreenNameActiveOnly(matchContext(), item.screenName, item.message)
			}

			senderSession := newTestInstance(tc.senderScreenName)
			svc := ICBMService{
				relationshipFetcher: relationshipFetcher,
				messageRelayer:      messageRelayer,
			}
			err := svc.ClientEvent(context.Background(), senderSession, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x04_0x14_ICBMClientEvent))

			if tc.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestICBMService_EvilRequest(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// senderScreenName is the session of the user sending the EvilRequest
		instance *state.SessionInstance
		// msgsReceived is the # of messages received from the warned user
		msgsReceived int
		// inputSNAC is the SNAC sent by the sender client
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC sent from the server to client
		expectOutput wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// waitForWarnMsg indicates whether to wait for session warn signal
		waitForWarnMsg bool
	}{
		{
			name:         "transmit anonymous warning from sender to recipient",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     1, // make it anonymous
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMEvilReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x09_ICBMEvilReply{
					EvilDeltaApplied: 30,
					UpdatedEvilValue: 30,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptCannedSignonTime).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceEvilNotification,
								},
								Body: wire.SNAC_0x01_0x10_OServiceEvilNotification{
									NewEvil: evilDeltaAnon,
								},
							},
						},
					},
				},
			},
			waitForWarnMsg: true,
		},
		{
			name:         "transmit non-anonymous warning from sender to recipient",
			instance:     newTestInstance("sender-screen-name", sessOptWarning(110)),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMEvilReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x09_ICBMEvilReply{
					EvilDeltaApplied: 100,
					UpdatedEvilValue: 100,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptCannedSignonTime).Session(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceEvilNotification,
								},
								Body: wire.SNAC_0x01_0x10_OServiceEvilNotification{
									NewEvil: evilDelta,
									Snitcher: &struct {
										wire.TLVUserInfo
									}{
										wire.TLVUserInfo{
											ScreenName:   "sender-screen-name",
											WarningLevel: 110,
										},
									},
								},
							},
						},
					},
				},
			},
			waitForWarnMsg: true,
		},
		{
			name:         "don't transmit non-anonymous warning from sender to recipient because sender has blocked recipient",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      true,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
			},
		},
		{
			name:         "don't transmit non-anonymous warning from sender to recipient because recipient has blocked sender",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     true,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
			},
		},
		{
			name:         "can't warn bots",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeRequestDenied,
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     newTestInstance("recipient-screen-name", sessOptBot).Session(),
						},
					},
				},
			},
		},
		{
			name:         "don't let users warn themselves",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "sender-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotSupportedByHost,
				},
			},
		},
		{
			name:         "don't transmit non-anonymous warning from sender to recipient because recipient is offline",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     0, // make it identified
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
		{
			name:         "don't transmit anonymous warning from sender to recipient because recipient is offline",
			instance:     newTestInstance("sender-screen-name"),
			msgsReceived: 1,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("sender-screen-name"),
							them: state.NewIdentScreenName("recipient-screen-name"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("recipient-screen-name"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnTheirList: false,
								IsOnYourList:  false,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("recipient-screen-name"),
							result:     nil,
						},
					},
				},
			},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x04_0x08_ICBMEvilRequest{
					SendAs:     1, // make it anonymous
					ScreenName: "recipient-screen-name",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, item := range tc.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().
					Relationship(matchContext(), item.me, item.them).
					Return(item.result, item.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, item := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(item.screenName).
					Return(item.result)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, item := range tc.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().
					RelayToScreenName(mock.Anything, item.screenName, item.message)
			}
			for _, item := range tc.mockParams.relayToScreenNameActiveOnlyParams {
				messageRelayer.EXPECT().
					RelayToScreenNameActiveOnly(mock.Anything, item.screenName, item.message)
			}
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tc.mockParams.saveMessageParams {
				offlineMessageManager.EXPECT().
					SaveMessage(matchContext(), params.offlineMessageIn).
					Return(params.countOut, params.err)
			}

			svc := ICBMService{
				relationshipFetcher: relationshipFetcher,
				messageRelayer:      messageRelayer,
				offlineMessageSaver: offlineMessageManager,
				sessionRetriever:    sessionRetriever,
				convoTracker:        newConvoTracker(),
				snacRateLimits:      wire.DefaultSNACRateLimits(),
			}

			for i := 0; i < tc.msgsReceived; i++ {
				svc.convoTracker.trackConvo(time.Now(),
					state.NewIdentScreenName(tc.inputSNAC.Body.(wire.SNAC_0x04_0x08_ICBMEvilRequest).ScreenName),
					tc.instance.IdentScreenName())
			}

			var wg sync.WaitGroup
			if tc.waitForWarnMsg {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for _, sess := range tc.mockParams.retrieveSessionParams {
						<-sess.result.WarningCh()
					}
				}()
			}
			outputSNAC, err := svc.EvilRequest(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x04_0x08_ICBMEvilRequest))
			assert.NoError(t, err)
			assert.Equal(t, tc.expectOutput, outputSNAC)

			wg.Wait()
		})
	}
}

func TestICBMService_ParameterQuery(t *testing.T) {
	svc := NewICBMService(nil, nil, nil, nil, nil, nil, nil, nil, nil, wire.DefaultSNACRateLimits(), charmap.Windows1251, slog.Default())

	have := svc.ParameterQuery(context.TODO(), wire.SNACFrame{RequestID: 1234})
	want := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMParameterReply,
			RequestID: 1234,
		},
		Body: wire.SNAC_0x04_0x05_ICBMParameterReply{
			MaxSlots:             100,
			ICBMFlags:            3,
			MaxIncomingICBMLen:   512,
			MaxSourceEvil:        999,
			MaxDestinationEvil:   999,
			MinInterICBMInterval: 0,
		},
	}

	assert.Equal(t, want, have)
}

func TestICBMService_ClientErr(t *testing.T) {
	sender := newTestInstance("theScreenName")
	recipient := state.NewIdentScreenName("recipientScreenName")

	// clientErr builds the SNAC sent by the client.
	clientErr := func(errInfo []byte) wire.SNAC_0x04_0x0B_ICBMClientErr {
		return wire.SNAC_0x04_0x0B_ICBMClientErr{
			Cookie:     1234,
			ChannelID:  wire.ICBMChannelMIME,
			ScreenName: "recipientScreenName",
			Code:       10,
			ErrInfo:    errInfo,
		}
	}
	// relayed builds the SNAC relayed to the recipient.
	relayed := func(errInfo []byte) relayToScreenNameParams {
		return relayToScreenNameParams{
			{
				screenName: recipient,
				message: wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.ICBM,
						SubGroup:  wire.ICBMClientErr,
						RequestID: wire.ReqIDFromServer,
					},
					Body: wire.SNAC_0x04_0x0B_ICBMClientErr{
						Cookie:     1234,
						ChannelID:  wire.ICBMChannelMIME,
						ScreenName: sender.DisplayScreenName().String(),
						Code:       10,
						ErrInfo:    errInfo,
					},
				},
			},
		}
	}

	tests := []struct {
		// name is the unit test name
		name string
		// inBody is the SNAC body sent by the client
		inBody wire.SNAC_0x04_0x0B_ICBMClientErr
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:   "relay client error to recipient",
			inBody: clientErr([]byte{1, 2, 3, 4}),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayed([]byte{1, 2, 3, 4}),
				},
			},
		},
		{
			name:   "ErrInfo at the length limit is relayed",
			inBody: clientErr(make([]byte, maxClientErrInfoLen)),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayed(make([]byte, maxClientErrInfoLen)),
				},
			},
		},
		{
			name:   "ErrInfo over the length limit is dropped",
			inBody: clientErr(make([]byte, maxClientErrInfoLen+1)),
		},
		{
			name:   "recipient blocks sender, client error is dropped",
			inBody: clientErr([]byte{1, 2, 3, 4}),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient, result: state.Relationship{BlocksYou: true}},
					},
				},
			},
		},
		{
			name:   "sender blocks recipient, client error is dropped",
			inBody: clientErr([]byte{1, 2, 3, 4}),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient, result: state.Relationship{YouBlock: true}},
					},
				},
			},
		},
		{
			name:   "relationship lookup fails",
			inBody: clientErr([]byte{1, 2, 3, 4}),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient, err: assert.AnError},
					},
				},
			},
			wantErr: assert.AnError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, params := range tt.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().
					Relationship(matchContext(), params.me, params.them).
					Return(params.result, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}

			svc := NewICBMService(nil, messageRelayer, nil, relationshipFetcher, nil, nil, nil, nil, nil, wire.DefaultSNACRateLimits(), charmap.Windows1251, slog.Default())

			err := svc.ClientErr(context.Background(), sender, wire.SNACFrame{RequestID: 1234}, tt.inBody)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestICBMService_ClientErr_rendezvousBroker(t *testing.T) {
	tests := []struct {
		name string
		// channel is the ICBM channel of the client error
		channel uint16
		// relationship is the relationship between the two users
		relationship state.Relationship
		// wantRefusal is true when the rendezvous broker is told of the refusal
		wantRefusal bool
		// wantRelay is true when the client error is relayed
		wantRelay bool
	}{
		{name: "rendezvous", channel: wire.ICBMChannelRendezvous, wantRefusal: true, wantRelay: true},
		{name: "other channel", channel: wire.ICBMChannelMIME, wantRelay: true},
		{name: "rendezvous, offerer blocks recipient", channel: wire.ICBMChannelRendezvous, relationship: state.Relationship{BlocksYou: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			relationshipFetcher := newMockRelationshipFetcher(t)
			relationshipFetcher.EXPECT().
				Relationship(matchContext(), state.NewIdentScreenName("recipient"), state.NewIdentScreenName("offerer")).
				Return(tt.relationship, nil)
			messageRelayer := newMockMessageRelayer(t)
			if tt.wantRelay {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, mock.Anything, mock.Anything)
			}
			rendezvousBroker := newMockRendezvousBroker(t)
			if tt.wantRefusal {
				rendezvousBroker.EXPECT().RefuseRendezvous(uint64(1234))
			}
			svc := NewICBMService(nil, messageRelayer, nil, relationshipFetcher, nil, nil, nil, nil, nil, wire.DefaultSNACRateLimits(), charmap.Windows1251, slog.Default())
			svc.SetRendezvousBroker(rendezvousBroker)

			err := svc.ClientErr(context.Background(), newTestInstance("recipient"), wire.SNACFrame{}, wire.SNAC_0x04_0x0B_ICBMClientErr{
				Cookie:     1234,
				ChannelID:  tt.channel,
				ScreenName: "offerer",
				Code:       3,
				ErrInfo:    []byte{0, 2, 0, 1},
			})
			assert.NoError(t, err)
		})
	}
}

func TestICBMService_OfflineRetrieve(t *testing.T) {
	sent := time.Unix(1700000000, 0).UTC()

	// storedIM builds the offline message stored for "recipient" from "sender".
	storedIM := func(tlvs ...wire.TLV) []state.OfflineMessage {
		return []state.OfflineMessage{
			{
				Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					Cookie:       1234,
					ChannelID:    wire.ICBMChannelIM,
					TLVRestBlock: wire.TLVRestBlock{TLVList: tlvs},
				},
				Recipient: state.NewIdentScreenName("recipient"),
				Sender:    state.NewIdentScreenName("sender"),
				Sent:      sent,
			},
		}
	}

	// relayedIM builds the message relayed to "recipient" on retrieval.
	relayedIM := func(tlvs ...wire.TLV) relayToSelfParams {
		msg := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
			Cookie:       1234,
			ChannelID:    wire.ICBMChannelIM,
			TLVUserInfo:  wire.TLVUserInfo{ScreenName: "sender"},
			TLVRestBlock: wire.TLVRestBlock{},
		}
		msg.AppendList(tlvs)
		msg.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(sent.Unix())))
		return relayToSelfParams{
			{
				screenName: state.NewIdentScreenName("recipient"),
				message: wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.ICBM,
						SubGroup:  wire.ICBMChannelMsgToClient,
						RequestID: wire.ReqIDFromServer,
					},
					Body: msg,
				},
			},
		}
	}

	successReply := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMOfflineRetrieveReply,
			RequestID: 42,
		},
		Body: wire.SNAC_0x04_0x17_ICBMOfflineRetrieveReply{},
	}

	cyrillicCP1251 := "\xef\xf0\xe8\xe2\xe5\xf2" // "привет" in Windows-1251
	malformedIMData := wire.TLV{Tag: wire.ICBMTLVAOLIMData, Value: []byte{0x01, 0x01, 0x00}}

	cases := []struct {
		// name is the unit test name
		name string
		// senderInstance is the session of the user retrieving messages
		senderInstance *state.SessionInstance
		// inputSNAC is the input frame (RequestID checked on reply)
		inputSNAC wire.SNACMessage
		// expectOutput is the expected return SNAC value.
		expectOutput wire.SNACMessage
		// wantErr is the expected error (nil for success)
		wantErr error
		// mockParams is the list of params sent to mocks that satisfy this method's dependencies
		mockParams mockParams
	}{
		{
			name:           "relays stored messages and replies",
			senderInstance: newTestInstance("recipient"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 42},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMOfflineRetrieveReply,
					RequestID: 42,
				},
				Body: wire.SNAC_0x04_0x17_ICBMOfflineRetrieveReply{},
			},
			wantErr: nil,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							messagesOut: []state.OfflineMessage{
								{
									// The stored SNAC carries a send time the sender
									// supplied. TLVList lookups return the first
									// match, so it has to be dropped rather than
									// shadow the Sent stamp appended on replay.
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										Cookie:    1234,
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{TLVList: []wire.TLV{
											wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(1)),
											wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3}),
										}},
									},
									Recipient: state.NewIdentScreenName("recipient"),
									Sender:    state.NewIdentScreenName("sender"),
									Sent:      time.Unix(1700000000, 0).UTC(),
								},
							},
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							err:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("recipient"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: func() wire.SNAC_0x04_0x07_ICBMChannelMsgToClient {
									msg := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
										Cookie:    1234,
										ChannelID: wire.ICBMChannelIM,
										TLVUserInfo: wire.TLVUserInfo{
											ScreenName: "sender",
										},
										TLVRestBlock: wire.TLVRestBlock{},
									}
									msg.Append(wire.NewTLVBE(wire.ICBMTLVData, []byte{1, 2, 3}))
									msg.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(time.Unix(1700000000, 0).UTC().Unix())))
									return msg
								}(),
							},
						},
					},
				},
			},
		},
		{
			name:           "no stored messages returns reply without relays or deletes",
			senderInstance: newTestInstance("recipient"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 55},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMOfflineRetrieveReply,
					RequestID: 55,
				},
				Body: wire.SNAC_0x04_0x17_ICBMOfflineRetrieveReply{},
			},
			wantErr: nil,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn:     state.NewIdentScreenName("recipient"),
							messagesOut: []state.OfflineMessage{},
							err:         nil,
						},
					},
					deleteMessagesParams: deleteMessagesParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{},
				},
			},
		},
		{
			name:           "delete messages error after relay",
			senderInstance: newTestInstance("recipient"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 99},
			},
			expectOutput: wire.SNACMessage{},
			wantErr:      assert.AnError,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							messagesOut: []state.OfflineMessage{
								{
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										Cookie:       4321,
										ChannelID:    wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{TLVList: []wire.TLV{wire.NewTLVBE(wire.ICBMTLVData, []byte{9, 8, 7})}},
									},
									Recipient: state.NewIdentScreenName("recipient"),
									Sender:    state.NewIdentScreenName("sender"),
									Sent:      time.Unix(1700001234, 0).UTC(),
								},
							},
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							err:     assert.AnError,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("recipient"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: func() wire.SNAC_0x04_0x07_ICBMChannelMsgToClient {
									msg := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
										Cookie:    4321,
										ChannelID: wire.ICBMChannelIM,
										TLVUserInfo: wire.TLVUserInfo{
											ScreenName: "sender",
										},
										TLVRestBlock: wire.TLVRestBlock{},
									}
									msg.Append(wire.NewTLVBE(wire.ICBMTLVData, []byte{9, 8, 7}))
									msg.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(time.Unix(1700001234, 0).UTC().Unix())))
									return msg
								}(),
							},
						},
					},
				},
			},
		},
		{
			name:           "unicode message to legacy ICQ recipient is transcoded to the legacy charset",
			senderInstance: newTestInstance("recipient", sessOptUIN(100003)),
			inputSNAC:      wire.SNACMessage{Frame: wire.SNACFrame{RequestID: 42}},
			expectOutput:   successReply,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							messagesOut: storedIM(
								wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
								wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
							),
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{recipIn: state.NewIdentScreenName("recipient")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayedIM(
						wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentList(t, cyrillicCP1251)),
						wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
					),
				},
			},
		},
		{
			name:           "unicode message to legacy AIM recipient is delivered as stored",
			senderInstance: newTestInstance("recipient"),
			inputSNAC:      wire.SNACMessage{Frame: wire.SNACFrame{RequestID: 42}},
			expectOutput:   successReply,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							messagesOut: storedIM(
								wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
								wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
							),
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{recipIn: state.NewIdentScreenName("recipient")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayedIM(
						wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
						wire.NewTLVBE(wire.ICBMTLVAutoResponse, []byte{}),
					),
				},
			},
		},
		{
			name:           "legacy charset message to unicode ICQ recipient is transcoded to unicode",
			senderInstance: newTestInstance("recipient", sessOptCaps(wire.CapUTF8Messages), sessOptUIN(100003)),
			inputSNAC:      wire.SNACMessage{Frame: wire.SNACFrame{RequestID: 42}},
			expectOutput:   successReply,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("recipient"),
							messagesOut: storedIM(
								wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentList(t, cyrillicCP1251)),
							),
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{recipIn: state.NewIdentScreenName("recipient")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayedIM(
						wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
					),
				},
			},
		},
		{
			name:           "message that fails to transcode is delivered as stored",
			senderInstance: newTestInstance("recipient", sessOptUIN(100003)),
			inputSNAC:      wire.SNACMessage{Frame: wire.SNACFrame{RequestID: 42}},
			expectOutput:   successReply,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn:     state.NewIdentScreenName("recipient"),
							messagesOut: storedIM(malformedIMData),
						},
					},
					deleteMessagesParams: deleteMessagesParams{
						{recipIn: state.NewIdentScreenName("recipient")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayedIM(malformedIMData),
				},
			},
		},
		{
			name:           "propagates retrieve error",
			senderInstance: newTestInstance("recipient"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{RequestID: 7},
			},
			expectOutput: wire.SNACMessage{},
			wantErr:      assert.AnError,
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn:     state.NewIdentScreenName("recipient"),
							messagesOut: nil,
							err:         assert.AnError,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tc.mockParams.retrieveMessagesParams {
				offlineMessageManager.EXPECT().
					RetrieveMessages(matchContext(), params.recipIn).
					Return(params.messagesOut, params.err)
			}
			for _, params := range tc.mockParams.deleteMessagesParams {
				offlineMessageManager.EXPECT().
					DeleteMessages(matchContext(), params.recipIn).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, item := range tc.mockParams.relayToSelfParams {
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, matchSession(item.screenName), item.message)
			}

			svc := ICBMService{
				messageRelayer:        messageRelayer,
				offlineMessageManager: offlineMessageManager,
				legacyCharset:         charmap.Windows1251,
				logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
			}

			out, err := svc.OfflineRetrieve(context.Background(), tc.senderInstance, tc.inputSNAC.Frame)
			assert.Equal(t, tc.expectOutput, out)
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestRingBuffer(t *testing.T) {
	t.Run("new ringBuffer should have zero values", func(t *testing.T) {
		rb := &ringBuffer{}

		// Test val() on empty ringBuffer - should return zero time
		result := rb.val()
		zeroTime := time.Time{}
		assert.Equal(t, zeroTime, result)
	})

	t.Run("val() should return current time", func(t *testing.T) {
		now := time.Now()
		rb := &ringBuffer{
			cur: 1,
			vals: [3]time.Time{
				now.Add(-2 * time.Hour),
				now.Add(-1 * time.Hour),
				now,
			},
		}

		result := rb.val()
		assert.Equal(t, rb.vals[1], result)
	})

	t.Run("set() should store time and advance cursor", func(t *testing.T) {
		rb := &ringBuffer{cur: 0}
		newTime := time.Now()

		// Set the time
		rb.set(newTime)

		// After set, cursor should advance to position 1
		// We can verify this by setting another time and checking that it's stored at position 1
		secondTime := time.Now().Add(time.Hour)
		rb.set(secondTime)

		// Now cursor should be at position 2, so val() should return the time at position 2
		// But since we only set 2 times, position 2 should still be the zero time
		zeroTime := time.Time{}
		assert.Equal(t, zeroTime, rb.val())
	})

	t.Run("set() should wrap around after reaching end of array", func(t *testing.T) {
		rb := &ringBuffer{cur: 2}
		newTime := time.Now()

		// Set the time at position 2
		rb.set(newTime)

		// Cursor should wrap around to position 0
		// We can verify this by setting another time and checking behavior
		rb.set(time.Now().Add(time.Hour))

		// Now cursor should be at position 1, so val() should return the time at position 1
		// But since we only set 2 times, position 1 should still be the zero time
		zeroTime := time.Time{}
		assert.Equal(t, zeroTime, rb.val())
	})

	t.Run("set() should handle multiple insertions correctly", func(t *testing.T) {
		rb := &ringBuffer{}

		// Insert 3 times
		time1 := time.Now()
		time2 := time.Now().Add(time.Hour)
		time3 := time.Now().Add(2 * time.Hour)

		rb.set(time1)
		rb.set(time2)
		rb.set(time3)

		// After 3 insertions, cursor should be at position 0
		// So val() should return the time at position 0
		// This should be time1 since it was the first time set
		assert.Equal(t, time1, rb.val())
	})

	t.Run("set() should overwrite existing values in order", func(t *testing.T) {
		rb := &ringBuffer{}

		// Set 3 times to fill the buffer
		rb.set(time.Now())
		rb.set(time.Now().Add(time.Hour))
		rb.set(time.Now().Add(2 * time.Hour))

		// After 3 sets, cursor is at position 0, val() returns first time
		firstTime := rb.val()
		assert.False(t, firstTime.IsZero())

		// Set a 4th time - should overwrite position 0
		fourthTime := time.Now().Add(3 * time.Hour)
		rb.set(fourthTime)

		// Now cursor is at position 1, val() returns second time
		secondTime := rb.val()
		assert.False(t, secondTime.IsZero())

		// Set a 5th time - should overwrite position 1
		fifthTime := time.Now().Add(4 * time.Hour)
		rb.set(fifthTime)

		// Now cursor is at position 2, val() returns third time
		thirdTime := rb.val()
		assert.False(t, thirdTime.IsZero())

		// Set a 6th time - should overwrite position 2
		sixthTime := time.Now().Add(5 * time.Hour)
		rb.set(sixthTime)

		// Now cursor wraps around to position 0, val() returns fourth time
		assert.Equal(t, fourthTime, rb.val())
	})

	t.Run("val() should return correct time after multiple operations", func(t *testing.T) {
		rb := &ringBuffer{}

		// Insert times and verify val() returns correct current time
		time1 := time.Now()
		time2 := time.Now().Add(time.Hour)

		rb.set(time1)
		rb.set(time2)

		// After 2 sets, cursor is at position 2
		// So val() should return the time at position 2
		// But since we only set 2 times, position 2 should still be the zero time
		zeroTime := time.Time{}
		assert.Equal(t, zeroTime, rb.val())

		// Set one more to wrap around
		time3 := time.Now().Add(2 * time.Hour)
		rb.set(time3)

		// Now cursor is at position 0, so val() should return the time at position 0
		// This should be time1
		assert.Equal(t, time1, rb.val())
	})

	t.Run("ringBuffer should maintain circular behavior over many operations", func(t *testing.T) {
		rb := &ringBuffer{}

		// Perform many operations to test circular behavior
		for i := 0; i < 10; i++ {
			rb.set(time.Now().Add(time.Duration(i) * time.Hour))
		}

		// After 10 operations, cursor should be at position 1 (10 % 3 = 1)
		// So val() should return the time at position 1
		// This should be the 8th time set (at position 1)
		// We can't compare exact times since they're set in a loop, so just verify it's not zero
		assert.False(t, rb.val().IsZero())

		// Set one more to advance cursor to position 2
		rb.set(time.Now().Add(10 * time.Hour))

		// Now cursor is at position 2, so val() should return the time at position 2
		// This should be the 9th time set (at position 2)
		assert.False(t, rb.val().IsZero())

		// Set one more to wrap around to position 0
		rb.set(time.Now().Add(11 * time.Hour))

		// Now cursor is at position 0, so val() should return the time at position 0
		// This should be the 10th time set (at position 0)
		assert.False(t, rb.val().IsZero())
	})

	t.Run("ringBuffer should cycle through all positions correctly", func(t *testing.T) {
		rb := &ringBuffer{}

		// Test cycling through all 3 positions
		times := []time.Time{
			time.Now(),
			time.Now().Add(time.Hour),
			time.Now().Add(2 * time.Hour),
		}

		// Set all 3 times
		for _, t := range times {
			rb.set(t)
		}

		// After 3 sets, cursor should be at position 0
		// So val() should return the time at position 0
		assert.Equal(t, times[0], rb.val())

		// Set one more to advance cursor to position 1
		nextTime := time.Now().Add(3 * time.Hour)
		rb.set(nextTime)

		// Now cursor is at position 1, so val() should return the time at position 1
		// This should be the second time since it was stored at position 1
		assert.Equal(t, times[1], rb.val())
	})
}

func TestConvoTracker(t *testing.T) {
	ct := newConvoTracker()
	sender := state.NewIdentScreenName("sender")
	recip := state.NewIdentScreenName("recipient")
	now := time.Now()

	// can't warn until a message is sent
	assert.False(t, ct.trackWarn(now, recip, sender))

	// can warn 1st time
	ct.trackConvo(now, sender, recip)
	assert.True(t, ct.trackWarn(now, recip, sender))

	// can't warn 2nd time until 2nd message is sent
	assert.False(t, ct.trackWarn(now, recip, sender))

	// can warn 2nd time
	now = now.Add(1 * time.Second)
	ct.trackConvo(now, sender, recip)
	assert.True(t, ct.trackWarn(now, recip, sender))

	// can't warn 3rd time until 3rd message is sent
	assert.False(t, ct.trackWarn(now, recip, sender))

	// can warn 3rd time
	now = now.Add(1 * time.Second)
	ct.trackConvo(now, sender, recip)
	assert.True(t, ct.trackWarn(now, recip, sender))

	// can't warn 4th time
	now = now.Add(1 * time.Second)
	ct.trackConvo(now, sender, recip)
	assert.False(t, ct.trackWarn(now, recip, sender))

	// let an hour pass, we should be able to warn again
	now = now.Add(1 * time.Hour)
	ct.trackConvo(now, sender, recip)
	assert.True(t, ct.trackWarn(now, recip, sender))
}

func TestICBMService_UpdateWarnLevel(t *testing.T) {
	// newService returns a service that reports each broadcast warning level
	// on the returned channel.
	newService := func(t *testing.T, instance *state.SessionInstance, now time.Time, levels ...uint16) (ICBMService, chan uint16) {
		warnCh := make(chan uint16)

		mockBuddyBroadcaster := newMockbuddyBroadcaster(t)
		mockBuddyBroadcaster.EXPECT().
			BroadcastBuddyArrived(mock.Anything, instance.IdentScreenName(), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
				return userInfo.ScreenName == instance.IdentScreenName().String()
			})).
			Run(func(ctx context.Context, screenName state.IdentScreenName, userInfo wire.TLVUserInfo) {
				warnCh <- userInfo.WarningLevel
			}).Return(nil)

		userManager := newMockUserManager(t)
		for _, level := range levels {
			userManager.EXPECT().
				SetWarnLevel(matchContext(), instance.IdentScreenName(), now, level).
				Return(nil)
		}

		return ICBMService{
			buddyBroadcaster: mockBuddyBroadcaster,
			interval:         1 * time.Millisecond,
			logger:           slog.Default(),
			snacRateLimits:   wire.DefaultSNACRateLimits(),
			timeNow:          func() time.Time { return now },
			userManager:      userManager,
		}, warnCh
	}

	t.Run("happy path", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			instance := newTestInstance("screen-name")
			svc, warnCh := newService(t, instance, now, 100, 50, 30, 0)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var wg sync.WaitGroup
			wg.Go(func() {
				svc.UpdateWarnLevel(ctx, instance)
			})
			synctest.Wait()

			ok, _ := instance.Session().ScaleWarningAndRateLimit(100, 3)
			assert.True(t, ok)
			assert.Equal(t, uint16(100), <-warnCh)
			assert.Equal(t, uint16(50), <-warnCh)
			assert.Equal(t, uint16(0), <-warnCh)

			ok, _ = instance.Session().ScaleWarningAndRateLimit(100, 3)
			assert.True(t, ok)
			assert.Equal(t, uint16(100), <-warnCh)
			assert.Equal(t, uint16(50), <-warnCh)
			assert.Equal(t, uint16(0), <-warnCh)

			instance.Session().ScaleWarningAndRateLimit(30, 3)
			assert.Equal(t, uint16(30), <-warnCh)
			assert.Equal(t, uint16(0), <-warnCh)

			cancel()
			wg.Wait()
		})
	})

	t.Run("resume decay of a warning level restored at sign-on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			instance := newTestInstance("screen-name")
			svc, warnCh := newService(t, instance, now, 100, 50, 0)
			svc.userManager.(*mockUserManager).EXPECT().
				User(matchContext(), instance.IdentScreenName()).
				Return(&state.User{LastWarnUpdate: now}, nil)

			// the level is set before anything reads the warning channel
			ok, _ := instance.Session().ScaleWarningAndRateLimit(100, 3)
			assert.True(t, ok)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var wg sync.WaitGroup
			wg.Go(func() {
				svc.UpdateWarnLevel(ctx, instance)
			})

			assert.Equal(t, uint16(100), <-warnCh)
			assert.Equal(t, uint16(50), <-warnCh)
			assert.Equal(t, uint16(0), <-warnCh)

			cancel()
			wg.Wait()
		})
	})

	t.Run("keep running until the account's last instance closes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			first := newTestInstance("screen-name")
			second := first.Session().AddInstance()
			svc, warnCh := newService(t, first, now, 100, 50, 0)

			var wg sync.WaitGroup
			wg.Go(func() {
				svc.UpdateWarnLevel(context.Background(), first)
			})
			synctest.Wait()

			first.CloseInstance()
			synctest.Wait()

			ok, _ := first.Session().ScaleWarningAndRateLimit(100, 3)
			assert.True(t, ok)
			assert.Equal(t, uint16(100), <-warnCh)
			assert.Equal(t, uint16(50), <-warnCh)
			assert.Equal(t, uint16(0), <-warnCh)

			second.CloseInstance()
			wg.Wait()
		})
	})
}

func TestICBMService_RestoreWarningLevel(t *testing.T) {
	tests := []struct {
		name           string
		lastWarnUpdate time.Duration
		lastWarnLevel  uint16
		expectedWarn   uint16
	}{
		{
			name:           "decays warning when last update is before interval boundary",
			lastWarnUpdate: -15*time.Millisecond - 1*time.Millisecond,
			lastWarnLevel:  250,
			expectedWarn:   100,
		},
		{
			name:           "decays warning when last update is after interval boundary",
			lastWarnUpdate: -15*time.Millisecond + 1*time.Millisecond,
			lastWarnLevel:  250,
			expectedWarn:   150,
		},
		{
			name:           "decays warning when last update is exactly on interval boundary",
			lastWarnUpdate: -15 * time.Millisecond,
			lastWarnLevel:  250,
			expectedWarn:   100,
		},
		{
			name:           "resets warning to zero when time is exactly at decay period",
			lastWarnUpdate: -25 * time.Millisecond,
			lastWarnLevel:  250,
			expectedWarn:   0,
		},
		{
			name:           "resets warning to zero when time far decay period",
			lastWarnUpdate: -1 * time.Second,
			lastWarnLevel:  250,
			expectedWarn:   0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()

			instance := newTestInstance("screen-name")

			u := &state.User{
				LastWarnUpdate: now.Add(tt.lastWarnUpdate),
				LastWarnLevel:  tt.lastWarnLevel,
			}
			userManager := newMockUserManager(t)
			userManager.EXPECT().
				User(matchContext(), instance.IdentScreenName()).
				Return(u, nil)

			svc := ICBMService{
				logger:         slog.Default(),
				interval:       5 * time.Millisecond,
				snacRateLimits: wire.DefaultSNACRateLimits(),
				timeNow:        func() time.Time { return now },
				userManager:    userManager,
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			statesBefore := instance.RateLimitStates()

			err := svc.RestoreWarningLevel(ctx, instance)
			assert.NoError(t, err)

			assert.Equal(t, tt.expectedWarn, instance.Warning())

			statesAfter := instance.RateLimitStates()

			if tt.expectedWarn > 0 {
				// make sure the rate limits changed
				assert.NotEqual(t, statesBefore, statesAfter)
			} else {
				// make sure the rate limits have been restored
				assert.Equal(t, statesBefore, statesAfter)
			}
		})
	}
}

func TestICBMService_RestoreWarningLevel_ErrorCases(t *testing.T) {
	t.Run("user does not exist", func(t *testing.T) {
		instance := newTestInstance("screen-name")

		userManager := newMockUserManager(t)
		userManager.EXPECT().
			User(matchContext(), instance.IdentScreenName()).
			Return(nil, nil)

		svc := ICBMService{
			logger:         slog.Default(),
			interval:       5 * time.Millisecond,
			snacRateLimits: wire.DefaultSNACRateLimits(),
			timeNow:        time.Now,
			userManager:    userManager,
		}

		err := svc.RestoreWarningLevel(context.Background(), instance)
		assert.ErrorIs(t, err, state.ErrNoUser)
	})

	t.Run("user manager returns error", func(t *testing.T) {
		instance := newTestInstance("screen-name")
		expectedErr := errors.New("database connection failed")

		userManager := newMockUserManager(t)
		userManager.EXPECT().
			User(matchContext(), instance.IdentScreenName()).
			Return(nil, expectedErr)

		svc := ICBMService{
			logger:         slog.Default(),
			interval:       5 * time.Millisecond,
			snacRateLimits: wire.DefaultSNACRateLimits(),
			timeNow:        time.Now,
			userManager:    userManager,
		}

		err := svc.RestoreWarningLevel(context.Background(), instance)
		assert.Error(t, err)
		// When user is nil, it returns ErrNoUser regardless of the error
		assert.ErrorIs(t, err, expectedErr)
	})

	t.Run("user exists with zero warning level", func(t *testing.T) {
		instance := newTestInstance("screen-name")

		u := &state.User{
			LastWarnUpdate: time.Now().Add(-10 * time.Millisecond),
			LastWarnLevel:  0, // No warning level
		}
		userManager := newMockUserManager(t)
		userManager.EXPECT().
			User(matchContext(), instance.IdentScreenName()).
			Return(u, nil)

		svc := ICBMService{
			logger:         slog.Default(),
			interval:       5 * time.Millisecond,
			snacRateLimits: wire.DefaultSNACRateLimits(),
			timeNow:        time.Now,
			userManager:    userManager,
		}

		err := svc.RestoreWarningLevel(context.Background(), instance)
		assert.NoError(t, err)
		assert.Equal(t, uint16(0), instance.Warning())
	})
}

func Test_calcWarningLevelChange(t *testing.T) {

	t.Run("active warn level, last modified between intervals", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond).Add(-1 * time.Millisecond)
		warnDelta := calcElapsedWarningLevel(lastWarn, now, interval)
		assert.Equal(t, int16(-150), warnDelta)
	})

	t.Run("active warn level, last modified between intervals", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond).Add(1 * time.Millisecond)
		warnDelta := calcElapsedWarningLevel(lastWarn, now, interval)
		assert.Equal(t, int16(-100), warnDelta)
	})

	t.Run("active warn level, last modified exactly on interval", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond)
		warnDelta := calcElapsedWarningLevel(lastWarn, now, interval)
		assert.Equal(t, int16(-150), warnDelta)
	})

	t.Run("resolved warn level", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-25 * time.Millisecond)
		warnDelta := calcElapsedWarningLevel(lastWarn, now, interval)
		assert.Equal(t, int16(-250), warnDelta)
	})

	t.Run("resolved warn level - time past exceeds maximum window", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-200 * time.Millisecond)
		warnDelta := calcElapsedWarningLevel(lastWarn, now, interval)
		assert.Equal(t, int16(-2000), warnDelta)
	})
}

func Test_calcRefreshInterval(t *testing.T) {

	t.Run("active warn level, last modified between intervals", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond).Add(-1 * time.Millisecond)
		newInterval := timeTillNextInterval(lastWarn, now, interval)
		assert.Equal(t, 4*time.Millisecond, newInterval)
	})

	t.Run("active warn level, last modified between intervals", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond).Add(1 * time.Millisecond)
		newInterval := timeTillNextInterval(lastWarn, now, interval)
		assert.Equal(t, 1*time.Millisecond, newInterval)
	})

	t.Run("active warn level, last modified exactly on interval", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-15 * time.Millisecond)
		newInterval := timeTillNextInterval(lastWarn, now, interval)
		assert.Equal(t, 5*time.Millisecond, newInterval)
	})

	t.Run("resolved warn level", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-25 * time.Millisecond)
		newInterval := timeTillNextInterval(lastWarn, now, interval)
		assert.Equal(t, interval, newInterval)
	})

	t.Run("resolved warn level - time past exceeds maximum window", func(t *testing.T) {
		now := time.Now()
		interval := 5 * time.Millisecond
		lastWarn := now.Add(-200 * time.Millisecond)
		newInterval := timeTillNextInterval(lastWarn, now, interval)
		assert.Equal(t, interval, newInterval)
	})
}

func TestStripHTML(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{
			name:     "simple HTML tags",
			input:    []byte("<HTML><BODY>Hello World</BODY></HTML>"),
			expected: []byte("Hello World"),
		},
		{
			name:     "BR tag to newline",
			input:    []byte("Line 1<BR>Line 2"),
			expected: []byte("Line 1\nLine 2"),
		},
		{
			name:     "lowercase br tag",
			input:    []byte("Line 1<br>Line 2"),
			expected: []byte("Line 1\nLine 2"),
		},
		{
			name:     "self-closing br tag",
			input:    []byte("Line 1<br/>Line 2"),
			expected: []byte("Line 1\nLine 2"),
		},
		{
			name:     "HTML entities",
			input:    []byte("&lt;test&gt; &amp; &quot;quoted&quot;"),
			expected: []byte("<test> & \"quoted\""),
		},
		{
			name:     "FONT tags with attributes",
			input:    []byte(`<FONT FACE="Arial" SIZE="3">Text</FONT>`),
			expected: []byte("Text"),
		},
		{
			name:     "mixed formatting",
			input:    []byte("<HTML><BODY><B>Bold</B> <I>Italic</I></BODY></HTML>"),
			expected: []byte("Bold Italic"),
		},
		{
			name:     "plain text unchanged",
			input:    []byte("Hello World"),
			expected: []byte("Hello World"),
		},
		{
			name:     "empty input",
			input:    []byte(""),
			expected: []byte(""),
		},
		{
			name:     "nbsp entity",
			input:    []byte("Hello&nbsp;World"),
			expected: []byte("Hello\u00a0World"),
		},
		{
			name:     "realistic HTML message",
			input:    []byte(`<HTML><BODY dir="ltr"><FONT color="#000000" size="2" face="Arial">Hello</FONT></BODY></HTML>`),
			expected: []byte("Hello"),
		},
		{
			name:     "apos entity",
			input:    []byte("it&apos;s working"),
			expected: []byte("it's working"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := stripHTML(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestICBMService_rendezvousTLV(t *testing.T) {
	remote := netip.MustParseAddrPort("203.0.113.9:4000")
	sess := state.NewSession()
	instance := sess.AddInstance()
	instance.SetRemoteAddr(&remote)
	them := state.NewIdentScreenName("them")

	frag := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessagePropose}
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, []byte{10, 0, 3, 5}))
	in := wire.NewTLVBE(wire.ICBMTLVData, frag)

	rewritten := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessagePropose}
	rewritten.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, []byte{192, 0, 2, 7}))

	tests := []struct {
		name         string
		withBroker   bool
		hold         bool
		brokered     bool
		wantIP       []byte
		wantVerified bool
		wantErr      error
	}{
		{name: "no broker rewrites the address", wantIP: []byte{203, 0, 113, 9}, wantVerified: true},
		{name: "broker passes, address rewritten", withBroker: true, wantIP: []byte{203, 0, 113, 9}, wantVerified: true},
		{name: "broker replaces the message", withBroker: true, brokered: true, wantIP: []byte{192, 0, 2, 7}},
		{name: "broker holds the message", withBroker: true, hold: true, wantErr: errRendezvousHeld},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &ICBMService{}
			if tt.withBroker {
				rendezvousBroker := newMockRendezvousBroker(t)
				rendezvousBroker.EXPECT().HoldRendezvous(instance, them, frag).Return(tt.hold)
				if !tt.hold {
					rendezvousBroker.EXPECT().BrokerRendezvous(instance, them, frag).Return(rewritten, tt.brokered)
				}
				svc.SetRendezvousBroker(rendezvousBroker)
			}

			out, err := svc.rendezvousTLV(instance, them, in)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)

			got := wire.ICBMCh2Fragment{}
			assert.NoError(t, wire.UnmarshalBE(&got, bytes.NewReader(out.Value)))
			ip, _ := got.Bytes(wire.ICBMRdvTLVTagsRequesterIP)
			assert.Equal(t, tt.wantIP, ip)
			assert.Equal(t, tt.wantVerified, got.HasTag(wire.ICBMRdvTLVTagsVerifiedIP))
		})
	}
}

func TestICBMService_rendezvousTLV_ARS(t *testing.T) {
	remote := netip.MustParseAddrPort("203.0.113.9:4000")
	sess := state.NewSession()
	instance := sess.AddInstance()
	instance.SetRemoteAddr(&remote)
	them := state.NewIdentScreenName("them")

	// an ARS proposal: the proxy's IP and the session PIN, as Pidgin sends it
	frag := wire.ICBMCh2Fragment{
		Type:       wire.ICBMRdvMessagePropose,
		Cookie:     [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Capability: [16]byte(wire.CapFileTransfer),
	}
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRdvIP, []byte{192, 0, 2, 7}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, []byte{192, 0, 2, 7}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4321)))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsSeqNum, uint16(3)))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsUseARS, []byte{}))
	in := wire.NewTLVBE(wire.ICBMTLVData, frag)
	// the proposal as the service decodes it
	decoded := wire.ICBMCh2Fragment{}
	assert.NoError(t, wire.UnmarshalBE(&decoded, bytes.NewReader(in.Value)))

	tests := []struct {
		name       string
		withBroker bool
		// linked is the ARS recipient linker's answer
		linked bool
		// wantRefuse is whether the broker is told to end its session
		wantRefuse bool
		wantErr    error
	}{
		{name: "proposal with a linked recipient passes through", linked: true},
		{name: "proposal with a linked recipient ends the broker's session", withBroker: true, linked: true, wantRefuse: true},
		{name: "refused proposal goes no further", wantErr: errRendezvousHeld},
		{name: "refused proposal goes no further and leaves the broker's session", withBroker: true, wantErr: errRendezvousHeld},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arsRecipientLinker := newMockARSRecipientLinker(t)
			arsRecipientLinker.EXPECT().LinkARSRecipient(instance, them, decoded).Return(tt.linked)
			svc := &ICBMService{arsRecipientLinker: arsRecipientLinker}
			if tt.withBroker {
				rendezvousBroker := newMockRendezvousBroker(t)
				if tt.wantRefuse {
					rendezvousBroker.EXPECT().RefuseRendezvous(uint64(0x0102030405060708))
				}
				svc.SetRendezvousBroker(rendezvousBroker)
			}

			out, err := svc.rendezvousTLV(instance, them, in)
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, in, out)
		})
	}

	accept := frag
	accept.Type = wire.ICBMRdvMessageAccept
	acceptIn := wire.NewTLVBE(wire.ICBMTLVData, accept)

	t.Run("a message that isn't a proposal passes through, and neither the linker nor the broker is asked", func(t *testing.T) {
		svc := &ICBMService{arsRecipientLinker: newMockARSRecipientLinker(t)}
		svc.SetRendezvousBroker(newMockRendezvousBroker(t))

		out, err := svc.rendezvousTLV(instance, them, acceptIn)
		assert.NoError(t, err)
		assert.Equal(t, acceptIn, out)
	})
}
