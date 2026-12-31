package foodgroup

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestFeedbagService_Query(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user adding to feedbag
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from the client to the server
		inputSNAC wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// buddyListPictureHash is the hash of the Buddy List picture, if one is set
		buddyListPictureHash []byte
		// expectOutput is the SNAC sent from the server to client
		expectOutput *wire.SNACMessage
	}{
		{
			name:     "retrieve empty feedbag",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results:    []wire.FeedbagItem{},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{},
				},
			},
		},
		{
			name:     "retrieve feedbag with items",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{
									Name: "buddy1",
								},
								{
									Name: "buddy2",
								},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(1696472198082),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Version: 0,
					Items: []wire.FeedbagItem{
						{
							Name: "buddy1",
						},
						{
							Name: "buddy2",
						},
					},
					LastUpdate: uint32(time.UnixMilli(1696472198082).Unix()),
				},
			},
		},
		{
			name:                 "add Buddy List picture",
			instance:             newTestInstance("me", sessClientID("AOL Instant Messenger, version 5.9.3702/WIN32")),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQuery,
					RequestID: 1234,
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(1696472198082),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{
						{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
						{
							ItemID:  2,
							ClassID: wire.FeedbagClassIdBart,
							Name:    "257",
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{Hash: []byte{0xAA, 0xBB, 0xCC}}),
								},
							},
						},
					},
					LastUpdate: uint32(time.UnixMilli(1696472198082).Unix()),
				},
			},
		},
		{
			name: "don't add Buddy List picture for user who has their own",
			instance: newTestInstance("me", sessClientID("AOL Instant Messenger, version 5.9.3702/WIN32"), sessOptBARTItem(wire.BARTID{
				Type:     wire.BARTTypesBuddylistImage,
				BARTInfo: wire.BARTInfo{Hash: []byte{0x11, 0x22, 0x33}},
			})),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQuery,
					RequestID: 1234,
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(1696472198082),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{
						{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
					},
					LastUpdate: uint32(time.UnixMilli(1696472198082).Unix()),
				},
			},
		},
		{
			name:                 "don't add Buddy List picture for client that is not AIM",
			instance:             newTestInstance("me", sessClientID("ICQBasic")),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQuery,
					RequestID: 1234,
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(1696472198082),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{
						{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
					},
					LastUpdate: uint32(time.UnixMilli(1696472198082).Unix()),
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tc.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, nil)
			}
			for _, params := range tc.mockParams.feedbagLastModifiedParams {
				feedbagManager.EXPECT().
					FeedbagLastModified(matchContext(), params.screenName).
					Return(params.result, nil)
			}

			svc := FeedbagService{
				feedbagManager:       feedbagManager,
				buddyListPictureHash: tc.buddyListPictureHash,
			}
			outputSNAC, err := svc.Query(context.Background(), tc.instance, tc.inputSNAC.Frame)
			assert.NoError(t, err)
			assert.Equal(t, *tc.expectOutput, outputSNAC)
		})
	}
}

func TestFeedbagService_QueryIfModified(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user adding to feedbag
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from the client to the server
		inputSNAC wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// buddyListPictureHash is the hash of the Buddy List picture, if one is set
		buddyListPictureHash []byte
		// expectOutput is the SNAC sent from the server to client
		expectOutput *wire.SNACMessage
	}{
		{
			name:     "retrieve empty feedbag",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results:    []wire.FeedbagItem{},
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{},
				},
			},
		},
		{
			name:     "retrieve feedbag with items",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{
									Name: "buddy1",
								},
								{
									Name: "buddy2",
								},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(200000),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Version: 0,
					Items: []wire.FeedbagItem{
						{
							Name: "buddy1",
						},
						{
							Name: "buddy2",
						},
					},
					LastUpdate: uint32(time.UnixMilli(200000).Unix()),
				},
			},
		},
		{
			name:     "retrieve not-modified response",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(200000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{
									Name: "buddy1",
								},
								{
									Name: "buddy2",
								},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(100000),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReplyNotModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
					Count:      2,
				},
			},
		},
		{
			name:                 "send unmodified items if Buddy List picture is newer",
			instance:             newTestInstance("me", sessClientID("AOL Instant Messenger, version 5.9.3702/WIN32")),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQueryIfModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(200000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(100000),
						},
					},
				},
				bartItemManagerParams: bartItemManagerParams{
					bartItemLastModifiedParams: bartItemLastModifiedParams{
						{
							hash:   []byte{0xAA, 0xBB, 0xCC},
							result: time.UnixMilli(300000),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x06_FeedbagReply{
					Items: []wire.FeedbagItem{
						{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
						{
							ItemID:  2,
							ClassID: wire.FeedbagClassIdBart,
							Name:    "257",
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{Hash: []byte{0xAA, 0xBB, 0xCC}}),
								},
							},
						},
					},
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
				},
			},
		},
		{
			name:                 "don't send unmodified items if Buddy List picture is older",
			instance:             newTestInstance("me", sessClientID("AOL Instant Messenger, version 5.9.3702/WIN32")),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQueryIfModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(200000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(100000),
						},
					},
				},
				bartItemManagerParams: bartItemManagerParams{
					bartItemLastModifiedParams: bartItemLastModifiedParams{
						{
							hash:   []byte{0xAA, 0xBB, 0xCC},
							result: time.UnixMilli(150000),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReplyNotModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
					Count:      2,
				},
			},
		},
		{
			name:                 "don't send unmodified items to client that is not AIM",
			instance:             newTestInstance("me", sessClientID("ICQBasic")),
			buddyListPictureHash: []byte{0xAA, 0xBB, 0xCC},
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagQueryIfModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(200000).Unix()),
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{ItemID: 1, ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
					feedbagLastModifiedParams: feedbagLastModifiedParams{
						{
							screenName: state.NewIdentScreenName("me"),
							result:     time.UnixMilli(100000),
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagReplyNotModified,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x05_FeedbagQueryIfModified{
					LastUpdate: uint32(time.UnixMilli(100000).Unix()),
					Count:      1,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			//
			// initialize dependencies
			//
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tc.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, nil)
			}
			for _, params := range tc.mockParams.feedbagLastModifiedParams {
				feedbagManager.EXPECT().
					FeedbagLastModified(matchContext(), params.screenName).
					Return(params.result, nil)
			}
			bartItemManager := newMockBARTItemManager(t)
			for _, params := range tc.mockParams.bartItemLastModifiedParams {
				bartItemManager.EXPECT().
					BARTItemLastModified(matchContext(), params.hash).
					Return(params.result, nil)
			}
			//
			// send input SNAC
			//
			svc := FeedbagService{
				bartItemManager:      bartItemManager,
				feedbagManager:       feedbagManager,
				buddyListPictureHash: tc.buddyListPictureHash,
			}
			outputSNAC, err := svc.QueryIfModified(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x13_0x05_FeedbagQueryIfModified))
			assert.NoError(t, err)
			//
			// verify output
			//
			assert.Equal(t, *tc.expectOutput, outputSNAC)
		})
	}
}

func TestFeedbagService_UpsertItem_AlInfoRejected(t *testing.T) {
	instance := newTestInstance("me")
	inFrame := wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagInsertItem, RequestID: 1234}
	items := []wire.FeedbagItem{
		{ClassID: wire.FeedbagClassIdAlInfo, Name: "linkeduser"},
	}

	// feedbagManager expects no FeedbagUpsert call since AlInfo items are rejected
	feedbagManager := newMockFeedbagManager(t)

	// messageRelayer expects no calls — handler returns early with error response
	messageRelayer := newMockMessageRelayer(t)

	svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, nil, nil, nil, nil, nil, nil)
	output, err := svc.UpsertItem(context.Background(), instance, inFrame, items)
	assert.NoError(t, err)
	assert.Equal(t, &wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Feedbag,
			SubGroup:  wire.FeedbagErr,
			RequestID: 1234,
		},
		Body: wire.SNACError{
			Code: wire.ErrorCodeInsufficientRights,
		},
	}, output)
}

func TestFeedbagService_DeleteItem_AlInfoIgnored(t *testing.T) {
	instance := newTestInstance("me")
	inFrame := wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteItem, RequestID: 1234}
	inBody := wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
		Items: []wire.FeedbagItem{
			{ClassID: wire.FeedbagClassIdAlInfo, Name: "linkeduser"},
		},
	}

	feedbagManager := newMockFeedbagManager(t)
	feedbagManager.EXPECT().
		FeedbagDelete(matchContext(), state.NewIdentScreenName("me"), inBody.Items).
		Return(nil)

	messageRelayer := newMockMessageRelayer(t)
	messageRelayer.EXPECT().
		RelayToSelf(mock.Anything, mock.Anything, wire.SNACMessage{
			Frame: wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagStatus, RequestID: 1234},
			Body:  wire.SNAC_0x13_0x0E_FeedbagStatus{Results: []uint16{0x0000}},
		})
	messageRelayer.EXPECT().
		RelayToOtherInstances(mock.Anything, mock.Anything, wire.SNACMessage{
			Frame: wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteItem, RequestID: wire.ReqIDFromServer},
			Body:  inBody,
		})

	buddyBroadcaster := newMockbuddyBroadcaster(t)
	buddyBroadcaster.EXPECT().
		BroadcastVisibility(mock.Anything, matchSession(state.NewIdentScreenName("me")), []state.IdentScreenName(nil), true).
		Return(nil)

	svc := FeedbagService{
		buddyBroadcaster: buddyBroadcaster,
		feedbagManager:   feedbagManager,
		messageRelayer:   messageRelayer,
	}
	output, err := svc.DeleteItem(context.Background(), instance, inFrame, inBody)
	assert.NoError(t, err)
	assert.Nil(t, output)
}

func TestFeedbagService_RightsQuery(t *testing.T) {
	svc := NewFeedbagService(nil, nil, nil, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)

	outputSNAC := svc.RightsQuery(context.Background(), wire.SNACFrame{RequestID: 1234})
	expectSNAC := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Feedbag,
			SubGroup:  wire.FeedbagRightsReply,
			RequestID: 1234,
		},
		Body: wire.SNAC_0x13_0x03_FeedbagRightsReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.FeedbagRightsMaxItemAttrs, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxItemsByClass, []uint16{
						61,
						61,
						100,
						100,
						1,
						1,
						50,
						0x00,
						0x00,
						3,
						0x00,
						0x00,
						0x00,
						128,
						255,
						20,
						200,
						1,
						0x00,
						1,
						200,
						0x00,
						0x00,
						0x00,
						4,
					}),
					wire.NewTLVBE(wire.FeedbagRightsMaxClientItems, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxItemNameLen, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxRecentBuddies, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsInteractionBuddies, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsInteractionHalfLife, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsInteractionMaxScore, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxBuddiesPerGroup, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxMegaBots, uint16(200)),
					wire.NewTLVBE(wire.FeedbagRightsMaxSmartGroups, uint16(100)),
				},
			},
		},
	}

	assert.Equal(t, expectSNAC, outputSNAC)
}

func TestFeedbagService_UpsertItem(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user adding to feedbag
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from the client to the server
		inputSNAC wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectOutput is the SNAC sent from the server to client
		expectOutput *wire.SNACMessage
		// instanceMatch verifies the session state after completion
		instanceMatch func(instance *state.SessionInstance)
		// expectICBM is true when UpsertItem should call icbmSender
		expectICBM bool
		// wantICBMBody is the expected ICBM body (Cookie zeroed for comparison)
		wantICBMBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost
	}{
		{
			name:     "add buddies",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIDPermit,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIDPermit,
							Name:    "buddy2",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIDPermit,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIDPermit,
									Name:    "buddy2",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIDPermit,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIDPermit,
											Name:    "buddy2",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name: "defer visibility during notify txn",
			instance: func() *state.SessionInstance {
				inst := newTestInstance("me")
				inst.BeginNotifyTxn()
				return inst
			}(),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{ClassID: wire.FeedbagClassIDPermit, Name: "buddy1"},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{ClassID: wire.FeedbagClassIDPermit, Name: "buddy1"},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{ClassID: wire.FeedbagClassIDPermit, Name: "buddy1"},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				assert.True(t, instance.InNotifyTxn())
			},
			expectOutput: nil,
		},
		{
			name:     "add 2 ICQ buddies one that requires authorization",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123400", // requires authorization
						},
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123401", // does not require authorization
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "123401",
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123401"),
							result:     nil,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("100001"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("123401"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "123401",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x000E, 0x0000},
								},
							},
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("123400"), requester: state.NewIdentScreenName("100001"), result: true},
						{owner: state.NewIdentScreenName("123401"), requester: state.NewIdentScreenName("100001"), result: false},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("123401"), result: false},
					},
					recordBuddyAddedNotificationParams: recordBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("123401")},
					},
				},
			},
			expectOutput: nil,
			expectICBM:   true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "123401",
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         100001,
							MessageType: wire.ICBMMsgTypeAdded,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:     "add ICQ buddy auth-required but pre-authorized",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123400",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "123400",
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123400"),
							result:     nil,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("123400"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "123400",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("123400"), requester: state.NewIdentScreenName("me"), result: false},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400"), result: false},
					},
					recordBuddyAddedNotificationParams: recordBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400")},
					},
				},
			},
			expectOutput: nil,
			expectICBM:   true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "123400",
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         0,
							MessageType: wire.ICBMMsgTypeAdded,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:     "disable typing events",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddyPrefs,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBuddyPrefs, uint32(wire.SNACFlagsExtendedInfo)),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBuddyPrefs, uint32(wire.SNACFlagsExtendedInfo)),
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddyPrefs,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBuddyPrefs, uint32(wire.SNACFlagsExtendedInfo)),
												},
											},
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "enable typing events",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddyPrefs,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.SetBuddyPref(nil, wire.FeedbagBuddyPrefsDiscloseTyping, true),
							},
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.SetBuddyPref(nil, wire.FeedbagBuddyPrefsDiscloseTyping, true),
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddyPrefs,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.SetBuddyPref(nil, wire.FeedbagBuddyPrefsDiscloseTyping, true),
											},
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				assert.True(t, instance.TypingEventsEnabled())
			},
		},
		{
			name:     "block buddies",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIDDeny,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIDDeny,
							Name:    "buddy2",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIDDeny,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIDDeny,
									Name:    "buddy2",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIDDeny,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIDDeny,
											Name:    "buddy2",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "ignore buddies",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdIgnoreList,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIdIgnoreList,
							Name:    "buddy2",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdIgnoreList,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIdIgnoreList,
									Name:    "buddy2",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdIgnoreList,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIdIgnoreList,
											Name:    "buddy2",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "permit buddies",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIDPermit,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIDPermit,
							Name:    "buddy2",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIDPermit,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIDPermit,
									Name:    "buddy2",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIDPermit,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIDPermit,
											Name:    "buddy2",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "set privacy mode",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdPdinfo,
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdPdinfo,
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:   state.NewIdentScreenName("me"),
							filter: nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdPdinfo,
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "user blocks themselves, receives error",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIDDeny,
							Name:    "me",
						},
					},
				},
			},
			expectOutput: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotSupportedByHost,
				},
			},
		},
		{
			name:     "add icon hash to feedbag, icon doesn't exist in BART store, instruct client to upload icon",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{}, // icon doesn't exist
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
											}),
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Flags: wire.BARTFlagsCustom,
														Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'}), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesBuddyIcon,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
											Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
						Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name:     "add icon hash to feedbag, icon already exists in BART store, notify buddies about icon change",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{'i', 'c', 'o', 'n', 'd', 'a', 't', 'a'},
							err:      nil,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
											}),
										},
									},
								},
							},
						},
					},
					adjacentUsersParams: adjacentUsersParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Flags: wire.BARTFlagsCustom,
														Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'}), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesBuddyIcon,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
											Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name: "add big icon hash to feedbag, icon already exists in BART store, keep the regular icon",
			instance: newTestInstance("me", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom,
					Hash:  []byte{'r', 'e', 'g', 'u', 'l', 'a', 'r'},
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIconBig),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{'i', 'c', 'o', 'n', 'd', 'a', 't', 'a'},
							err:      nil,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIconBig),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
											}),
										},
									},
								},
							},
						},
					},
					adjacentUsersParams: adjacentUsersParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIconBig),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Flags: wire.BARTFlagsCustom,
														Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'}), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesBuddyIconBig,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
											Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				want := []wire.BARTID{
					{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  []byte{'r', 'e', 'g', 'u', 'l', 'a', 'r'},
						},
					},
					{
						Type: wire.BARTTypesBuddyIconBig,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
						},
					},
				}
				assert.Equal(t, want, instance.Session().BARTItems())
			},
		},
		{
			name:     "clear icon, notify buddies about icon change",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsKnown,
										Hash:  wire.ClearIconHash(),
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsKnown,
												Hash:  wire.ClearIconHash(),
											}),
										},
									},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Hash: wire.ClearIconHash(),
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, wire.ClearIconHash()), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesBuddyIcon,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsKnown,
											Hash:  wire.ClearIconHash(),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				bartInfo, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				assert.Equal(t, wire.ClearIconHash(), bartInfo.Hash)
			},
		},
		{
			name:     "add non-icon to feedbag, item already exists in BART store, notify buddies about the change",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{'i', 'c', 'o', 'n', 'd', 'a', 't', 'a'},
							err:      nil,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
											}),
										},
									},
								},
							},
						},
					},
					adjacentUsersParams: adjacentUsersParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Flags: wire.BARTFlagsCustom,
														Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'}), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesArriveSound,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
											Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasItem := instance.Session().BARTItem(wire.BARTTypesArriveSound)
				assert.True(t, hasItem)
				want := wire.BARTID{
					Type: wire.BARTTypesArriveSound,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name:     "add non-icon to feedbag, item doesn't exist in BART store, reject it without storing it",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{}, // item doesn't exist
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x000A},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				assert.Empty(t, instance.Session().BARTItems())
			},
		},
		{
			name:     "add a missing non-icon and an existing non-icon to feedbag, reject only the missing one",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesImBackground),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'m', 'i', 's', 's', 'i', 'n', 'g'},
									}),
								},
							},
						},
						{
							Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
							ClassID: wire.FeedbagClassIdBart,
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
										Flags: wire.BARTFlagsCustom,
										Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
									}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{'m', 'i', 's', 's', 'i', 'n', 'g'},
							result:   []byte{}, // item doesn't exist
						},
						{
							itemHash: []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
							result:   []byte{'i', 'c', 'o', 'n', 'd', 'a', 't', 'a'},
							err:      nil,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
									ClassID: wire.FeedbagClassIdBart,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
											}),
										},
									},
								},
							},
						},
					},
					adjacentUsersParams: adjacentUsersParams{},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											Name:    fmt.Sprintf("%d", wire.BARTTypesArriveSound),
											ClassID: wire.FeedbagClassIdBart,
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
														Flags: wire.BARTFlagsCustom,
														Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
													}),
												},
											},
										},
									},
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
									RequestID: wire.ReqIDFromServer,
								},
								Body: func(val any) bool {
									snac, ok := val.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
									if !ok {
										return false
									}
									bartID, exists := snac.UserInfo[0].Bytes(wire.OServiceUserInfoBARTInfo)
									return assert.True(t, exists) &&
										assert.Equal(t, "me", snac.UserInfo[0].ScreenName) &&
										assert.True(t, bytes.Contains(bartID, []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'}), "user info BART hash doesn't match")
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
									BARTID: wire.BARTID{
										Type: wire.BARTTypesArriveSound,
										BARTInfo: wire.BARTInfo{
											Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
											Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x000A, 0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("me"),
						},
					},
				},
			},
			expectOutput: nil,
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasItem := instance.Session().BARTItem(wire.BARTTypesArriveSound)
				assert.True(t, hasItem)
				want := wire.BARTID{
					Type: wire.BARTTypesArriveSound,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte{'t', 'h', 'e', 'h', 'a', 's', 'h'},
					},
				}
				assert.Equal(t, want, have)
				_, hasBackground := instance.Session().BARTItem(wire.BARTTypesImBackground)
				assert.False(t, hasBackground)
			},
		},
		{
			name:     "add ICQ buddy online with feedbag: relay FeedbagBuddyAdded",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123400",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "123400",
								},
							},
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("123400"), requester: state.NewIdentScreenName("me"), result: false},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400"), result: false},
					},
					recordBuddyAddedNotificationParams: recordBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400")},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123400"),
							result: func() *state.Session {
								s := state.NewSession()
								s.SetIdentScreenName(state.NewIdentScreenName("123400"))
								s.SetUsesFeedbag()
								return s
							}(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("123400"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagBuddyAdded,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1C_FeedbagBuddyAdded{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(4)),
										},
									},
									ScreenName: "me",
								},
							},
						},
					},
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "123400",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("123400"),
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "add ICQ buddy online with feedbag: skip FeedbagBuddyAdded when already sent",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123400",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "123400",
								},
							},
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("123400"), requester: state.NewIdentScreenName("me"), result: false},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400"), result: true},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "123400",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("123400"),
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "add ICQ buddy online without feedbag: send legacy ICBM added",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "123400",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "123400",
								},
							},
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("123400"), requester: state.NewIdentScreenName("me"), result: false},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400"), result: false},
					},
					recordBuddyAddedNotificationParams: recordBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("me"), requester: state.NewIdentScreenName("123400")},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123400"),
							result: func() *state.Session {
								s := state.NewSession()
								s.SetIdentScreenName(state.NewIdentScreenName("123400"))
								return s
							}(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "123400",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("123400"),
							},
						},
					},
				},
			},
			expectOutput: nil,
			expectICBM:   true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "123400",
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         0,
							MessageType: wire.ICBMMsgTypeAdded,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:     "ICQ user adds AIM buddy: expect ICQ user to preauthorize AIM user",
			instance: newTestInstance("100777", sessOptUIN(100777)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "buddyaim",
						},
					},
				},
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: state.NewIdentScreenName("100777"),
							buddy: state.NewIdentScreenName("buddyaim"),
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("100777"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "buddyaim",
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("100777"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "buddyaim",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("100777"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("100777"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddyaim"),
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "AIM user adds ICQ buddy pending auth: expect AIM user to send auth request to ICQ user",
			instance: newTestInstance("myaim"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "990011",
						},
					},
				},
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{
							owner:     state.NewIdentScreenName("990011"),
							requester: state.NewIdentScreenName("myaim"),
							result:    true,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("myaim"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "990011",
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesPending, []byte{}),
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("myaim"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "990011",
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{
													wire.NewTLVBE(wire.FeedbagAttributesPending, []byte{}),
												},
											},
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("myaim"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("myaim"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("990011"),
							},
						},
					},
				},
			},
			expectOutput: nil,
			expectICBM:   true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "990011",
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         0,
							MessageType: wire.ICBMMsgTypeAuthReq,
							Message:     "\xFE\xFE\xFE\xFE1\xFE",
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			// ICQ Lite re-sends a FeedbagUpsert with FeedbagAttributesPending still
			// set after the user clicks OK on the "you were added" notification that
			// arrives when the contact grants authorization. IServerd handles this by
			// stripping SSI_TLV_AUTH from the item before the DB insert (ssi_db.cpp
			// ssi_db_add_item lines 304-308). We do the same: when the client sends
			// a pending-tagged item but RequiresAuthorization returns false (auth was
			// already granted), strip the tag and treat the item as a normal add.
			name:     "ICQ user re-upserts ICQ buddy with pending tag after authorization already granted: strip pending tag",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x08_FeedbagInsertItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "990011",
							TLVLBlock: wire.TLVLBlock{
								TLVList: wire.TLVList{
									wire.NewTLVBE(wire.FeedbagAttributesPending, []byte{}),
								},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{
							owner:     state.NewIdentScreenName("990011"),
							requester: state.NewIdentScreenName("100001"),
							result:    false, // already authorized
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							// pending TLV must be stripped before storage
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "990011",
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("990011"),
							result:     nil,
						},
					},
				},
				buddyAddedNotifierDeduperParams: buddyAddedNotifierDeduperParams{
					hasBuddyAddedNotificationParams: hasBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("990011"), result: false},
					},
					recordBuddyAddedNotificationParams: recordBuddyAddedNotificationParams{
						{granter: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("990011")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagInsertItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "990011",
											TLVLBlock: wire.TLVLBlock{
												TLVList: wire.TLVList{},
											},
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("100001"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("990011"),
							},
						},
					},
				},
			},
			expectOutput: nil,
			expectICBM:   true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: "990011",
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         100001,
							MessageType: wire.ICBMMsgTypeAdded,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tc.mockParams.feedbagUpsertParams {
				feedbagManager.EXPECT().
					FeedbagUpsert(matchContext(), params.screenName, params.items).
					Return(nil)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tc.mockParams.relayToScreenNameParams {
				if matcherFn, ok := params.message.Body.(func(val any) bool); ok {
					messageRelayer.EXPECT().
						RelayToScreenName(matchContext(), params.screenName, mock.MatchedBy(func(message wire.SNACMessage) bool {
							return params.message.Frame == message.Frame &&
								matcherFn(message.Body)
						}))
				} else {
					messageRelayer.EXPECT().
						RelayToScreenName(matchContext(), params.screenName, params.message)
				}
			}
			for _, params := range tc.mockParams.relayToOtherInstancesParams {
				messageRelayer.EXPECT().
					RelayToOtherInstances(mock.Anything, mock.Anything, params.message)
			}
			for _, params := range tc.mockParams.relayToSelfParams {
				if matcherFn, ok := params.message.Body.(func(val any) bool); ok {
					messageRelayer.EXPECT().
						RelayToSelf(mock.Anything, mock.Anything, mock.MatchedBy(func(message wire.SNACMessage) bool {
							return params.message.Frame == message.Frame &&
								matcherFn(message.Body)
						}))
				} else {
					messageRelayer.EXPECT().
						RelayToSelf(mock.Anything, mock.Anything, params.message)
				}
			}
			bartItemManager := newMockBARTItemManager(t)
			for _, params := range tc.mockParams.bartItemManagerRetrieveParams {
				bartItemManager.EXPECT().
					BARTItem(matchContext(), params.itemHash).
					Return(params.result, nil)
			}
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tc.mockParams.broadcastBuddyArrivedParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName(params.screenName.String()), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
						return userInfo.ScreenName == params.screenName.String()
					})).
					Return(params.err)
			}
			for _, params := range tc.mockParams.broadcastVisibilityParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastVisibility(mock.Anything, matchSession(params.from), params.filter, true).
					Return(params.err)
			}
			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tc.mockParams.recordPreAuthParams {
				contactPreAuth.EXPECT().RecordPreAuth(matchContext(), params.owner, params.buddy).Return(params.err)
			}
			for _, params := range tc.mockParams.requiresAuthorizationParams {
				contactPreAuth.EXPECT().RequiresAuthorization(matchContext(), params.owner, params.requester).Return(params.result, params.err)
			}
			buddyAddedDeduper := newMockBuddyAddedNotifierDeduper(t)
			for _, params := range tc.mockParams.hasBuddyAddedNotificationParams {
				buddyAddedDeduper.EXPECT().
					HasBuddyAddedNotification(matchContext(), params.granter, params.requester).
					Return(params.result, params.err)
			}
			for _, params := range tc.mockParams.recordBuddyAddedNotificationParams {
				buddyAddedDeduper.EXPECT().
					RecordBuddyAddedNotification(matchContext(), params.granter, params.requester).
					Return(params.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}
			icbmSender := func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
				if !tc.expectICBM {
					t.Fatalf("unexpected icbmSender call")
				}
				wantBody := tc.wantICBMBody
				wantBody.Cookie = 0
				haveBody := inBody
				haveBody.Cookie = 0
				assert.Equal(t, wantBody, haveBody)
				return nil, nil
			}
			svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, bartItemManager, nil, sessionRetriever, contactPreAuth, nil, buddyAddedDeduper, nil)
			svc.buddyBroadcaster = buddyUpdateBroadcaster
			svc.icbmSender = icbmSender
			output, err := svc.UpsertItem(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x13_0x08_FeedbagInsertItem).Items)
			assert.NoError(t, err)
			assert.Equal(t, tc.expectOutput, output)

			if tc.instanceMatch != nil {
				tc.instanceMatch(tc.instance)
			}
		})
	}
}

func TestFeedbagService_DeleteItem(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user adding to feedbag
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from the client to the server
		inputSNAC wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectOutput is the SNAC sent from the server to client
		expectOutput *wire.SNACMessage
		// checkInstance validates instance state after the call
		checkInstance func(*testing.T, *state.SessionInstance)
	}{
		{
			name:     "delete buddies",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagDeleteItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIdBuddy,
							Name:    "buddy2",
						},
						{
							ClassID: wire.FeedbagClassIdGroup,
							Name:    "group",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagDeleteParams: feedbagDeleteParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    "buddy2",
								},
								{
									ClassID: wire.FeedbagClassIdGroup,
									Name:    "group",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagDeleteItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIdBuddy,
											Name:    "buddy2",
										},
										{
											ClassID: wire.FeedbagClassIdGroup,
											Name:    "group",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name:     "delete ignored users",
			instance: newTestInstance("me"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagDeleteItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
					Items: []wire.FeedbagItem{
						{
							ClassID: wire.FeedbagClassIdIgnoreList,
							Name:    "buddy1",
						},
						{
							ClassID: wire.FeedbagClassIdIgnoreList,
							Name:    "buddy2",
						},
						{
							ClassID: wire.FeedbagClassIdGroup,
							Name:    "group",
						},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagDeleteParams: feedbagDeleteParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdIgnoreList,
									Name:    "buddy1",
								},
								{
									ClassID: wire.FeedbagClassIdIgnoreList,
									Name:    "buddy2",
								},
								{
									ClassID: wire.FeedbagClassIdGroup,
									Name:    "group",
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from: state.NewIdentScreenName("me"),
							filter: []state.IdentScreenName{
								state.NewIdentScreenName("buddy1"),
								state.NewIdentScreenName("buddy2"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagDeleteItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
									Items: []wire.FeedbagItem{
										{
											ClassID: wire.FeedbagClassIdIgnoreList,
											Name:    "buddy1",
										},
										{
											ClassID: wire.FeedbagClassIdIgnoreList,
											Name:    "buddy2",
										},
										{
											ClassID: wire.FeedbagClassIdGroup,
											Name:    "group",
										},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000, 0x0000, 0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
		},
		{
			name: "defer visibility during notify txn",
			instance: func() *state.SessionInstance {
				inst := newTestInstance("me")
				inst.BeginNotifyTxn()
				return inst
			}(),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagDeleteItem,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
					Items: []wire.FeedbagItem{
						{ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
					},
				},
			},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagDeleteParams: feedbagDeleteParams{
						{
							screenName: state.NewIdentScreenName("me"),
							items: []wire.FeedbagItem{
								{ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToOtherInstancesParams: relayToOtherInstancesParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagDeleteItem,
									RequestID: wire.ReqIDFromServer,
								},
								Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
									Items: []wire.FeedbagItem{
										{ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
									},
								},
							},
						},
					},
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("me"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagStatus,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x13_0x0E_FeedbagStatus{
									Results: []uint16{0x0000},
								},
							},
						},
					},
				},
			},
			expectOutput: nil,
			checkInstance: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.InNotifyTxn())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tc.mockParams.feedbagDeleteParams {
				feedbagManager.EXPECT().
					FeedbagDelete(matchContext(), params.screenName, params.items).
					Return(nil)
			}
			buddyUpdateBroadcast := newMockbuddyBroadcaster(t)
			for _, params := range tc.mockParams.broadcastVisibilityParams {
				buddyUpdateBroadcast.EXPECT().
					BroadcastVisibility(mock.Anything, matchSession(params.from), params.filter, true).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tc.mockParams.relayToOtherInstancesParams {
				messageRelayer.EXPECT().
					RelayToOtherInstances(mock.Anything, mock.Anything, params.message)
			}
			for _, params := range tc.mockParams.relayToSelfParams {
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, mock.Anything, params.message)
			}

			svc := FeedbagService{
				buddyBroadcaster: buddyUpdateBroadcast,
				feedbagManager:   feedbagManager,
				messageRelayer:   messageRelayer,
			}
			output, err := svc.DeleteItem(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x13_0x0A_FeedbagDeleteItem))
			assert.NoError(t, err)
			assert.Equal(t, output, tc.expectOutput)

			if tc.checkInstance != nil {
				tc.checkInstance(t, tc.instance)
			}
		})
	}
}

func TestFeedbagService_Use(t *testing.T) {
	tests := []struct {
		// name is the name of the test
		name string
		// instance is the user's session
		instance *state.SessionInstance
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// checkSession validates session and instance state after the call
		checkSession func(*testing.T, *state.SessionInstance)
		// wantErr indicates an error is expected
		wantErr error
	}{
		{
			name:     "enable user's feedbag, no feedbag buddy params item",
			instance: newTestInstance("me"),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
				assert.False(t, instance.Session().TypingEventsEnabled())
			},
		},
		{
			name:     "enable user's feedbag and set typing events disabled",
			instance: newTestInstance("me"),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.SetBuddyPref(nil, wire.FeedbagBuddyPrefsDiscloseTyping, false),
									},
								},
							},
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
				assert.False(t, instance.Session().TypingEventsEnabled())
			},
		},
		{
			name:     "enable user's feedbag and set typing events enabled",
			instance: newTestInstance("me"),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddyPrefs,
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.SetBuddyPref(nil, wire.FeedbagBuddyPrefsDiscloseTyping, true),
									},
								},
							},
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
				assert.True(t, instance.Session().TypingEventsEnabled())
			},
		},
		{
			name:     "ICQBasic client, feedbag use before ClientOnline does not broadcast presence",
			instance: newTestInstance("me", sessClientID("ICQBasic")),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
			},
		},
		{
			name:     "non-ICQBasic client, feedbag use after ClientOnline does not broadcast presence",
			instance: newTestInstance("me", sessOptSignonComplete),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
			},
		},
		{
			name:     "ICQBasic client, feedbag use after ClientOnline broadcasts presence",
			instance: newTestInstance("me", sessOptSignonComplete, sessClientID("ICQBasic")),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
						},
					},
				},
			},
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
			},
		},
		{
			name:     "ICQBasic client, feedbag use after ClientOnline, BroadcastVisibility fails",
			instance: newTestInstance("me", sessOptSignonComplete, sessClientID("ICQBasic")),
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					useParams: useParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
					feedbagParams: feedbagParams{
						{
							screenName: state.NewIdentScreenName("me"),
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             state.NewIdentScreenName("me"),
							filter:           nil,
							doSendDepartures: false,
							err:              assert.AnError,
						},
					},
				},
			},
			wantErr: assert.AnError,
			checkSession: func(t *testing.T, instance *state.SessionInstance) {
				assert.True(t, instance.Session().UsesFeedbag())
				assert.True(t, instance.FeedbagActive())
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tt.mockParams.useParams {
				feedbagManager.EXPECT().
					UseFeedbag(matchContext(), params.screenName).
					Return(nil)
			}
			for _, params := range tt.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, nil)
			}

			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastVisibilityParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastVisibility(matchContext(), matchSession(params.from), params.filter, params.doSendDepartures).
					Return(params.err)
			}

			svc := NewFeedbagService(slog.Default(), nil, feedbagManager, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.buddyBroadcaster = buddyUpdateBroadcaster

			haveErr := svc.Use(context.Background(), tt.instance)
			assert.ErrorIs(t, haveErr, tt.wantErr)
			if tt.checkSession != nil {
				tt.checkSession(t, tt.instance)
			}
		})
	}
}

func TestFeedbagService_RequestAuthorizeToHost(t *testing.T) {
	authReqSender := state.User{
		ICQInfo: state.ICQInfo{
			Basic: state.ICQBasicInfo{
				Nickname:     "CoolNickname",
				FirstName:    "Alice",
				LastName:     "Smith",
				EmailAddress: "alice@example.com",
				PublishEmail: true,
			},
		},
	}
	authReqSenderHiddenEmail := authReqSender
	authReqSenderHiddenEmail.ICQInfo.Basic.PublishEmail = false

	tests := []struct {
		// name is the unit test name
		name string
		// instance is the client session
		instance *state.SessionInstance
		// inSNAC is the SNAC message sent by the client
		inSNAC wire.SNACMessage
		// buddySess is the online session for the recipient, or nil if offline
		buddySess *state.Session
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
		// expectOutput is the expected SNAC passed to icbmSender
		expectOutput wire.SNACMessage
		// expectICBM is true when RequestAuthorizeToHost should route via icbmSender
		expectICBM bool
	}{
		{
			name:     "recipient is online with feedbag, relay authorization request",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me.",
				},
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(state.NewIdentScreenName("100002"))
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100002"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRequestAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x19_FeedbagRequestAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: "100001",
									Reason:     "please add me.",
								},
							},
						},
					},
				},
			},
			expectICBM: false,
		},
		{
			name:     "ICQ 5 authorization failure workaround: remove periods following first from reason",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "Please authorize my request and add me to your Contact List. yuki.tanaka ICQ#: 123405",
				},
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(state.NewIdentScreenName("100002"))
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100002"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRequestAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x19_FeedbagRequestAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: "100001",
									Reason:     "Please authorize my request and add me to your Contact List. yukitanaka ICQ#: 123405",
								},
							},
						},
					},
				},
			},
			expectICBM: false,
		},
		{
			name:     "recipient is offline, send authorization request via ICBM",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			buddySess: nil,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("100002"), result: false},
					},
				},
				userManagerParams: userManagerParams{
					getUserParams: getUserParams{
						{screenName: state.NewIdentScreenName("100001"), result: &authReqSender, err: nil},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "100002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message: fmt.Sprintf("%s\xFE%s\xFE%s\xFE%s\xFE%d\xFE%s",
									authReqSender.ICQInfo.Basic.Nickname,
									authReqSender.ICQInfo.Basic.FirstName,
									authReqSender.ICQInfo.Basic.LastName,
									authReqSender.ICQInfo.Basic.EmailAddress,
									1,
									utf8ToLatin1("please add me"),
								),
							}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name:     "unpublished email is left out of the authorization request",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			buddySess: nil,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("100002"), result: false},
					},
				},
				userManagerParams: userManagerParams{
					getUserParams: getUserParams{
						{screenName: state.NewIdentScreenName("100001"), result: &authReqSenderHiddenEmail, err: nil},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "100002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message: fmt.Sprintf("%s\xFE%s\xFE%s\xFE%s\xFE%d\xFE%s",
									authReqSender.ICQInfo.Basic.Nickname,
									authReqSender.ICQInfo.Basic.FirstName,
									authReqSender.ICQInfo.Basic.LastName,
									"",
									1,
									utf8ToLatin1("please add me"),
								),
							}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name:     "recipient is online without feedbag, send authorization request via ICBM",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(state.NewIdentScreenName("100002"))
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("100002"), result: false},
					},
				},
				userManagerParams: userManagerParams{
					getUserParams: getUserParams{
						{screenName: state.NewIdentScreenName("100001"), result: &authReqSender, err: nil},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "100002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message: fmt.Sprintf("%s\xFE%s\xFE%s\xFE%s\xFE%d\xFE%s",
									authReqSender.ICQInfo.Basic.Nickname,
									authReqSender.ICQInfo.Basic.FirstName,
									authReqSender.ICQInfo.Basic.LastName,
									authReqSender.ICQInfo.Basic.EmailAddress,
									1,
									utf8ToLatin1("please add me"),
								),
							}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name:     "recipient is offline, sender requires pre-authorization, send request with authorized=0",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			buddySess: nil,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("100002"), result: true},
					},
				},
				userManagerParams: userManagerParams{
					getUserParams: getUserParams{
						{screenName: state.NewIdentScreenName("100001"), result: &authReqSender, err: nil},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "100002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message: fmt.Sprintf("%s\xFE%s\xFE%s\xFE%s\xFE%d\xFE%s",
									authReqSender.ICQInfo.Basic.Nickname,
									authReqSender.ICQInfo.Basic.FirstName,
									authReqSender.ICQInfo.Basic.LastName,
									authReqSender.ICQInfo.Basic.EmailAddress,
									0,
									utf8ToLatin1("please add me"),
								),
							}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name:     "icbmSender returns error",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			buddySess: nil,
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					requiresAuthorizationParams: requiresAuthorizationParams{
						{owner: state.NewIdentScreenName("100001"), requester: state.NewIdentScreenName("100002"), result: false},
					},
				},
				userManagerParams: userManagerParams{
					getUserParams: getUserParams{
						{screenName: state.NewIdentScreenName("100001"), result: &authReqSender, err: nil},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
					ChannelID:  wire.ICBMChannelICQ,
					ScreenName: "100002",
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
								UIN:         100001,
								MessageType: wire.ICBMMsgTypeAuthReq,
								Message: fmt.Sprintf("%s\xFE%s\xFE%s\xFE%s\xFE%d\xFE%s",
									authReqSender.ICQInfo.Basic.Nickname,
									authReqSender.ICQInfo.Basic.FirstName,
									authReqSender.ICQInfo.Basic.LastName,
									authReqSender.ICQInfo.Basic.EmailAddress,
									1,
									utf8ToLatin1("please add me"),
								),
							}),
							wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
						},
					},
				},
			},
			wantErr:    assert.AnError,
			expectICBM: true,
		},
		{
			name:     "recipient blocks sender, request is dropped",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("100001"),
							them:   state.NewIdentScreenName("100002"),
							result: state.Relationship{BlocksYou: true},
						},
					},
				},
			},
		},
		{
			name:     "sender blocks recipient, request is dropped",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     state.NewIdentScreenName("100001"),
							them:   state.NewIdentScreenName("100002"),
							result: state.Relationship{YouBlock: true},
						},
					},
				},
			},
		},
		{
			name:     "relationship lookup fails",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     "please add me",
				},
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
							err:  assert.AnError,
						},
					},
				},
			},
			wantErr: assert.AnError,
		},
		{
			name:     "reason over the length limit, request is dropped",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     strings.Repeat("a", maxAuthReasonLen+1),
				},
			},
		},
		{
			name:     "reason at the length limit, relay authorization request",
			instance: newTestInstance("100001", sessOptUIN(100001)),
			inSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagRequestAuthorizeToHost,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost{
					ScreenName: "100002",
					Reason:     strings.Repeat("a", maxAuthReasonLen),
				},
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(state.NewIdentScreenName("100002"))
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("100001"),
							them: state.NewIdentScreenName("100002"),
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("100002")},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100002"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRequestAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x19_FeedbagRequestAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: "100001",
									Reason:     strings.Repeat("a", maxAuthReasonLen),
								},
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().RetrieveSession(params.screenName).Return(tt.buddySess)
			}
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, params := range tt.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().Relationship(matchContext(), params.me, params.them).Return(params.result, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}

			icbmSender := func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
				if !tt.expectICBM {
					t.Fatalf("unexpected icbmSender call")
				}
				assert.Equal(t, tt.expectOutput.Frame, inFrame)
				assert.Equal(t, tt.instance, instance)
				wantBody := tt.expectOutput.Body.(wire.SNAC_0x04_0x06_ICBMChannelMsgToHost)
				assert.Equal(t, wantBody, inBody)
				return nil, tt.wantErr
			}

			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tt.mockParams.requiresAuthorizationParams {
				contactPreAuth.EXPECT().
					RequiresAuthorization(matchContext(), params.owner, params.requester).
					Return(params.result, params.err)
			}

			userManager := newMockUserManager(t)
			for _, params := range tt.mockParams.userManagerParams.getUserParams {
				userManager.EXPECT().
					User(matchContext(), params.screenName).
					Return(params.result, params.err)
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, nil, nil, relationshipFetcher, sessionRetriever, contactPreAuth, userManager, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.icbmSender = icbmSender

			haveErr := svc.RequestAuthorizeToHost(
				context.Background(),
				tt.instance,
				tt.inSNAC.Frame,
				tt.inSNAC.Body.(wire.SNAC_0x13_0x18_FeedbagRequestAuthorizationToHost),
			)
			assert.ErrorIs(t, haveErr, tt.wantErr)
		})
	}
}

func TestFeedbagService_RespondAuthorizeToHost(t *testing.T) {
	wantICBMFrame := wire.SNACFrame{
		FoodGroup: wire.ICBM,
		SubGroup:  wire.ICBMChannelMsgToHost,
	}
	granter := state.NewIdentScreenName("100001")
	requester := state.NewIdentScreenName("100003")
	tests := []struct {
		// name is the unit test name
		name string
		// granterSess is the session instance of the user who accepts / rejects authorization
		granterSess *state.SessionInstance
		// requesterSess is the session instance of the user who requested authorization
		requesterSess *state.Session
		// bodyIn is the SNAC body sent by the client
		bodyIn wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectICBM is true when the response is sent via ICBM rather than Feebdag SNACs
		expectICBM bool
		// wantHostSNAC is the expected ICBM body when expectICBM is true
		wantHostSNAC wire.SNAC_0x04_0x06_ICBMChannelMsgToHost
		// dropped is true when the response is discarded before the
		// requester's session is looked up
		dropped bool
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:          "requester offline: requester receives auth OK",
			granterSess:   newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			requesterSess: nil, // offline
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   1,
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: granter, buddy: requester},
					},
				},
			},
			expectICBM: true,
			wantHostSNAC: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: requester.String(),
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         granter.UIN(),
							MessageType: wire.ICBMMsgTypeAuthOK,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:          "requester offline: requester receives auth deny",
			granterSess:   newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			requesterSess: nil, // offline
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     "I don't know you!",
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester},
					},
				},
			},
			expectICBM: true,
			wantHostSNAC: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: requester.String(),
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         granter.UIN(),
							MessageType: wire.ICBMMsgTypeAuthDeny,
							Message:     "I don't know you!",
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:        "requester online: requester is pre-authorized",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			requesterSess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(requester)
				s.SetUsesFeedbag()
				return s
			}(),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   1,
				Reason:     "welcome",
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: granter, buddy: requester},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: requester, results: []wire.FeedbagItem{}},
					},
				},
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester, result: state.Relationship{}},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagPreAuthorizedBuddy,
								},
								Body: wire.SNAC_0x13_0x15_FeedbagPreAuthorizedBuddy{
									ScreenName: granter.String(),
									Message:    "welcome",
									Flags:      0,
								},
							},
						},
					},
				},
			},
		},
		{
			name:        "requester online: pending auth is finalized",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			requesterSess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(requester)
				s.SetUsesFeedbag()
				return s
			}(),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   1,
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: granter, buddy: requester},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: requester,
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    granter.String(),
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesPending, []byte{}),
										},
									},
								},
							},
						},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						// slices.DeleteFunc returns an empty non-nil slice after removing the pending tag
						{
							screenName: requester,
							items: []wire.FeedbagItem{
								{ClassID: wire.FeedbagClassIdBuddy, Name: granter.String(), TLVLBlock: wire.TLVLBlock{TLVList: wire.TLVList{}}},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: granter,
							result: func() *state.Session {
								s := state.NewSession()
								s.SetIdentScreenName(granter)
								s.SetUsesFeedbag()
								s.AddInstance()
								return s
							}(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: granter,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagBuddyAdded,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1C_FeedbagBuddyAdded{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(4)),
										},
									},
									ScreenName: requester.String(),
								},
							},
						},
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagUpdateItem,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{ClassID: wire.FeedbagClassIdBuddy, Name: granter.String(), TLVLBlock: wire.TLVLBlock{TLVList: wire.TLVList{}}},
									},
								},
							},
						},
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRespondAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1B_FeedbagRespondAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: granter.String(),
									Accepted:   1,
								},
							},
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{
							from:             granter,
							filter:           []state.IdentScreenName{requester},
							doSendDepartures: false,
						},
					},
				},
			},
		},
		{
			name:        "requester online, granter offline: pending auth is finalized",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   1,
			},
			requesterSess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(requester)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: granter, buddy: requester},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: requester,
							results: []wire.FeedbagItem{
								{
									ClassID: wire.FeedbagClassIdBuddy,
									Name:    granter.String(),
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagAttributesPending, []byte{}),
										},
									},
								},
							},
						},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{
							screenName: requester,
							items: []wire.FeedbagItem{
								{ClassID: wire.FeedbagClassIdBuddy, Name: granter.String(), TLVLBlock: wire.TLVLBlock{TLVList: wire.TLVList{}}},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: granter, result: nil},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagUpdateItem,
								},
								Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
									Items: []wire.FeedbagItem{
										{ClassID: wire.FeedbagClassIdBuddy, Name: granter.String(), TLVLBlock: wire.TLVLBlock{TLVList: wire.TLVList{}}},
									},
								},
							},
						},
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRespondAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1B_FeedbagRespondAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: granter.String(),
									Accepted:   1,
								},
							},
						},
					},
				},
			},
			expectICBM: true,
			wantHostSNAC: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: granter.String(),
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         requester.UIN(),
							MessageType: wire.ICBMMsgTypeAdded,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name:        "requester online: requester is denied",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     "I don't know you!",
			},
			requesterSess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(requester)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: requester,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRespondAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1B_FeedbagRespondAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: granter.String(),
									Accepted:   0,
									Reason:     "I don't know you!",
								},
							},
						},
					},
				},
			},
		},
		{
			name:        "requester blocks granter: deny is dropped",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     "I don't know you!",
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester, result: state.Relationship{BlocksYou: true}},
					},
				},
			},
			dropped: true,
		},
		{
			name:        "granter blocks requester: deny is dropped",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     "I don't know you!",
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester, result: state.Relationship{YouBlock: true}},
					},
				},
			},
			dropped: true,
		},
		{
			name:        "deny: relationship lookup fails",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     "I don't know you!",
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: granter, them: requester, err: assert.AnError},
					},
				},
			},
			dropped: true,
			wantErr: assert.AnError,
		},
		{
			name:        "deny: reason over the length limit is dropped",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   0,
				Reason:     strings.Repeat("a", maxAuthReasonLen+1),
			},
			dropped: true,
		},
		{
			name:        "accept: reason over the length limit is dropped",
			granterSess: newTestInstance(state.DisplayScreenName(granter.String()), sessOptUIN(granter.UIN())),
			bodyIn: wire.SNAC_0x13_0x1A_FeedbagRespondAuthorizeToHost{
				ScreenName: requester.String(),
				Accepted:   1,
				Reason:     strings.Repeat("a", maxAuthReasonLen+1),
			},
			dropped: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			if !tt.dropped {
				sessionRetriever.EXPECT().
					RetrieveSession(state.NewIdentScreenName(tt.bodyIn.ScreenName)).
					Return(tt.requesterSess)
			}
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().RetrieveSession(params.screenName).Return(params.result)
			}

			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tt.mockParams.recordPreAuthParams {
				contactPreAuth.EXPECT().RecordPreAuth(matchContext(), params.owner, params.buddy).Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}

			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tt.mockParams.feedbagParams {
				feedbagManager.EXPECT().Feedbag(matchContext(), params.screenName).Return(params.results, params.err)
			}
			for _, params := range tt.mockParams.feedbagUpsertParams {
				feedbagManager.EXPECT().FeedbagUpsert(matchContext(), params.screenName, params.items).Return(nil)
			}

			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, params := range tt.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().Relationship(matchContext(), params.me, params.them).Return(params.result, params.err)
			}

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastVisibilityParams {
				buddyBroadcaster.EXPECT().
					BroadcastVisibility(mock.Anything, matchSession(params.from), params.filter, params.doSendDepartures).
					Return(params.err)
			}

			var icbmCallCount int
			icbmSender := func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
				icbmCallCount++
				if !tt.expectICBM {
					t.Fatalf("unexpected icbmSender call")
				}
				assert.Equal(t, wantICBMFrame, inFrame)
				wantBody := tt.wantHostSNAC
				wantBody.Cookie = 0
				haveBody := inBody
				haveBody.Cookie = 0
				assert.Equal(t, wantBody, haveBody)
				return nil, tt.wantErr
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, relationshipFetcher, sessionRetriever, contactPreAuth, nil, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.buddyBroadcaster = buddyBroadcaster
			svc.icbmSender = icbmSender

			haveErr := svc.RespondAuthorizeToHost(context.Background(), tt.granterSess.IdentScreenName(), wire.SNACFrame{}, tt.bodyIn)
			assert.ErrorIs(t, haveErr, tt.wantErr)
			if tt.expectICBM {
				assert.Equal(t, 1, icbmCallCount, "expected icbmSender to be called exactly once")
			} else {
				assert.Equal(t, 0, icbmCallCount, "expected icbmSender not to be called")
			}
		})
	}
}

func TestFeedbagService_PreAuthorizeBuddy(t *testing.T) {
	alice := newTestInstance("100001", sessOptUIN(100001))
	buddySN := state.NewIdentScreenName("100002")
	wantICBMFrame := wire.SNACFrame{
		FoodGroup: wire.ICBM,
		SubGroup:  wire.ICBMChannelMsgToHost,
	}
	wantICBMBody := wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
		ChannelID:  wire.ICBMChannelICQ,
		ScreenName: buddySN.String(),
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
					UIN:         100001,
					MessageType: wire.ICBMMsgTypeAuthOK,
				}),
				wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
			},
		},
	}

	tests := []struct {
		// name is the unit test name
		name string
		// inFrame is the SNAC frame sent by the client
		inFrame wire.SNACFrame
		// inBody is the SNAC body sent by the client
		inBody wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy
		// buddySess is the online session for the pre-authorized buddy, or nil
		// if the buddy is offline
		buddySess *state.Session
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantOut is the SNAC sent from the server to the client
		wantOut *wire.SNACMessage
		// wantErr is the expected error
		wantErr error
		// expectICBM is true when PreAuthorizeBuddy should send SNAC(0x04,0x06) auth OK
		expectICBM bool
	}{
		{
			name:    "rejects self with FeedbagErr",
			inFrame: wire.SNACFrame{RequestID: 0xabc},
			inBody:  wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{ScreenName: "100001"},
			wantOut: &wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagErr,
					RequestID: 0xabc,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotSupportedByHost,
				},
			},
			expectICBM: false,
		},
		{
			name:   "unknown buddy user",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{ScreenName: buddySN.String()},
			mockParams: mockParams{
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
							result:     nil,
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
							err:   state.ErrNoUser,
						},
					},
				},
			},
			expectICBM: false,
		},
		{
			name:   "RecordPreAuth error",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{ScreenName: buddySN.String()},
			mockParams: mockParams{
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
							result:     nil,
						},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
							err:   assert.AnError,
						},
					},
				},
			},
			wantErr:    assert.AnError,
			expectICBM: false,
		},
		{
			name: "offline buddy: records grant, sends ICBM auth OK",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{
				ScreenName: buddySN.String(),
				Message:    "hi",
			},
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
							result:     nil,
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name:   "online no feedbag: sends ICBM auth OK",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{ScreenName: buddySN.String()},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(buddySN)
				return s
			}(),
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: buddySN,
							results:    []wire.FeedbagItem{},
						},
					},
				},
			},
			expectICBM: true,
		},
		{
			name: "online feedbag YouBlock: no relay",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{
				ScreenName: buddySN.String(),
				Message:    "note",
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(buddySN)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: buddySN,
							results:    []wire.FeedbagItem{},
						},
					},
				},
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     alice.IdentScreenName(),
							them:   buddySN,
							result: state.Relationship{BlocksYou: true},
						},
					},
				},
			},
			expectICBM: false,
		},
		{
			name: "online feedbag relays PreAuthorizedBuddy",
			inBody: wire.SNAC_0x13_0x14_FeedbagPreAuthorizeBuddy{
				ScreenName: buddySN.String(),
				Message:    "added you",
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(buddySN)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{
							owner: alice.IdentScreenName(),
							buddy: buddySN,
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: buddySN,
						},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{
							screenName: buddySN,
							results:    []wire.FeedbagItem{},
						},
					},
				},
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:     alice.IdentScreenName(),
							them:   buddySN,
							result: state.Relationship{BlocksYou: false},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: buddySN,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagPreAuthorizedBuddy,
								},
								Body: wire.SNAC_0x13_0x15_FeedbagPreAuthorizedBuddy{
									ScreenName: "100001",
									Message:    "added you",
									Flags:      0,
								},
							},
						},
					},
				},
			},
			expectICBM: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tt.mockParams.recordPreAuthParams {
				contactPreAuth.EXPECT().RecordPreAuth(matchContext(), params.owner, params.buddy).Return(params.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().RetrieveSession(params.screenName).Return(tt.buddySess)
			}
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tt.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, params.err)
			}
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, params := range tt.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().Relationship(matchContext(), params.me, params.them).Return(params.result, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}

			icbmSender := func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
				if !tt.expectICBM {
					t.Fatalf("unexpected icbmSender call")
				}
				assert.Equal(t, wantICBMFrame, inFrame)
				assert.Equal(t, alice.IdentScreenName(), instance.IdentScreenName())
				assert.Equal(t, wantICBMBody.ChannelID, inBody.ChannelID)
				assert.Equal(t, wantICBMBody.ScreenName, inBody.ScreenName)
				assert.Equal(t, wantICBMBody.TLVRestBlock, inBody.TLVRestBlock)
				assert.NotZero(t, inBody.Cookie)
				return nil, nil
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, relationshipFetcher, sessionRetriever, contactPreAuth, nil, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.icbmSender = icbmSender

			out, err := svc.PreAuthorizeBuddy(context.Background(), alice, tt.inFrame, tt.inBody)
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantOut, out)
		})
	}
}

func TestFeedbagService_RemoveMe(t *testing.T) {
	me := state.NewIdentScreenName("100001")
	target := state.NewIdentScreenName("100002")

	// group returns a group item whose order lists memberIDs. Each call
	// returns a new item because RemoveOrderMembers edits TLVs in place.
	group := func(groupID uint16, memberIDs ...uint16) wire.FeedbagItem {
		g := wire.FeedbagItem{ClassID: wire.FeedbagClassIdGroup, GroupID: groupID, Name: fmt.Sprintf("group%d", groupID)}
		g.Append(wire.NewTLVBE(wire.FeedbagAttributesOrder, memberIDs))
		return g
	}
	// groupWithout returns group(groupID, memberIDs...) with removed taken
	// out of its order.
	groupWithout := func(groupID uint16, memberIDs []uint16, removed ...uint16) wire.FeedbagItem {
		g := group(groupID, memberIDs...)
		g.RemoveOrderMembers(removed...)
		return g
	}
	buddy := func(name string, groupID, itemID uint16) wire.FeedbagItem {
		return wire.FeedbagItem{ClassID: wire.FeedbagClassIdBuddy, Name: name, GroupID: groupID, ItemID: itemID}
	}
	myPermit := wire.FeedbagItem{ClassID: wire.FeedbagClassIDPermit, Name: me.String(), ItemID: 30}
	myDeny := wire.FeedbagItem{ClassID: wire.FeedbagClassIDDeny, Name: me.String(), ItemID: 31}

	deleteItemMsg := func(items ...wire.FeedbagItem) wire.SNACMessage {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagDeleteItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{Items: items},
		}
	}
	updateItemMsg := func(items ...wire.FeedbagItem) wire.SNACMessage {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagUpdateItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{Items: items},
		}
	}
	targetOnline := newTestInstance("100002", sessOptFeedbagEnabled).Session()
	targetNoFeedbag := newTestInstance("100002").Session()

	tests := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user sending the request
		instance *state.SessionInstance
		// inBody is the SNAC body sent by the client
		inBody wire.SNAC_0x13_0x16_FeedbagRemoveMe
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:     "remove me from one group, target online",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10, 11), buddy("100003", 1, 11), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10, 11}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: targetOnline},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{screenName: target, message: deleteItemMsg(buddy("100001", 1, 10))},
						{screenName: target, message: updateItemMsg(groupWithout(1, []uint16{10, 11}, 10))},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{from: target, filter: []state.IdentScreenName{me}, doSendDepartures: true},
					},
				},
			},
		},
		{
			name:     "remove me from two groups, leave permit and deny entries",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{
							group(1, 10), group(2, 20, 21), group(3, 30),
							buddy("100001", 1, 10), myPermit, myDeny, buddy("100001", 2, 20), buddy("100003", 2, 21),
						}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{
							groupWithout(1, []uint16{10}, 10), groupWithout(2, []uint16{20, 21}, 20),
						}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10), buddy("100001", 2, 20)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: targetOnline},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{screenName: target, message: deleteItemMsg(buddy("100001", 1, 10), buddy("100001", 2, 20))},
						{screenName: target, message: updateItemMsg(
							groupWithout(1, []uint16{10}, 10), groupWithout(2, []uint16{20, 21}, 20),
						)},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{from: target, filter: []state.IdentScreenName{me}, doSendDepartures: true},
					},
				},
			},
		},
		{
			name:     "AIM sender matches normalized buddy name, target name not normalized",
			instance: newTestInstance("Mike Smith"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: "Target User"},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: state.NewIdentScreenName("targetuser"), results: []wire.FeedbagItem{group(1, 10), buddy("mikesmith", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: state.NewIdentScreenName("targetuser"), items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: state.NewIdentScreenName("targetuser"), items: []wire.FeedbagItem{buddy("mikesmith", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: state.NewIdentScreenName("targetuser"), result: nil},
					},
				},
			},
		},
		{
			name:     "target offline: delete and reorder only",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: nil},
					},
				},
			},
		},
		{
			name:     "target online without feedbag: no feedbag SNACs, presence updated",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: targetNoFeedbag},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{from: target, filter: []state.IdentScreenName{me}, doSendDepartures: true},
					},
				},
			},
		},
		{
			name:     "buddy has no parent group: no group update",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: targetOnline},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{screenName: target, message: deleteItemMsg(buddy("100001", 1, 10))},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{from: target, filter: []state.IdentScreenName{me}, doSendDepartures: true},
					},
				},
			},
		},
		{
			name:     "presence broadcast error is not returned",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: target, result: targetNoFeedbag},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastVisibilityParams: broadcastVisibilityParams{
						{from: target, filter: []state.IdentScreenName{me}, doSendDepartures: true, err: assert.AnError},
					},
				},
			},
		},
		{
			name:     "not on target's buddy list",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 11), buddy("100003", 1, 11), myPermit, myDeny}},
					},
				},
			},
		},
		{
			name:     "target is self",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: "100001"},
		},
		{
			name:     "target is self, different formatting",
			instance: newTestInstance("Mike Smith"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: "mikesmith"},
		},
		{
			name:     "feedbag fetch error",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, err: assert.AnError},
					},
				},
			},
			wantErr: assert.AnError,
		},
		{
			name:     "group upsert error",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}, err: assert.AnError},
					},
				},
			},
			wantErr: assert.AnError,
		},
		{
			name:     "feedbag delete error",
			instance: newTestInstance("100001"),
			inBody:   wire.SNAC_0x13_0x16_FeedbagRemoveMe{ScreenName: target.String()},
			mockParams: mockParams{
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: target, results: []wire.FeedbagItem{group(1, 10), buddy("100001", 1, 10)}},
					},
					feedbagUpsertParams: feedbagUpsertParams{
						{screenName: target, items: []wire.FeedbagItem{groupWithout(1, []uint16{10}, 10)}},
					},
					feedbagDeleteParams: feedbagDeleteParams{
						{screenName: target, items: []wire.FeedbagItem{buddy("100001", 1, 10)}, err: assert.AnError},
					},
				},
			},
			wantErr: assert.AnError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tt.mockParams.feedbagParams {
				feedbagManager.EXPECT().
					Feedbag(matchContext(), params.screenName).
					Return(params.results, params.err)
			}
			for _, params := range tt.mockParams.feedbagUpsertParams {
				feedbagManager.EXPECT().
					FeedbagUpsert(matchContext(), params.screenName, params.items).
					Return(params.err)
			}
			for _, params := range tt.mockParams.feedbagDeleteParams {
				feedbagManager.EXPECT().
					FeedbagDelete(matchContext(), params.screenName, params.items).
					Return(params.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().RetrieveSession(params.screenName).Return(params.result)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}
			buddyBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastVisibilityParams {
				buddyBroadcaster.EXPECT().
					BroadcastVisibility(matchContext(), matchSession(params.from), params.filter, params.doSendDepartures).
					Return(params.err)
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, nil, sessionRetriever, nil, nil, nil, nil)
			svc.buddyBroadcaster = buddyBroadcaster

			err := svc.RemoveMe(context.Background(), tt.instance, wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagRemoveMe}, tt.inBody)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestUtf8ToLatin1(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "pure ASCII string returned unchanged",
			input: "hello world",
			want:  "hello world",
		},
		{
			name:  "Latin-1 characters converted to single bytes",
			input: "caf\u00e9", // é = U+00E9
			want:  "caf\xe9",
		},
		{
			name:  "non-Latin-1 character replaced with question mark",
			input: "price: \u20ac", // € = U+20AC (> 0xFF)
			want:  "price: ?",
		},
		{
			name:  "mixed input: ASCII and Latin-1 kept, non-Latin-1 replaced",
			input: "r\u00e9sum\u00e9 \u20ac100", // résumé €100
			want:  "r\xe9sum\xe9 ?100",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, utf8ToLatin1(tt.input))
		})
	}
}

func TestFeedbagBuddyPref(t *testing.T) {
	tests := []struct {
		name      string
		itemType  uint16
		list      wire.TLVList
		wantValue bool
	}{
		{
			name:     "offline messages disabled",
			itemType: wire.FeedbagBuddyPrefsAcceptOfflineIM,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 1}},
			},
			wantValue: false,
		},
		{
			name:     "offline messages disabled, extra padding",
			itemType: wire.FeedbagBuddyPrefsAcceptOfflineIM,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17, 0, 0}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 1, 0, 0}},
			},
			wantValue: false,
		},
		{
			name:     "offline messages enabled",
			itemType: wire.FeedbagBuddyPrefsAcceptOfflineIM,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
			},
			wantValue: true,
		},
		{
			name:     "offline messages enabled, extra padding",
			itemType: wire.FeedbagBuddyPrefsAcceptOfflineIM,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17, 0, 0}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17, 0, 0}},
			},
			wantValue: true,
		},
		{
			name:     "typing events enabled, with padding",
			itemType: wire.FeedbagBuddyPrefsAcceptOfflineIM,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
			},
			wantValue: true,
		},
		{
			name:     "typing events enabled, without padding",
			itemType: 22,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{17}},
			},
			wantValue: true,
		},
		{
			name:     "typing events disabled, with padding",
			itemType: 22,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0, 64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0, 0, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0, 0, 17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0, 0, 17}},
			},
			wantValue: false,
		},
		{
			name:     "typing events disabled, without padding",
			itemType: 22,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{64, 24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{24, 64}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{17}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{17}},
			},
			wantValue: false,
		},
		{
			name:     "show friendly IMs enabled (dupe of disclose radio)",
			itemType: 32,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0x80, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0x80, 0x00, 0x00, 0x00}},
			},
			wantValue: true,
		},
		{
			name:     "disclose radio enabled (dupe of show friendly IMs)",
			itemType: 33,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0x80, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0x80, 0x00, 0x00, 0x00}},
			},
			wantValue: true,
		},
		{
			name:     "show capabilities enabled",
			itemType: 34,
			list: wire.TLVList{
				{Tag: wire.FeedbagAttributesBuddyPrefsValid, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs, Value: []byte{0x00, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2Valid, Value: []byte{0x40, 0x00, 0x00, 0x00}},
				{Tag: wire.FeedbagAttributesBuddyPrefs2, Value: []byte{0x40, 0x00, 0x00, 0x00}},
			},
			wantValue: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantValue, wire.BuddyPref(tt.list, tt.itemType))
		})
	}
}

func TestFeedbagService_StartCluster(t *testing.T) {
	instance := newTestInstance("me")
	inFrame := wire.SNACFrame{
		FoodGroup: wire.Feedbag,
		SubGroup:  wire.FeedbagStartCluster,
		RequestID: 1234,
	}
	inBody := wire.SNAC_0x13_0x11_FeedbagStartCluster{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(0x01, uint16(100)),
			},
		},
	}

	messageRelayer := newMockMessageRelayer(t)
	messageRelayer.EXPECT().
		RelayToOtherInstances(matchContext(), instance, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagStartCluster,
				RequestID: wire.ReqIDFromServer,
			},
			Body: inBody,
		})

	svc := NewFeedbagService(slog.Default(), messageRelayer, nil, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
	svc.StartCluster(context.Background(), instance, inFrame, inBody)

	assert.True(t, instance.InNotifyTxn())
}

func TestFeedbagService_EndCluster(t *testing.T) {
	endFrame := wire.SNACFrame{
		FoodGroup: wire.Feedbag,
		SubGroup:  wire.FeedbagEndCluster,
		RequestID: 1234,
	}
	endRelay := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Feedbag,
			SubGroup:  wire.FeedbagEndCluster,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x13_0x12_FeedbagEndCluster{},
	}

	cases := []struct {
		name                      string
		instance                  *state.SessionInstance
		broadcastVisibilityParams broadcastVisibilityParams
	}{
		{
			name: "open txn without accumulated notify skips broadcast",
			instance: func() *state.SessionInstance {
				inst := newTestInstance("me")
				inst.BeginNotifyTxn()
				return inst
			}(),
		},
		{
			name: "broadcasts accumulated screen names",
			instance: func() *state.SessionInstance {
				inst := newTestInstance("me")
				inst.BeginNotifyTxn()
				_ = inst.NotifyTxn(state.NewIdentScreenName("buddy1"))
				return inst
			}(),
			broadcastVisibilityParams: broadcastVisibilityParams{
				{
					from: state.NewIdentScreenName("me"),
					filter: []state.IdentScreenName{
						state.NewIdentScreenName("buddy1"),
					},
				},
			},
		},
		{
			name: "broadcasts after notify without name filter",
			instance: func() *state.SessionInstance {
				inst := newTestInstance("me")
				inst.BeginNotifyTxn()
				_ = inst.NotifyTxn()
				return inst
			}(),
			broadcastVisibilityParams: broadcastVisibilityParams{
				{
					from:   state.NewIdentScreenName("me"),
					filter: nil,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			messageRelayer := newMockMessageRelayer(t)
			messageRelayer.EXPECT().
				RelayToOtherInstances(matchContext(), tc.instance, endRelay)

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tc.broadcastVisibilityParams {
				buddyBroadcaster.EXPECT().
					BroadcastVisibility(matchContext(), matchSession(params.from), params.filter, true).
					Return(params.err)
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, nil, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.buddyBroadcaster = buddyBroadcaster
			err := svc.EndCluster(context.Background(), tc.instance, endFrame)
			assert.NoError(t, err)
			assert.False(t, tc.instance.InNotifyTxn())
		})
	}
}

func TestFeedbagService_notifyTxnCluster(t *testing.T) {
	me := state.NewIdentScreenName("me")
	buddy1 := state.NewIdentScreenName("buddy1")

	startFrame := wire.SNACFrame{
		FoodGroup: wire.Feedbag,
		SubGroup:  wire.FeedbagStartCluster,
		RequestID: 1,
	}
	startBody := wire.SNAC_0x13_0x11_FeedbagStartCluster{}
	endFrame := wire.SNACFrame{
		FoodGroup: wire.Feedbag,
		SubGroup:  wire.FeedbagEndCluster,
		RequestID: 2,
	}
	upsertFrame := wire.SNACFrame{
		FoodGroup: wire.Feedbag,
		SubGroup:  wire.FeedbagInsertItem,
		RequestID: 3,
	}
	upsertItems := []wire.FeedbagItem{
		{ClassID: wire.FeedbagClassIDPermit, Name: "buddy1"},
	}

	t.Run("upsert defers visibility until end cluster", func(t *testing.T) {
		instance := newTestInstance("me")

		messageRelayer := newMockMessageRelayer(t)
		messageRelayer.EXPECT().
			RelayToOtherInstances(matchContext(), instance, mock.Anything).
			Times(3)
		messageRelayer.EXPECT().
			RelayToSelf(matchContext(), instance, mock.Anything).
			Once()

		feedbagManager := newMockFeedbagManager(t)
		feedbagManager.EXPECT().
			FeedbagUpsert(matchContext(), me, upsertItems).
			Return(nil)

		buddyBroadcaster := newMockbuddyBroadcaster(t)
		buddyBroadcaster.EXPECT().
			BroadcastVisibility(matchContext(), matchSession(me), []state.IdentScreenName{buddy1}, true).
			Return(nil).
			Once()

		svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
		svc.buddyBroadcaster = buddyBroadcaster

		svc.StartCluster(context.Background(), instance, startFrame, startBody)
		assert.True(t, instance.InNotifyTxn())

		_, err := svc.UpsertItem(context.Background(), instance, upsertFrame, upsertItems)
		assert.NoError(t, err)
		assert.True(t, instance.InNotifyTxn())

		err = svc.EndCluster(context.Background(), instance, endFrame)
		assert.NoError(t, err)
		assert.False(t, instance.InNotifyTxn())
	})

	t.Run("delete defers visibility until end cluster", func(t *testing.T) {
		instance := newTestInstance("me")
		deleteBody := wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
			Items: []wire.FeedbagItem{
				{ClassID: wire.FeedbagClassIdBuddy, Name: "buddy1"},
			},
		}

		messageRelayer := newMockMessageRelayer(t)
		messageRelayer.EXPECT().
			RelayToOtherInstances(matchContext(), instance, mock.Anything).
			Times(3)
		messageRelayer.EXPECT().
			RelayToSelf(matchContext(), instance, mock.Anything).
			Once()

		feedbagManager := newMockFeedbagManager(t)
		feedbagManager.EXPECT().
			FeedbagDelete(matchContext(), me, deleteBody.Items).
			Return(nil)

		buddyBroadcaster := newMockbuddyBroadcaster(t)
		buddyBroadcaster.EXPECT().
			BroadcastVisibility(matchContext(), matchSession(me), []state.IdentScreenName{buddy1}, true).
			Return(nil).
			Once()

		svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
		svc.buddyBroadcaster = buddyBroadcaster

		svc.StartCluster(context.Background(), instance, startFrame, startBody)
		_, err := svc.DeleteItem(context.Background(), instance, upsertFrame, deleteBody)
		assert.NoError(t, err)

		err = svc.EndCluster(context.Background(), instance, endFrame)
		assert.NoError(t, err)
	})

	t.Run("pdinfo upsert defers broadcast all until end cluster", func(t *testing.T) {
		instance := newTestInstance("me")
		pdinfoItems := []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdPdinfo}}

		messageRelayer := newMockMessageRelayer(t)
		messageRelayer.EXPECT().
			RelayToOtherInstances(matchContext(), instance, mock.Anything).
			Times(3)
		messageRelayer.EXPECT().
			RelayToSelf(matchContext(), instance, mock.Anything).
			Once()

		feedbagManager := newMockFeedbagManager(t)
		feedbagManager.EXPECT().
			FeedbagUpsert(matchContext(), me, pdinfoItems).
			Return(nil)

		buddyBroadcaster := newMockbuddyBroadcaster(t)
		buddyBroadcaster.EXPECT().
			BroadcastVisibility(
				matchContext(),
				matchSession(me),
				mock.MatchedBy(func(filter []state.IdentScreenName) bool { return len(filter) == 0 }),
				true,
			).
			Return(nil).
			Once()

		svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, nil, nil, nil, nil, newMockBuddyAddedNotifierDeduper(t), nil)
		svc.buddyBroadcaster = buddyBroadcaster

		svc.StartCluster(context.Background(), instance, startFrame, startBody)
		_, err := svc.UpsertItem(context.Background(), instance, upsertFrame, pdinfoItems)
		assert.NoError(t, err)

		err = svc.EndCluster(context.Background(), instance, endFrame)
		assert.NoError(t, err)
	})
}

func TestFeedbagService_ForwardICQAuthEvents(t *testing.T) {
	sender := newTestInstance("100001", sessOptUIN(100001))
	recipient := state.NewIdentScreenName("100002")

	tests := []struct {
		// name is the unit test name
		name string
		// authMsg is the ICQ channel-4 message to forward
		authMsg wire.ICBMCh4Message
		// buddySess is the online session for the recipient, or nil if offline
		buddySess *state.Session
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// expectICBM is true when ForwardICQAuthEvents should route via icbmSender
		expectICBM bool
		// wantICBMBody is the expected ICBM body sent via icbmSender (when expectICBM is true)
		wantICBMBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost
		// wantErr is the expected error
		wantErr error
	}{
		{
			name: "auth OK - feedbag recipient receives PreAuthorizedBuddy SNAC",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAuthOK,
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(recipient)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: recipient},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: sender.IdentScreenName(), buddy: recipient},
					},
				},
				feedbagManagerParams: feedbagManagerParams{
					feedbagParams: feedbagParams{
						{screenName: recipient, results: []wire.FeedbagItem{}},
					},
				},
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient, result: state.Relationship{}},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: recipient,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagPreAuthorizedBuddy,
								},
								Body: wire.SNAC_0x13_0x15_FeedbagPreAuthorizedBuddy{
									ScreenName: sender.DisplayScreenName().String(),
									Flags:      0,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "auth OK - offline recipient receives legacy ICQ auth OK",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAuthOK,
			},
			mockParams: mockParams{
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: recipient},
					},
				},
				contactPreAuthorizerParams: contactPreAuthorizerParams{
					recordPreAuthParams: recordPreAuthParams{
						{owner: sender.IdentScreenName(), buddy: recipient},
					},
				},
			},
			expectICBM: true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: recipient.String(),
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         sender.UIN(),
							MessageType: wire.ICBMMsgTypeAuthOK,
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name: "auth deny - feedbag recipient receives RespondAuthorizeToClient SNAC",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAuthDeny,
				Message:     "no thanks",
			},
			buddySess: func() *state.Session {
				s := state.NewSession()
				s.SetIdentScreenName(recipient)
				s.SetUsesFeedbag()
				return s
			}(),
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: recipient},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: recipient,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRespondAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1B_FeedbagRespondAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: sender.DisplayScreenName().String(),
									Accepted:   0,
									Reason:     "no thanks",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "auth deny - offline recipient receives legacy ICQ auth deny",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAuthDeny,
				Message:     "no thanks",
			},
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{me: sender.IdentScreenName(), them: recipient},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{screenName: recipient},
					},
				},
			},
			expectICBM: true,
			wantICBMBody: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
				ChannelID:  wire.ICBMChannelICQ,
				ScreenName: recipient.String(),
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
							UIN:         sender.UIN(),
							MessageType: wire.ICBMMsgTypeAuthDeny,
							Message:     "no thanks",
						}),
						wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
					},
				},
			},
		},
		{
			name: "added - relays FeedbagBuddyAdded SNAC to recipient",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAdded,
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: recipient,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagBuddyAdded,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x1C_FeedbagBuddyAdded{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(4)),
										},
									},
									ScreenName: sender.IdentScreenName().String(),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "auth req - relays FeedbagRequestAuthorizeToClient SNAC to recipient",
			authMsg: wire.ICBMCh4Message{
				MessageType: wire.ICBMMsgTypeAuthReq,
				Message:     "11111111\xFE\xFE\xFE\xFE1\xFEplease add me",
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: recipient,
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.Feedbag,
									SubGroup:  wire.FeedbagRequestAuthorizeToClient,
									Flags:     wire.SNACFlagsExtendedInfo,
								},
								Body: wire.SNAC_0x13_0x19_FeedbagRequestAuthorizeToClient{
									TLVLBlock: wire.TLVLBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.FeedbagTLVVersion, uint16(2)),
										},
									},
									ScreenName: sender.IdentScreenName().String(),
									Reason:     "please add me",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "unknown message type - logs warning and returns nil",
			authMsg: wire.ICBMCh4Message{
				MessageType: 0xFF,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().RetrieveSession(params.screenName).Return(tt.buddySess)
			}
			contactPreAuth := newMockContactPreAuthorizer(t)
			for _, params := range tt.mockParams.recordPreAuthParams {
				contactPreAuth.EXPECT().RecordPreAuth(matchContext(), params.owner, params.buddy).Return(params.err)
			}
			feedbagManager := newMockFeedbagManager(t)
			for _, params := range tt.mockParams.feedbagParams {
				feedbagManager.EXPECT().Feedbag(matchContext(), params.screenName).Return(params.results, params.err)
			}
			relationshipFetcher := newMockRelationshipFetcher(t)
			for _, params := range tt.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().Relationship(matchContext(), params.me, params.them).Return(params.result, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(matchContext(), params.screenName, params.message)
			}

			icbmSender := func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
				if !tt.expectICBM {
					t.Fatalf("unexpected icbmSender call")
				}
				assert.Equal(t, wire.SNACFrame{FoodGroup: wire.ICBM, SubGroup: wire.ICBMChannelMsgToHost}, inFrame)
				assert.Equal(t, sender.IdentScreenName(), instance.IdentScreenName())
				wantBody := tt.wantICBMBody
				wantBody.Cookie = 0
				haveBody := inBody
				haveBody.Cookie = 0
				assert.Equal(t, wantBody, haveBody)
				return nil, tt.wantErr
			}

			svc := NewFeedbagService(slog.Default(), messageRelayer, feedbagManager, nil, relationshipFetcher, sessionRetriever, contactPreAuth, nil, newMockBuddyAddedNotifierDeduper(t), nil)
			svc.icbmSender = icbmSender

			err := svc.ForwardICQAuthEvents(context.Background(), sender.IdentScreenName(), recipient, tt.authMsg)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestFeedbagService_DeleteItem_BARTItem(t *testing.T) {
	currentIcon := wire.BARTID{
		Type: wire.BARTTypesBuddyIcon,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  []byte("current icon...."),
		},
	}
	bigIcon := wire.BARTID{
		Type: wire.BARTTypesBuddyIconBig,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  []byte("big icon........"),
		},
	}
	bartItem := func(name string, hash []byte) wire.FeedbagItem {
		return wire.FeedbagItem{
			Name:    name,
			ItemID:  10,
			ClassID: wire.FeedbagClassIdBart,
			TLVLBlock: wire.TLVLBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.FeedbagAttributesBartInfo, wire.BARTInfo{
						Flags: wire.BARTFlagsCustom,
						Hash:  hash,
					}),
				},
			},
		}
	}
	regularItem := func(hash []byte) wire.FeedbagItem {
		return bartItem(fmt.Sprintf("%d", wire.BARTTypesBuddyIcon), hash)
	}
	bigItem := func(hash []byte) wire.FeedbagItem {
		return bartItem(fmt.Sprintf("%d", wire.BARTTypesBuddyIconBig), hash)
	}
	blankIcon := func(bartType uint16) wire.BARTID {
		return wire.BARTID{
			Type: bartType,
			BARTInfo: wire.BARTInfo{
				Flags: wire.BARTFlagsCustom,
				Hash:  wire.BlankGIFHash(),
			},
		}
	}
	buddyItem := wire.FeedbagItem{
		Name:    "friend",
		GroupID: 1,
		ItemID:  20,
		ClassID: wire.FeedbagClassIdBuddy,
	}
	hasBlankIcon := func(info wire.TLVUserInfo) bool {
		b, ok := info.Bytes(wire.OServiceUserInfoBARTInfo)
		return ok && bytes.Contains(b, wire.BlankGIFHash())
	}
	bartItemNoInfo := wire.FeedbagItem{
		Name:    fmt.Sprintf("%d", wire.BARTTypesBuddyIcon),
		ItemID:  10,
		ClassID: wire.FeedbagClassIdBart,
	}
	sound := wire.BARTID{
		Type: wire.BARTTypesArriveSound,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  []byte("arrive sound...."),
		},
	}
	soundItem := func(hash []byte) wire.FeedbagItem {
		return bartItem(fmt.Sprintf("%d", wire.BARTTypesArriveSound), hash)
	}
	lacksSound := func(info wire.TLVUserInfo) bool {
		b, ok := info.Bytes(wire.OServiceUserInfoBARTInfo)
		return ok && !bytes.Contains(b, sound.Hash)
	}

	tests := []struct {
		name       string
		instance   *state.SessionInstance
		items      []wire.FeedbagItem
		wantFilter []state.IdentScreenName
		// wantAnnounce matches the user info sent to the user's clients and
		// buddies; nil means no user info is sent
		wantAnnounce func(wire.TLVUserInfo) bool
		// want is the session's BART items after the delete
		want []wire.BARTID
	}{
		{
			name:         "deleting the BART item that holds the current icon advertises the blank icon",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:        []wire.FeedbagItem{regularItem(currentIcon.Hash)},
			wantAnnounce: hasBlankIcon,
			want:         []wire.BARTID{blankIcon(wire.BARTTypesBuddyIcon)},
		},
		{
			name:         "deleting the BART item that holds the current icon with a buddy advertises the blank icon",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:        []wire.FeedbagItem{buddyItem, regularItem(currentIcon.Hash)},
			wantFilter:   []state.IdentScreenName{state.NewIdentScreenName("friend")},
			wantAnnounce: hasBlankIcon,
			want:         []wire.BARTID{blankIcon(wire.BARTTypesBuddyIcon)},
		},
		{
			name:         "deleting two BART items that hold the current icon advertises the blank icon once",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:        []wire.FeedbagItem{regularItem(currentIcon.Hash), regularItem(currentIcon.Hash)},
			wantAnnounce: hasBlankIcon,
			want:         []wire.BARTID{blankIcon(wire.BARTTypesBuddyIcon)},
		},
		{
			name:         "deleting the big icon's BART item blanks only the big icon",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon), sessOptBARTItem(bigIcon)),
			items:        []wire.FeedbagItem{bigItem(bigIcon.Hash)},
			wantAnnounce: hasBlankIcon,
			want:         []wire.BARTID{currentIcon, blankIcon(wire.BARTTypesBuddyIconBig)},
		},
		{
			name:         "deleting the regular and big icons' BART items blanks both and advertises once",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon), sessOptBARTItem(bigIcon)),
			items:        []wire.FeedbagItem{regularItem(currentIcon.Hash), bigItem(bigIcon.Hash)},
			wantAnnounce: hasBlankIcon,
			want:         []wire.BARTID{blankIcon(wire.BARTTypesBuddyIcon), blankIcon(wire.BARTTypesBuddyIconBig)},
		},
		{
			name:     "deleting a regular icon BART item that holds the big icon's hash keeps both icons",
			instance: newTestInstance("me", sessOptBARTItem(currentIcon), sessOptBARTItem(bigIcon)),
			items:    []wire.FeedbagItem{regularItem(bigIcon.Hash)},
			want:     []wire.BARTID{currentIcon, bigIcon},
		},
		{
			name:     "deleting a BART item whose name isn't a BART type keeps the current icon",
			instance: newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:    []wire.FeedbagItem{bartItem("icon", currentIcon.Hash)},
			want:     []wire.BARTID{currentIcon},
		},
		{
			name:     "deleting a BART item that holds another icon keeps the current icon",
			instance: newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:    []wire.FeedbagItem{regularItem([]byte("replaced icon..."))},
			want:     []wire.BARTID{currentIcon},
		},
		{
			name:     "deleting a BART item without BART info keeps the current icon",
			instance: newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:    []wire.FeedbagItem{bartItemNoInfo},
			want:     []wire.BARTID{currentIcon},
		},
		{
			name:     "deleting a buddy keeps the current icon",
			instance: newTestInstance("me", sessOptBARTItem(currentIcon)),
			items:    []wire.FeedbagItem{buddyItem},
			wantFilter: []state.IdentScreenName{
				state.NewIdentScreenName("friend"),
			},
			want: []wire.BARTID{currentIcon},
		},
		{
			name:         "deleting the BART item that holds a non-icon item removes it from the session",
			instance:     newTestInstance("me", sessOptBARTItem(currentIcon), sessOptBARTItem(sound)),
			items:        []wire.FeedbagItem{soundItem(sound.Hash)},
			wantAnnounce: lacksSound,
			want:         []wire.BARTID{currentIcon},
		},
		{
			name:     "deleting a non-icon BART item that holds another item keeps the session's item",
			instance: newTestInstance("me", sessOptBARTItem(sound)),
			items:    []wire.FeedbagItem{soundItem([]byte("replaced sound.."))},
			want:     []wire.BARTID{sound},
		},
		{
			name:     "deleting a BART item without a session icon doesn't set one",
			instance: newTestInstance("me"),
			items:    []wire.FeedbagItem{regularItem(currentIcon.Hash)},
			want:     nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sn := tc.instance.IdentScreenName()

			feedbagManager := newMockFeedbagManager(t)
			feedbagManager.EXPECT().
				FeedbagDelete(matchContext(), sn, tc.items).
				Return(nil)

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			buddyBroadcaster.EXPECT().
				BroadcastVisibility(mock.Anything, matchSession(sn), tc.wantFilter, true).
				Return(nil)

			messageRelayer := newMockMessageRelayer(t)
			messageRelayer.EXPECT().
				RelayToSelf(mock.Anything, mock.Anything, mock.MatchedBy(func(msg wire.SNACMessage) bool {
					return msg.Frame.FoodGroup == wire.Feedbag && msg.Frame.SubGroup == wire.FeedbagStatus
				})).
				Once()
			messageRelayer.EXPECT().
				RelayToOtherInstances(mock.Anything, mock.Anything, mock.Anything).
				Once()

			if tc.wantAnnounce != nil {
				buddyBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, sn, mock.MatchedBy(tc.wantAnnounce)).
					Return(nil).
					Once()
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, mock.Anything, mock.MatchedBy(func(msg wire.SNACMessage) bool {
						snac, ok := msg.Body.(wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate)
						return ok && tc.wantAnnounce(snac.UserInfo[0])
					})).
					Once()
			}

			svc := FeedbagService{
				buddyBroadcaster: buddyBroadcaster,
				feedbagManager:   feedbagManager,
				messageRelayer:   messageRelayer,
			}
			output, err := svc.DeleteItem(context.Background(), tc.instance, wire.SNACFrame{RequestID: 1234},
				wire.SNAC_0x13_0x0A_FeedbagDeleteItem{Items: tc.items})
			assert.NoError(t, err)
			assert.Nil(t, output)

			assert.Equal(t, tc.want, tc.instance.Session().BARTItems())
		})
	}
}
