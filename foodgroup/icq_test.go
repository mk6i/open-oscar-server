package foodgroup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
	"golang.org/x/text/encoding/charmap"
)

func TestICQService_DeleteMsgReq(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "send offline IM, offline friend request",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					deleteMessagesParams: deleteMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tt.mockParams.deleteMessagesParams {
				offlineMessageManager.EXPECT().
					DeleteMessages(matchContext(), params.recipIn).
					Return(params.err)
			}

			s := NewICQService(nil, nil, nil, slog.Default(), nil, offlineMessageManager, charmap.Windows1251)
			err := s.DeleteMsgReq(context.Background(), tt.instance, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_DirectoryQuery(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "search with one hit, versioned",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100001"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											FirstName:    "Ivan",
											LastName:     "Petrov",
											Nickname:     "ip",
											EmailAddress: "ivan@example.com",
											PublishEmail: true,
											CountryCode:  380,
										},
										More: state.ICQMoreInfo{
											Gender:     2,
											BirthDay:   17,
											BirthMonth: 5,
											BirthYear:  1990,
										},
										Permissions: state.ICQPermissions{
											AuthRequired: true,
											WebAware:     true,
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							result:     state.NewSession(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x01, // total hits
														0x00, 0x01, // pages
														0x00, 0x01, // block count
														0x00, 0x5E, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
														0x00, 0x64, 0x00, 0x04, 0x49, 0x76, 0x61, 0x6E, // first name
														0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name
														0x00, 0x78, 0x00, 0x02, 0x69, 0x70, // nickname
														0x00, 0x50, 0x00, 0x10, 0x69, 0x76, 0x61, 0x6E, 0x40, 0x65, // email
														0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D,
														0x00, 0x82, 0x00, 0x01, 0x02, // gender: male
														0x01, 0xA4, 0x00, 0x08, 0x40, 0xE0, 0x1E, 0x00, 0x00, 0x00, // birth date: 1990-05-17
														0x00, 0x00,
														0x01, 0x9A, 0x00, 0x01, 0x00, // authorization not optional
														0x00, 0x96, 0x00, 0x08, 0x00, 0x8C, 0x00, 0x04, 0x00, 0x00, // home address: country 380
														0x01, 0x7C,
														0x01, 0x90, 0x00, 0x02, 0x00, 0x01, // presence: online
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
		},
		{
			name:     "search hit omits an unpublished email",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100001"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											FirstName:    "Ivan",
											LastName:     "Petrov",
											Nickname:     "ip",
											EmailAddress: "ivan@example.com",
											PublishEmail: false,
											CountryCode:  380,
										},
										More: state.ICQMoreInfo{
											Gender:     2,
											BirthDay:   17,
											BirthMonth: 5,
											BirthYear:  1990,
										},
										Permissions: state.ICQPermissions{
											AuthRequired: true,
											WebAware:     true,
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							result:     state.NewSession(),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x01, // total hits
														0x00, 0x01, // pages
														0x00, 0x01, // block count
														0x00, 0x4A, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
														0x00, 0x64, 0x00, 0x04, 0x49, 0x76, 0x61, 0x6E, // first name
														0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name
														0x00, 0x78, 0x00, 0x02, 0x69, 0x70, // nickname
														0x00, 0x82, 0x00, 0x01, 0x02, // gender: male
														0x01, 0xA4, 0x00, 0x08, 0x40, 0xE0, 0x1E, 0x00, 0x00, 0x00, // birth date: 1990-05-17
														0x00, 0x00,
														0x01, 0x9A, 0x00, 0x01, 0x00, // authorization not optional
														0x00, 0x96, 0x00, 0x08, 0x00, 0x8C, 0x00, 0x04, 0x00, 0x00, // home address: country 380
														0x01, 0x7C,
														0x01, 0x90, 0x00, 0x02, 0x00, 0x01, // presence: online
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
		},
		{
			name:     "search with two hits sends one packet per hit",
			seq:      2,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100001"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											FirstName:    "Ivan",
											LastName:     "Petrov",
											Nickname:     "ip",
											EmailAddress: "ivan@example.com",
											PublishEmail: true,
											CountryCode:  380,
										},
										More: state.ICQMoreInfo{
											Gender:     2,
											BirthDay:   17,
											BirthMonth: 5,
											BirthYear:  1990,
										},
										Permissions: state.ICQPermissions{
											AuthRequired: true,
											WebAware:     true,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("100002"),
									ICQInfo: state.ICQInfo{
										Permissions: state.ICQPermissions{
											WebAware: true,
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							result:     state.NewSession(),
						},
						{
							screenName: state.NewIdentScreenName("100002"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     2,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryData,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x01, // flags (more to come)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x02, // total hits
														0x00, 0x01, // block count
														0x00, 0x5E, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
														0x00, 0x64, 0x00, 0x04, 0x49, 0x76, 0x61, 0x6E, // first name
														0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name
														0x00, 0x78, 0x00, 0x02, 0x69, 0x70, // nickname
														0x00, 0x50, 0x00, 0x10, 0x69, 0x76, 0x61, 0x6E, 0x40, 0x65, // email
														0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D,
														0x00, 0x82, 0x00, 0x01, 0x02, // gender: male
														0x01, 0xA4, 0x00, 0x08, 0x40, 0xE0, 0x1E, 0x00, 0x00, 0x00, // birth date: 1990-05-17
														0x00, 0x00,
														0x01, 0x9A, 0x00, 0x01, 0x00, // authorization not optional
														0x00, 0x96, 0x00, 0x08, 0x00, 0x8C, 0x00, 0x04, 0x00, 0x00, // home address: country 380
														0x01, 0x7C,
														0x01, 0x90, 0x00, 0x02, 0x00, 0x01, // presence: online
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     2,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x02, // total hits
														0x00, 0x01, // block count
														0x00, 0x15, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x32, // UID "100002"
														0x01, 0x9A, 0x00, 0x01, 0x01, // authorization optional
														0x01, 0x90, 0x00, 0x02, 0x00, 0x00, // presence: offline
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
		},
		{
			name:     "a user who hides their web status is reported hidden",
			seq:      3,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100003"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											Nickname: "Leto",
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     3,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x01, // total hits
														0x00, 0x01, // block count
														0x00, 0x1D, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x33, // UID "100003"
														0x00, 0x78, 0x00, 0x04, 0x4C, 0x65, 0x74, 0x6F, // nickname
														0x01, 0x9A, 0x00, 0x01, 0x01, // authorization optional
														0x01, 0x90, 0x00, 0x02, 0x00, 0x02, // presence: hidden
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
		},
		{
			name:     "online only keeps connected users who publish their web status",
			seq:      4,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x02, // condition count
					0x00, 0x10, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
					0x01, 0x36, 0x00, 0x02, 0x00, 0x01, // online users only
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100001"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											FirstName:    "Ivan",
											LastName:     "Petrov",
											Nickname:     "ip",
											EmailAddress: "ivan@example.com",
											PublishEmail: true,
											CountryCode:  380,
										},
										More: state.ICQMoreInfo{
											Gender:     2,
											BirthDay:   17,
											BirthMonth: 5,
											BirthYear:  1990,
										},
										Permissions: state.ICQPermissions{
											AuthRequired: true,
											WebAware:     true,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("100002"),
									ICQInfo: state.ICQInfo{
										Permissions: state.ICQPermissions{
											WebAware: true,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("100003"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											Nickname: "Leto",
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("100001"),
							result:     state.NewSession(),
						},
						{
							screenName: state.NewIdentScreenName("100002"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     4,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x01, // total hits
														0x00, 0x01, // pages
														0x00, 0x01, // block count
														0x00, 0x5E, // block length
														0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
														0x00, 0x64, 0x00, 0x04, 0x49, 0x76, 0x61, 0x6E, // first name
														0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name
														0x00, 0x78, 0x00, 0x02, 0x69, 0x70, // nickname
														0x00, 0x50, 0x00, 0x10, 0x69, 0x76, 0x61, 0x6E, 0x40, 0x65, // email
														0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D,
														0x00, 0x82, 0x00, 0x01, 0x02, // gender: male
														0x01, 0xA4, 0x00, 0x08, 0x40, 0xE0, 0x1E, 0x00, 0x00, 0x00, // birth date: 1990-05-17
														0x00, 0x00,
														0x01, 0x9A, 0x00, 0x01, 0x00, // authorization not optional
														0x00, 0x96, 0x00, 0x08, 0x00, 0x8C, 0x00, 0x04, 0x00, 0x00, // home address: country 380
														0x01, 0x7C,
														0x01, 0x90, 0x00, 0x02, 0x00, 0x01, // presence: online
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
		},
		{
			name:     "online only with nobody connected sends an empty result",
			seq:      5,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x02, // condition count
					0x00, 0x10, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
					0x01, 0x36, 0x00, 0x02, 0x00, 0x01, // online users only
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("100002"),
									ICQInfo: state.ICQInfo{
										Permissions: state.ICQPermissions{
											WebAware: true,
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("100002"),
							result:     nil,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     5,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "search with no match sends an empty result",
			seq:      6,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     6,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x01, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "search with nothing searchable sends an empty result",
			seq:      7,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x00, // condition count
					0x00, 0x00, // conditions length
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{},
							err:      state.ErrICQSearchEmptyCriteria,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     7,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "search conditions are mapped to criteria",
			seq:      8,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x09, // condition count
					0x00, 0x51, // conditions length
					0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x32, // UID "100002"
					0x00, 0x64, 0x00, 0x04, 0x49, 0x76, 0x61, 0x6E, // first name "Ivan"
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
					0x00, 0x78, 0x00, 0x02, 0x69, 0x70, // nickname "ip"
					0x00, 0x50, 0x00, 0x10, 0x69, 0x76, 0x61, 0x6E, 0x40, 0x65, // email
					0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D,
					0x00, 0x82, 0x00, 0x01, 0x02, // gender: male
					0x00, 0xBE, 0x00, 0x04, 0x00, 0x00, 0x00, 0xD5, // country 213
					0x00, 0xFA, 0x00, 0x02, 0x00, 0x07, // language 7
					0x01, 0x54, 0x00, 0x04, 0x00, 0x16, 0x00, 0x12, // age range: 18-22
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								UIN:            new(uint32(100002)),
								FirstName:      new("Ivan"),
								LastName:       new("Petrov"),
								NickName:       new("ip"),
								Email:          new("ivan@example.com"),
								Gender:         new(uint8(2)),
								CountryCode:    new(uint16(213)),
								SpokenLanguage: new(uint8(7)),
								MinAge:         new(uint16(18)),
								MaxAge:         new(uint16(22)),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     8,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x01, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "conditions the client leaves unset are not criteria",
			seq:      9,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x06, // condition count
					0x00, 0x29, // conditions length
					0x00, 0x64, 0x00, 0x00, // empty first name
					0x00, 0x82, 0x00, 0x01, 0x00, // gender unset
					0x00, 0xBE, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // country unset
					0x00, 0xFA, 0x00, 0x02, 0x00, 0x00, // language unset
					0x01, 0x54, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // age range unset
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     9,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "malformed UID is refused",
			seq:      10,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x02, // condition count
					0x00, 0x1A, // conditions length
					0x00, 0x32, 0x00, 0x0C, 0x6E, 0x6F, 0x74, 0x20, 0x61, 0x20, // UID that is not a number
					0x6E, 0x75, 0x6D, 0x62, 0x65, 0x72,
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     10,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x02, // nested SNAC subtype: query info
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "UID with a trailing NUL is accepted",
			seq:      11,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0B, // conditions length
					0x00, 0x32, 0x00, 0x07, 0x31, 0x30, 0x30, 0x30, 0x30, 0x32, // UID "100002" with trailing NUL
					0x00,
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								UIN: new(uint32(100002)),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     11,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "search failure is refused",
			seq:      12,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
							err: errors.New("database error"),
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     12,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x02, // nested SNAC subtype: query info
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "QIP 2012 subtype is handled as a search",
			seq:      13,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x0F, 0xA0, // nested SNAC subtype: QIP 2012 directory query
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								LastName: new("Petrov"),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     13,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x09, // nested SNAC subtype: query info ack
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x01,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "profile lookup is refused",
			seq:      14,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x03, // block: profile lookup
					0x00, 0x00, 0x00, 0x01, // count
					0x00, 0x0A, // conditions length
					0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     14,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x02, // nested SNAC subtype: query info
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "multi-lookup is refused and is not mistaken for a search",
			seq:      15,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x06, // nested SNAC subtype: query multi info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // item count
					0x00, 0x0A, // item length
					0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
					0x00, 0x0A, // item length
					0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x32, // UID "100002"
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     15,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x06, // nested SNAC subtype: query multi info
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "multi-lookup, versioned, is refused",
			seq:      16,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x06, // nested SNAC subtype: query multi info
					0x80, 0x00, // flags (version block present)
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x06, // version block length
					0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x01, // item count
					0x00, 0x0A, // item length
					0x00, 0x32, 0x00, 0x06, 0x31, 0x30, 0x30, 0x30, 0x30, 0x31, // UID "100001"
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     16,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x06, // nested SNAC subtype: query multi info
														0x80, 0x00, // flags (version block)
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00, 0x06, // version block length
														0x00, 0x01, 0x00, 0x02, 0x00, 0x02, // version TLV
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // pages
														0x00, 0x00, // block count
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
		},
		{
			name:     "unsupported subtype is refused",
			seq:      17,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x03, // nested SNAC subtype: set info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, 0x00, // page
					0x00, 0x01, // condition count
					0x00, 0x0A, // conditions length
					0x00, 0x6E, 0x00, 0x06, 0x50, 0x65, 0x74, 0x72, 0x6F, 0x76, // last name "Petrov"
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     17,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x03, // nested SNAC subtype: set info
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "unknown block is refused",
			seq:      18,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x09, // block: unknown
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0FAA_DBQueryMetaReplyDirectory{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     18,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyDirectoryResponse,
													Success:    wire.ICQStatusCodeOK,
													Payload: []byte{
														0x05, 0xB9, // nested SNAC family
														0x00, 0x02, // nested SNAC subtype: query info
														0x00, 0x00, // flags
														0x00, 0x00, 0x00, 0x00, // sequence, command
														0x00,       // result
														0x00, 0x00, // error message length
														0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // unknown
														0x00, 0x00, 0x00, 0x00, // total hits
														0x00, 0x00, // block count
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
		},
		{
			name:     "truncated request",
			seq:      19,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family, then nothing
				},
			},
			wantErr: wire.ErrUnmarshalFailure,
		},
		{
			name:     "truncated search body",
			seq:      20,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0FA0_DBQueryMetaReqDirectoryQuery{
				Body: []byte{
					0x05, 0xB9, // nested SNAC family
					0x00, 0x02, // nested SNAC subtype: query info
					0x00, 0x00, // flags
					0x00, 0x00, 0x00, 0x00, // sequence, command
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // filler
					0x00, 0x02, // block: search
					0x00, // page cut short
				},
			},
			wantErr: wire.ErrUnmarshalFailure,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.searchICQUsersParams {
				userFinder.EXPECT().
					SearchICQUsers(matchContext(), params.criteria).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				userFinder:       userFinder,
			}
			err := s.DirectoryQuery(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestICQService_FindByICQName(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0515_DBQueryMetaReqSearchByDetails
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0515_DBQueryMetaReqSearchByDetails{
				FirstName: "John",
				LastName:  "Doe",
				NickName:  "Johnny",
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByDetailsParams: findByDetailsParams{
						{
							firstName: "John",
							lastName:  "Doe",
							nickName:  "Johnny",
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("123456789"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "john@example.com",
											PublishEmail: true,
											FirstName:    "John",
											LastName:     "Doe",
											Nickname:     "Johnny",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: true,
										},
										More: state.ICQMoreInfo{
											Gender:     1,
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1999,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01A4_DBQueryMetaReplyUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  0,
														Gender:        2,
														Age:           25,
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "john@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByDetailsParams {
				userFinder.EXPECT().
					FindByICQName(matchContext(), params.firstName, params.lastName, params.nickName).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByICQName(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByICQEmail(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0529_DBQueryMetaReqSearchByEmail
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0529_DBQueryMetaReqSearchByEmail{
				Email: "john@example.com",
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByEmailParams: findByEmailParams{
						{
							email: "john@example.com",
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Basic: state.ICQBasicInfo{
										EmailAddress: "john@example.com",
										PublishEmail: true,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "Johnny",
									},
									Permissions: state.ICQPermissions{
										WebAware:     true,
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										BirthDay:   31,
										BirthMonth: 7,
										BirthYear:  1999,
										Gender:     1,
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "john@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByEmailParams {
				userFinder.EXPECT().
					FindByICQEmail(matchContext(), params.email).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByICQEmail(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByEmail3(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0573_DBQueryMetaReqSearchByEmail3
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0573_DBQueryMetaReqSearchByEmail3{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsEmail, wire.ICQEmail{
							Email: "john@example.com",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByEmailParams: findByEmailParams{
						{
							email: "john@example.com",
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Basic: state.ICQBasicInfo{
										EmailAddress: "john@example.com",
										PublishEmail: true,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "Johnny",
									},
									Permissions: state.ICQPermissions{
										WebAware:     true,
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										BirthDay:   31,
										BirthMonth: 7,
										BirthYear:  1999,
										Gender:     1,
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "john@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByEmailParams {
				userFinder.EXPECT().
					FindByICQEmail(matchContext(), params.email).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByEmail3(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByUIN(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										WebAware:     true,
										AuthRequired: true,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john@example.com",
										PublishEmail: true,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "Johnny",
									},
									More: state.ICQMoreInfo{
										Gender:     1,
										BirthDay:   31,
										BirthMonth: 7,
										BirthYear:  1999,
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "john@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "unpublished email hidden from another user",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										WebAware:     true,
										AuthRequired: true,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john@example.com",
										PublishEmail: false,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "Johnny",
									},
									More: state.ICQMoreInfo{
										Gender:     1,
										BirthDay:   31,
										BirthMonth: 7,
										BirthYear:  1999,
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), params.UIN).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByUIN(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByUIN2(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0569_DBQueryMetaReqSearchByUIN2
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0569_DBQueryMetaReqSearchByUIN2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsUIN, uint32(123456789)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										WebAware:     true,
										AuthRequired: true,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john@example.com",
										PublishEmail: true,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "Johnny",
									},
									More: state.ICQMoreInfo{
										Gender:     1,
										BirthDay:   31,
										BirthMonth: 7,
										BirthYear:  1999,
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Johnny",
														FirstName:     "John",
														LastName:      "Doe",
														Email:         "john@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), params.UIN).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByUIN2(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByWhitePages(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0533_DBQueryMetaReqSearchWhitePages
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0533_DBQueryMetaReqSearchWhitePages{
				InterestsCode:    10,
				InterestsKeyword: "knitting,crocheting,sewing",
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByInterestsParams: findByInterestsParams{
						{
							code:     10,
							keywords: []string{"knitting", "crocheting", "sewing"},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("123456789"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "alice@example.com",
											PublishEmail: true,
											FirstName:    "Alice",
											LastName:     "Smith",
											Nickname:     "Ally123",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: true,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1999,
											Gender:     1,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01A4_DBQueryMetaReplyUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  0,
														Gender:        2,
														Age:           25,
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Ally123",
														FirstName:     "Alice",
														LastName:      "Smith",
														Email:         "alice@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByInterestsParams {
				userFinder.EXPECT().
					FindByICQInterests(matchContext(), params.code, params.keywords).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByICQInterests(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FindByWhitePages2(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "search by keyword",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("123456789"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "alice@example.com",
											PublishEmail: true,
											FirstName:    "Alice",
											LastName:     "Smith",
											Nickname:     "Ally123",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: true,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1999,
											Gender:     1,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01A4_DBQueryMetaReplyUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  0,
														Gender:        2,
														Age:           25,
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Ally123",
														FirstName:     "Alice",
														LastName:      "Smith",
														Email:         "alice@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "search by name",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsNickname, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Janey",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsFirstName, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Jane",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsLastName, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Janey",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								NickName:  new("Janey"),
								FirstName: new("Jane"),
								LastName:  new("Janey"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  0,
														Gender:        2,
														Age:           25,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
					},
				},
			},
		},
		{
			name: "search by structured TLVs",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsUIN, uint32(987654321)),
						wire.NewTLVLE(wire.ICQTLVTagsEmail, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "janey@example.com",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsAgeRangeSearch, struct {
							MinAge uint16
							MaxAge uint16
						}{
							MinAge: 18,
							MaxAge: 30,
						}),
						wire.NewTLVLE(wire.ICQTLVTagsGender, uint8(2)),
						wire.NewTLVLE(wire.ICQTLVTagsSpokenLanguage, uint8(10)),

						wire.NewTLVLE(wire.ICQTLVTagsHomeCityName, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "New York",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsHomeStateAbbr, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "NY",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsHomeCountryCode, uint16(840)),

						wire.NewTLVLE(wire.ICQTLVTagsWorkCompanyName, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Acme Corp",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsWorkDepartmentName, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Engineering",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsWorkPositionTitle, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "Engineer",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsWorkOccupationCode, uint16(42)),

						wire.NewTLVLE(wire.ICQTLVTagsInterestsNode, wire.ICQInterests{Code: 1, Keyword: "Music"}),
						wire.NewTLVLE(wire.ICQTLVTagsAffiliationsNode, wire.ICQInterests{Code: 99, Keyword: "NewClub1,NewClub2, NewClub3"}),
						wire.NewTLVLE(wire.ICQTLVTagsPastInfoNode, wire.ICQInterests{Code: 100, Keyword: "OldClub1, OldClub2 ,OldClub3"}),
						wire.NewTLVLE(wire.ICQTLVTagsHomepageCategoryKeywords, struct {
							Index    uint16
							Keywords string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Index:    7,
							Keywords: "cats,dogs ,parrots",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								UIN:            new(uint32(987654321)),
								Email:          new("janey@example.com"),
								MinAge:         new(uint16(18)),
								MaxAge:         new(uint16(30)),
								Gender:         new(uint8(2)),
								SpokenLanguage: new(uint8(10)),
								City:           new("New York"),
								State:          new("NY"),
								CountryCode:    new(uint16(840)),
								Company:        new("Acme Corp"),
								DepartmentName: new("Engineering"),
								Position:       new("Engineer"),
								OccupationCode: new(uint16(42)),
								InterestsCode:  new(uint16(1)),
								InterestsKeywords: []string{
									"Music",
								},
								AffiliationsCode: new(uint16(99)),
								AffiliationsKeywords: []string{
									"NewClub1",
									"NewClub2",
									"NewClub3",
								},
								PastAffiliationsCode: new(uint16(100)),
								PastAffiliationsKeywords: []string{
									"OldClub1",
									"OldClub2",
									"OldClub3",
								},
								HomePageCategoryIndex: new(uint16(7)),
								HomePageKeywords: []string{
									"cats",
									"dogs",
									"parrots",
								},
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  0,
														Gender:        2,
														Age:           25,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
					},
				},
			},
		},
		{
			name: "search returns runtime error",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							err: assert.AnError,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeErr,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{},
				},
			},
		},
		{
			name: "search returns empty criteria error",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{}},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{},
							err:      state.ErrICQSearchEmptyCriteria,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeFail,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{},
				},
			},
		},
		{
			name: "search returns no users",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							result: []state.User{},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeFail,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{},
				},
			},
		},
		{
			name: "search by keyword (online only)",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsSearchOnlineUsersFlag, uint8(1)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("123456789"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "alice@example.com",
											PublishEmail: true,
											FirstName:    "Alice",
											LastName:     "Smith",
											Nickname:     "Ally123",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: true,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1999,
											Gender:     1,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           123456789,
														Nickname:      "Ally123",
														FirstName:     "Alice",
														LastName:      "Smith",
														Email:         "alice@example.com",
														Authorization: 0,
														OnlineStatus:  1,
														Gender:        1,
														Age:           21,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						// filter step
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     nil,
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
						// createResult step (only for the included user)
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "a user who hides their web status is reported hidden",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     false,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  2,
														Gender:        2,
														Age:           25,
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
		},
		{
			name: "online only leaves out a connected user who hides their web status",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x055F_DBQueryMetaReqSearchWhitePages2{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsWhitepagesSearchKeywords, struct {
							Val string `oscar:"len_prefix=uint16,nullterm"`
						}{
							Val: "knitting",
						}),
						wire.NewTLVLE(wire.ICQTLVTagsSearchOnlineUsersFlag, uint8(1)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					searchICQUsersParams: searchICQUsersParams{
						{
							criteria: state.ICQUserSearchCriteria{
								AnyKeyword: new("knitting"),
							},
							result: []state.User{
								{
									IdentScreenName: state.NewIdentScreenName("987654321"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "janey@example.com",
											PublishEmail: true,
											FirstName:    "Jane",
											LastName:     "Doe",
											Nickname:     "Janey",
										},
										Permissions: state.ICQPermissions{
											WebAware:     true,
											AuthRequired: false,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1995,
											Gender:     2,
										},
									},
								},
								{
									IdentScreenName: state.NewIdentScreenName("123456789"),
									ICQInfo: state.ICQInfo{
										Basic: state.ICQBasicInfo{
											EmailAddress: "alice@example.com",
											PublishEmail: true,
											FirstName:    "Alice",
											LastName:     "Smith",
											Nickname:     "Ally123",
										},
										Permissions: state.ICQPermissions{
											WebAware:     false,
											AuthRequired: true,
										},
										More: state.ICQMoreInfo{
											BirthDay:   31,
											BirthMonth: 7,
											BirthYear:  1999,
											Gender:     1,
										},
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x01AE_DBQueryMetaReplyLastUserFound{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyLastUserFound,
													Details: wire.ICQUserSearchRecord{
														UIN:           987654321,
														Nickname:      "Janey",
														FirstName:     "Jane",
														LastName:      "Doe",
														Email:         "janey@example.com",
														Authorization: 1,
														OnlineStatus:  1,
														Gender:        2,
														Age:           25,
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						// filter step
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     state.NewSession(),
						},
						// createResult step (only for the included user)
						{
							screenName: state.NewIdentScreenName("987654321"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.searchICQUsersParams {
				userFinder.EXPECT().
					SearchICQUsers(matchContext(), params.criteria).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			sessionRetriever := newMockSessionRetriever(t)
			for _, params := range tt.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(params.screenName).
					Return(params.result)
			}

			s := ICQService{
				logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				messageRelayer:   messageRelayer,
				sessionRetriever: sessionRetriever,
				timeNow:          tt.timeNow,
				userFinder:       userFinder,
			}
			err := s.FindByWhitePages2(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_FullUserInfo(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Notes: state.ICQUserNotes{
										Notes: "This is a test user.",
									},
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										BirthDay:     15,
										BirthMonth:   6,
										BirthYear:    1990,
										Gender:       1,
										HomePageAddr: "https://johnsdomain.com",
										Lang1:        1,
										Lang2:        2,
										Lang3:        3,
									},
									Basic: state.ICQBasicInfo{
										CellPhone:    "987-654-3210",
										CountryCode:  1,
										EmailAddress: "john.doe@example.com",
										FirstName:    "John",
										GMTOffset:    5,
										Address:      "123 Main St, New York, NY 10001",
										City:         "New York",
										Fax:          "123-456-7891",
										Phone:        "123-456-7890",
										State:        "NY",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
										PublishEmail: true,
										ZIPCode:      "10001",
									},
									Work: state.ICQWorkInfo{
										Company:        "TechCorp",
										Department:     "Engineering",
										OccupationCode: 1234,
										Position:       "Staff Software Engineer",
										Address:        "456 Work St, Los Angeles, CA 90001",
										City:           "Los Angeles",
										CountryCode:    1,
										Fax:            "234-567-8902",
										Phone:          "234-567-8901",
										State:          "CA",
										WebPage:        "https://techcorp.com",
										ZIPCode:        "90001",
									},
									Interests: state.ICQInterests{
										Code1:    5678,
										Keyword1: "Programming",
										Code2:    6789,
										Keyword2: "Gaming",
										Code3:    7890,
										Keyword3: "Music",
										Code4:    8901,
										Keyword4: "Traveling",
									},
									Affiliations: state.ICQAffiliations{
										CurrentCode1:    4567,
										CurrentKeyword1: "Professional Org",
										CurrentCode2:    5678,
										CurrentKeyword2: "Alumni Group",
										CurrentCode3:    6789,
										CurrentKeyword3: "Community Group",
										PastCode1:       9012,
										PastKeyword1:    "College",
										PastCode2:       1233,
										PastKeyword2:    "High School",
										PastCode3:       3456,
										PastKeyword3:    "Previous Job",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00C8_DBQueryMetaReplyBasicInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyBasicInfo,

													Nickname:     "CoolUser123",
													FirstName:    "John",
													LastName:     "Doe",
													Email:        "john.doe@example.com",
													City:         "New York",
													State:        "NY",
													Phone:        "123-456-7890",
													Fax:          "123-456-7891",
													Address:      "123 Main St, New York, NY 10001",
													CellPhone:    "987-654-3210",
													ZIP:          "10001",
													CountryCode:  1,
													GMTOffset:    5,
													AuthFlag:     0,
													WebAware:     0,
													DCPerms:      0,
													PublishEmail: wire.ICQUserFlagPublishEmailYes,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:      wire.ICQStatusCodeOK,
													ReqSubType:   wire.ICQDBQueryMetaReplyMoreInfo,
													Age:          30,
													Gender:       1,
													HomePageAddr: "https://johnsdomain.com",
													BirthYear:    1990,
													BirthMonth:   6,
													BirthDay:     15,
													Lang1:        1,
													Lang2:        2,
													Lang3:        3,
													City:         "New York",
													State:        "NY",
													CountryCode:  1,
													TimeZone:     5,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00EB_DBQueryMetaReplyExtEmailInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyExtEmailInfo,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x010E_DBQueryMetaReplyHomePageCat{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyHomePageCat,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00D2_DBQueryMetaReplyWorkInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyWorkInfo,
													ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo: wire.ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
														City:           "Los Angeles",
														State:          "CA",
														Phone:          "234-567-8901",
														Fax:            "234-567-8902",
														Address:        "456 Work St, Los Angeles, CA 90001",
														ZIP:            "90001",
														CountryCode:    1,
														Company:        "TechCorp",
														Department:     "Engineering",
														Position:       "Staff Software Engineer",
														OccupationCode: 1234,
														WebPage:        "https://techcorp.com",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00E6_DBQueryMetaReplyNotes{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyNotes,
													ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes: wire.ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
														Notes: "This is a test user.",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00F0_DBQueryMetaReplyInterests{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyInterests,
													Interests: []struct {
														Code    uint16
														Keyword string `oscar:"len_prefix=uint16,nullterm"`
													}{
														{
															Code:    5678,
															Keyword: "Programming",
														},
														{
															Code:    6789,
															Keyword: "Gaming",
														},
														{
															Code:    7890,
															Keyword: "Music",
														},
														{
															Code:    8901,
															Keyword: "Traveling",
														},
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00FA_DBQueryMetaReplyAffiliations{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyAffiliations,
													ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations: wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
														PastAffiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    9012,
																Keyword: "College",
															},
															{
																Code:    1233,
																Keyword: "High School",
															},
															{
																Code:    3456,
																Keyword: "Previous Job",
															},
														},
														Affiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    4567,
																Keyword: "Professional Org",
															},
															{
																Code:    5678,
																Keyword: "Alumni Group",
															},
															{
																Code:    6789,
																Keyword: "Community Group",
															},
														},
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "unpublished email hidden from another user",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Notes: state.ICQUserNotes{
										Notes: "This is a test user.",
									},
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										BirthDay:     15,
										BirthMonth:   6,
										BirthYear:    1990,
										Gender:       1,
										HomePageAddr: "https://johnsdomain.com",
										Lang1:        1,
										Lang2:        2,
										Lang3:        3,
									},
									Basic: state.ICQBasicInfo{
										CellPhone:    "987-654-3210",
										CountryCode:  1,
										EmailAddress: "john.doe@example.com",
										FirstName:    "John",
										GMTOffset:    5,
										Address:      "123 Main St, New York, NY 10001",
										City:         "New York",
										Fax:          "123-456-7891",
										Phone:        "123-456-7890",
										State:        "NY",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
										PublishEmail: false,
										ZIPCode:      "10001",
									},
									Work: state.ICQWorkInfo{
										Company:        "TechCorp",
										Department:     "Engineering",
										OccupationCode: 1234,
										Position:       "Staff Software Engineer",
										Address:        "456 Work St, Los Angeles, CA 90001",
										City:           "Los Angeles",
										CountryCode:    1,
										Fax:            "234-567-8902",
										Phone:          "234-567-8901",
										State:          "CA",
										WebPage:        "https://techcorp.com",
										ZIPCode:        "90001",
									},
									Interests: state.ICQInterests{
										Code1:    5678,
										Keyword1: "Programming",
										Code2:    6789,
										Keyword2: "Gaming",
										Code3:    7890,
										Keyword3: "Music",
										Code4:    8901,
										Keyword4: "Traveling",
									},
									Affiliations: state.ICQAffiliations{
										CurrentCode1:    4567,
										CurrentKeyword1: "Professional Org",
										CurrentCode2:    5678,
										CurrentKeyword2: "Alumni Group",
										CurrentCode3:    6789,
										CurrentKeyword3: "Community Group",
										PastCode1:       9012,
										PastKeyword1:    "College",
										PastCode2:       1233,
										PastKeyword2:    "High School",
										PastCode3:       3456,
										PastKeyword3:    "Previous Job",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00C8_DBQueryMetaReplyBasicInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyBasicInfo,

													Nickname:     "CoolUser123",
													FirstName:    "John",
													LastName:     "Doe",
													Email:        "",
													City:         "New York",
													State:        "NY",
													Phone:        "123-456-7890",
													Fax:          "123-456-7891",
													Address:      "123 Main St, New York, NY 10001",
													CellPhone:    "987-654-3210",
													ZIP:          "10001",
													CountryCode:  1,
													GMTOffset:    5,
													AuthFlag:     0,
													WebAware:     0,
													DCPerms:      0,
													PublishEmail: wire.ICQUserFlagPublishEmailNo,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:      wire.ICQStatusCodeOK,
													ReqSubType:   wire.ICQDBQueryMetaReplyMoreInfo,
													Age:          30,
													Gender:       1,
													HomePageAddr: "https://johnsdomain.com",
													BirthYear:    1990,
													BirthMonth:   6,
													BirthDay:     15,
													Lang1:        1,
													Lang2:        2,
													Lang3:        3,
													City:         "New York",
													State:        "NY",
													CountryCode:  1,
													TimeZone:     5,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00EB_DBQueryMetaReplyExtEmailInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyExtEmailInfo,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x010E_DBQueryMetaReplyHomePageCat{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyHomePageCat,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00D2_DBQueryMetaReplyWorkInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyWorkInfo,
													ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo: wire.ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
														City:           "Los Angeles",
														State:          "CA",
														Phone:          "234-567-8901",
														Fax:            "234-567-8902",
														Address:        "456 Work St, Los Angeles, CA 90001",
														ZIP:            "90001",
														CountryCode:    1,
														Company:        "TechCorp",
														Department:     "Engineering",
														Position:       "Staff Software Engineer",
														OccupationCode: 1234,
														WebPage:        "https://techcorp.com",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00E6_DBQueryMetaReplyNotes{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyNotes,
													ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes: wire.ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
														Notes: "This is a test user.",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00F0_DBQueryMetaReplyInterests{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyInterests,
													Interests: []struct {
														Code    uint16
														Keyword string `oscar:"len_prefix=uint16,nullterm"`
													}{
														{
															Code:    5678,
															Keyword: "Programming",
														},
														{
															Code:    6789,
															Keyword: "Gaming",
														},
														{
															Code:    7890,
															Keyword: "Music",
														},
														{
															Code:    8901,
															Keyword: "Traveling",
														},
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00FA_DBQueryMetaReplyAffiliations{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyAffiliations,
													ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations: wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
														PastAffiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    9012,
																Keyword: "College",
															},
															{
																Code:    1233,
																Keyword: "High School",
															},
															{
																Code:    3456,
																Keyword: "Previous Job",
															},
														},
														Affiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    4567,
																Keyword: "Professional Org",
															},
															{
																Code:    5678,
																Keyword: "Alumni Group",
															},
															{
																Code:    6789,
																Keyword: "Community Group",
															},
														},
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "unpublished email shown to its owner",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("123456789", sessOptUIN(123456789)),
			req: wire.ICQ_0x07D0_0x051F_DBQueryMetaReqSearchByUIN{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Notes: state.ICQUserNotes{
										Notes: "This is a test user.",
									},
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										BirthDay:     15,
										BirthMonth:   6,
										BirthYear:    1990,
										Gender:       1,
										HomePageAddr: "https://johnsdomain.com",
										Lang1:        1,
										Lang2:        2,
										Lang3:        3,
									},
									Basic: state.ICQBasicInfo{
										CellPhone:    "987-654-3210",
										CountryCode:  1,
										EmailAddress: "john.doe@example.com",
										FirstName:    "John",
										GMTOffset:    5,
										Address:      "123 Main St, New York, NY 10001",
										City:         "New York",
										Fax:          "123-456-7891",
										Phone:        "123-456-7890",
										State:        "NY",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
										PublishEmail: false,
										ZIPCode:      "10001",
									},
									Work: state.ICQWorkInfo{
										Company:        "TechCorp",
										Department:     "Engineering",
										OccupationCode: 1234,
										Position:       "Staff Software Engineer",
										Address:        "456 Work St, Los Angeles, CA 90001",
										City:           "Los Angeles",
										CountryCode:    1,
										Fax:            "234-567-8902",
										Phone:          "234-567-8901",
										State:          "CA",
										WebPage:        "https://techcorp.com",
										ZIPCode:        "90001",
									},
									Interests: state.ICQInterests{
										Code1:    5678,
										Keyword1: "Programming",
										Code2:    6789,
										Keyword2: "Gaming",
										Code3:    7890,
										Keyword3: "Music",
										Code4:    8901,
										Keyword4: "Traveling",
									},
									Affiliations: state.ICQAffiliations{
										CurrentCode1:    4567,
										CurrentKeyword1: "Professional Org",
										CurrentCode2:    5678,
										CurrentKeyword2: "Alumni Group",
										CurrentCode3:    6789,
										CurrentKeyword3: "Community Group",
										PastCode1:       9012,
										PastKeyword1:    "College",
										PastCode2:       1233,
										PastKeyword2:    "High School",
										PastCode3:       3456,
										PastKeyword3:    "Previous Job",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00C8_DBQueryMetaReplyBasicInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyBasicInfo,

													Nickname:     "CoolUser123",
													FirstName:    "John",
													LastName:     "Doe",
													Email:        "john.doe@example.com",
													City:         "New York",
													State:        "NY",
													Phone:        "123-456-7890",
													Fax:          "123-456-7891",
													Address:      "123 Main St, New York, NY 10001",
													CellPhone:    "987-654-3210",
													ZIP:          "10001",
													CountryCode:  1,
													GMTOffset:    5,
													AuthFlag:     0,
													WebAware:     0,
													DCPerms:      0,
													PublishEmail: wire.ICQUserFlagPublishEmailNo,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:      wire.ICQStatusCodeOK,
													ReqSubType:   wire.ICQDBQueryMetaReplyMoreInfo,
													Age:          30,
													Gender:       1,
													HomePageAddr: "https://johnsdomain.com",
													BirthYear:    1990,
													BirthMonth:   6,
													BirthDay:     15,
													Lang1:        1,
													Lang2:        2,
													Lang3:        3,
													City:         "New York",
													State:        "NY",
													CountryCode:  1,
													TimeZone:     5,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00EB_DBQueryMetaReplyExtEmailInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyExtEmailInfo,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x010E_DBQueryMetaReplyHomePageCat{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyHomePageCat,
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00D2_DBQueryMetaReplyWorkInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyWorkInfo,
													ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo: wire.ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
														City:           "Los Angeles",
														State:          "CA",
														Phone:          "234-567-8901",
														Fax:            "234-567-8902",
														Address:        "456 Work St, Los Angeles, CA 90001",
														ZIP:            "90001",
														CountryCode:    1,
														Company:        "TechCorp",
														Department:     "Engineering",
														Position:       "Staff Software Engineer",
														OccupationCode: 1234,
														WebPage:        "https://techcorp.com",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00E6_DBQueryMetaReplyNotes{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyNotes,
													ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes: wire.ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
														Notes: "This is a test user.",
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
									Flags:     wire.SNACFlagsMoreToCome,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00F0_DBQueryMetaReplyInterests{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyInterests,
													Interests: []struct {
														Code    uint16
														Keyword string `oscar:"len_prefix=uint16,nullterm"`
													}{
														{
															Code:    5678,
															Keyword: "Programming",
														},
														{
															Code:    6789,
															Keyword: "Gaming",
														},
														{
															Code:    7890,
															Keyword: "Music",
														},
														{
															Code:    8901,
															Keyword: "Traveling",
														},
													},
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00FA_DBQueryMetaReplyAffiliations{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:    wire.ICQStatusCodeOK,
													ReqSubType: wire.ICQDBQueryMetaReplyAffiliations,
													ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations: wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
														PastAffiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    9012,
																Keyword: "College",
															},
															{
																Code:    1233,
																Keyword: "High School",
															},
															{
																Code:    3456,
																Keyword: "Previous Job",
															},
														},
														Affiliations: []struct {
															Code    uint16
															Keyword string `oscar:"len_prefix=uint16,nullterm"`
														}{
															{
																Code:    4567,
																Keyword: "Professional Org",
															},
															{
																Code:    5678,
																Keyword: "Alumni Group",
															},
															{
																Code:    6789,
																Keyword: "Community Group",
															},
														},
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
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), params.UIN).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				messageRelayer: messageRelayer,
				timeNow:        tt.timeNow,
				userFinder:     userFinder,
			}
			err := s.FullUserInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_OfflineMsgReq(t *testing.T) {
	tests := []struct {
		name                string
		seq                 uint16
		instance            *state.SessionInstance
		mockParams          mockParams
		wantErr             error
		wantICBMSenderCalls int
	}{
		{
			name:     "send offline IM, offline friend request to non-feedbag client",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, func() []wire.ICBMCh1Fragment {
													frags, err := wire.ICBMFragmentListASCII("hello!")
													assert.NoError(t, err)
													return frags
												}()),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
								{
									Sender:    state.NewIdentScreenName("33333333"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelICQ,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVData, func() []byte {
													msg := wire.ICBMCh4Message{
														UIN:         33333333,
														MessageType: wire.ICBMExtendedMsgTypeAuthReq,
														Flags:       0,
														Message:     "please add me to your contacts list",
													}
													buf := &bytes.Buffer{}
													assert.NoError(t, wire.MarshalLE(msg, buf))
													return buf.Bytes()
												}()),
											},
										},
									},
									Sent: time.Date(2024, time.August, 1, 8, 2, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									Flags:     wire.SNACFlagsMoreToCome,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0041_DBQueryOfflineMsgReply{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReply,
														Seq:     1,
													},
													SenderUIN: 22222222,
													Year:      uint16(2024),
													Month:     uint8(8),
													Day:       uint8(2),
													Hour:      uint8(12),
													Minute:    uint8(5),
													MsgType:   wire.ICBMExtendedMsgTypePlain,
													Message:   "hello!",
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									Flags:     wire.SNACFlagsMoreToCome,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0041_DBQueryOfflineMsgReply{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReply,
														Seq:     1,
													},
													SenderUIN: 33333333,
													Year:      uint16(2024),
													Month:     uint8(8),
													Day:       uint8(1),
													Hour:      uint8(8),
													Minute:    uint8(2),
													MsgType:   wire.ICBMExtendedMsgTypeAuthReq,
													Message:   "please add me to your contacts list",
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0042_DBQueryOfflineMsgReplyLast{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReplyLast,
														Seq:     1,
													},
													DroppedMessages: 0,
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
			wantICBMSenderCalls: 0,
		},
		{
			name:     "send offline IM; ICQ auth request uses feedbag path (no legacy offline reply for auth)",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111), sessOptFeedbagEnabled),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("33333333"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelICQ,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVData, func() []byte {
													msg := wire.ICBMCh4Message{
														UIN:         33333333,
														MessageType: wire.ICBMExtendedMsgTypeAuthReq,
														Flags:       0,
														Message:     "please add me to your contacts list",
													}
													buf := &bytes.Buffer{}
													assert.NoError(t, wire.MarshalLE(msg, buf))
													return buf.Bytes()
												}()),
											},
										},
									},
									Sent: time.Date(2024, time.August, 1, 8, 2, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0042_DBQueryOfflineMsgReplyLast{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReplyLast,
														Seq:     1,
													},
													DroppedMessages: 0,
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
			wantICBMSenderCalls: 1,
		},
		{
			name:     "relay offline IM from AIM sender via ICBM ChannelMsgToClient",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("aimsender"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										Cookie:    1234,
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, func() []wire.ICBMCh1Fragment {
													frags, err := wire.ICBMFragmentListASCII("hello from AIM!")
													assert.NoError(t, err)
													return frags
												}()),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					// Retrieval answers the requesting instance, both the message
					// itself and the end-of-messages envelope.
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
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
											ScreenName: "aimsender",
										},
										TLVRestBlock: wire.TLVRestBlock{},
									}
									frags, err := wire.ICBMFragmentListASCII("hello from AIM!")
									assert.NoError(t, err)
									msg.Append(wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags))
									msg.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC).Unix())))
									return msg
								}(),
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0042_DBQueryOfflineMsgReplyLast{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReplyLast,
														Seq:     1,
													},
													DroppedMessages: 0,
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
			wantICBMSenderCalls: 0,
		},
		{
			name:     "unicode offline IM from ICQ sender is transcoded to the legacy charset",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									Flags:     wire.SNACFlagsMoreToCome,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0041_DBQueryOfflineMsgReply{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReply,
														Seq:     1,
													},
													SenderUIN: 22222222,
													Year:      uint16(2024),
													Month:     uint8(8),
													Day:       uint8(2),
													Hour:      uint8(12),
													Minute:    uint8(5),
													MsgType:   wire.ICBMExtendedMsgTypePlain,
													Message:   "\xef\xf0\xe8\xe2\xe5\xf2", // "привет" in Windows-1251
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message:    offlineMsgReplyLast(11111111, 1, 1234),
						},
					},
				},
			},
		},
		{
			name:     "unicode offline IM from ICQ sender is transcoded to the legacy charset for a unicode-capable recipient",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111), sessOptCaps(wire.CapUTF8Messages)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									Flags:     wire.SNACFlagsMoreToCome,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0041_DBQueryOfflineMsgReply{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReply,
														Seq:     1,
													},
													SenderUIN: 22222222,
													Year:      uint16(2024),
													Month:     uint8(8),
													Day:       uint8(2),
													Hour:      uint8(12),
													Minute:    uint8(5),
													MsgType:   wire.ICBMExtendedMsgTypePlain,
													Message:   "\xef\xf0\xe8\xe2\xe5\xf2", // "привет" in Windows-1251
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message:    offlineMsgReplyLast(11111111, 1, 1234),
						},
					},
				},
			},
		},
		{
			name:     "unicode offline IM from AIM sender is transcoded to the legacy charset",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("aimsender"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										Cookie:    1234,
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentListUnicode(t, "привет")),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICBM,
									SubGroup:  wire.ICBMChannelMsgToClient,
									RequestID: wire.ReqIDFromServer,
								},
								Body: func() wire.SNAC_0x04_0x07_ICBMChannelMsgToClient {
									msg := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
										Cookie:       1234,
										ChannelID:    wire.ICBMChannelIM,
										TLVUserInfo:  wire.TLVUserInfo{ScreenName: "aimsender"},
										TLVRestBlock: wire.TLVRestBlock{},
									}
									msg.Append(wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentList(t, "\xef\xf0\xe8\xe2\xe5\xf2")))
									msg.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC).Unix())))
									return msg
								}(),
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message:    offlineMsgReplyLast(11111111, 1, 1234),
						},
					},
				},
			},
		},
		{
			name:     "skip offline messages with no ICQ offline representation, deliver the rest",
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			mockParams: mockParams{
				offlineMessageManagerParams: offlineMessageManagerParams{
					retrieveMessagesParams: retrieveMessagesParams{
						{
							recipIn: state.NewIdentScreenName("11111111"),
							messagesOut: []state.OfflineMessage{
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelRendezvous,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVData, []byte{0x00, 0x00}),
											},
										},
									},
									Sent: time.Date(2024, time.August, 1, 8, 2, 0, 0, time.UTC),
								},
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
									},
									Sent: time.Date(2024, time.August, 1, 8, 3, 0, 0, time.UTC),
								},
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelICQ,
									},
									Sent: time.Date(2024, time.August, 1, 8, 4, 0, 0, time.UTC),
								},
								{
									Sender:    state.NewIdentScreenName("22222222"),
									Recipient: state.NewIdentScreenName("11111111"),
									Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
										ChannelID: wire.ICBMChannelIM,
										TLVRestBlock: wire.TLVRestBlock{
											TLVList: wire.TLVList{
												wire.NewTLVBE(wire.ICBMTLVAOLIMData, mustICBMFragmentList(t, "hello!")),
											},
										},
									},
									Sent: time.Date(2024, time.August, 2, 12, 5, 0, 0, time.UTC),
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									Flags:     wire.SNACFlagsMoreToCome,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x0041_DBQueryOfflineMsgReply{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryOfflineMsgReply,
														Seq:     1,
													},
													SenderUIN: 22222222,
													Year:      uint16(2024),
													Month:     uint8(8),
													Day:       uint8(2),
													Hour:      uint8(12),
													Minute:    uint8(5),
													MsgType:   wire.ICBMExtendedMsgTypePlain,
													Message:   "hello!",
												},
											}),
										},
									},
								},
							},
						},
						{
							screenName: state.NewIdentScreenName("11111111"),
							message:    offlineMsgReplyLast(11111111, 1, 1234),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offlineMessageManager := newMockOfflineMessageManager(t)
			for _, params := range tt.mockParams.retrieveMessagesParams {
				offlineMessageManager.EXPECT().
					RetrieveMessages(matchContext(), params.recipIn).
					Return(params.messagesOut, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().
					RelayToScreenName(mock.Anything, params.screenName, params.message)
			}
			for _, params := range tt.mockParams.relayToSelfParams {
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, matchSession(params.screenName), params.message)
			}

			var feedbagSenderCalls int

			s := NewICQService(messageRelayer, nil, nil, slog.Default(), nil, offlineMessageManager, charmap.Windows1251)
			s.forwardICQAuthEvents = func(ctx context.Context, sender state.IdentScreenName, recipient state.IdentScreenName, authMsg wire.ICBMCh4Message) error {
				feedbagSenderCalls++
				return nil
			}
			err := s.OfflineMsgReq(context.Background(), wire.SNACFrame{RequestID: 1234}, tt.instance, tt.seq)
			assert.NoError(t, err)
			assert.Equal(t, tt.wantICBMSenderCalls, feedbagSenderCalls)
		})
	}
}

// offlineMsgReplyLast builds the end-of-offline-messages DB reply.
func offlineMsgReplyLast(uin uint32, seq uint16, requestID uint32) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICQ,
			SubGroup:  wire.ICQDBReply,
			RequestID: requestID,
		},
		Body: wire.SNAC_0x15_0x02_DBReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
						Message: wire.ICQ_0x0042_DBQueryOfflineMsgReplyLast{
							ICQMetadata: wire.ICQMetadata{
								UIN:     uin,
								ReqType: wire.ICQDBQueryOfflineMsgReplyLast,
								Seq:     seq,
							},
						},
					}),
				},
			},
		},
	}
}

func TestICQService_SetAffiliations(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
				PastAffiliations: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    1,
						Keyword: "kw1",
					},
					{
						Code:    2,
						Keyword: "kw2",
					},
					{
						Code:    3,
						Keyword: "kw3",
					},
				},
				Affiliations: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    4,
						Keyword: "kw4",
					},
					{
						Code:    5,
						Keyword: "kw5",
					},
					{
						Code:    6,
						Keyword: "kw6",
					},
				},
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setAffiliationsParams: setAffiliationsParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQAffiliations{
								PastCode1:       1,
								PastKeyword1:    "kw1",
								PastCode2:       2,
								PastKeyword2:    "kw2",
								PastCode3:       3,
								PastKeyword3:    "kw3",
								CurrentCode1:    4,
								CurrentKeyword1: "kw4",
								CurrentCode2:    5,
								CurrentKeyword2: "kw5",
								CurrentCode3:    6,
								CurrentKeyword3: "kw6",
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetAffiliations,
													Success:    wire.ICQStatusCodeOK,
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
		},
		{
			name:     "err: unexpected affiliations count",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
				PastAffiliations: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    1,
						Keyword: "kw1",
					},
				},
				Affiliations: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    4,
						Keyword: "kw4",
					},
				},
			},
			wantErr: errICQBadRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setAffiliationsParams {
				userUpdater.EXPECT().
					SetAffiliations(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetAffiliations(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestICQService_SetEmails(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x040B_DBQueryMetaReqSetEmails
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x040B_DBQueryMetaReqSetEmails{
				Emails: []struct {
					Publish uint8
					Email   string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Publish: 1,
						Email:   "test@aol.com",
					},
				},
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetEmails,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				logger:         slog.Default(),
				messageRelayer: messageRelayer,
			}
			err := s.SetEmails(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetICQInfo(t *testing.T) {
	// existingUser is the snapshot returned by FindByUIN; the merge logic
	// must preserve any fields whose TLV is not present in the request.
	existingUser := state.User{
		IdentScreenName: state.NewIdentScreenName("100003"),
		ICQInfo: state.ICQInfo{
			Basic: state.ICQBasicInfo{
				FirstName:    "OldFirst",
				LastName:     "OldLast",
				Nickname:     "OldNick",
				EmailAddress: "old@example.com",
				PublishEmail: false,
				City:         "OldCity",
				State:        "OldState",
				CountryCode:  111,
				Address:      "Old Addr",
				ZIPCode:      "11111",
				Phone:        "111",
				Fax:          "222",
				CellPhone:    "333",
				GMTOffset:    1,
			},
			More: state.ICQMoreInfo{
				Gender:       1,
				HomePageAddr: "http://old.example.com",
				BirthYear:    1980,
				BirthMonth:   1,
				BirthDay:     1,
				Lang1:        9,
				Lang2:        9,
				Lang3:        9,
			},
			Work: state.ICQWorkInfo{
				Company:        "OldCo",
				Department:     "OldDept",
				Position:       "OldPos",
				OccupationCode: 99,
				Address:        "OldWorkAddr",
				City:           "OldWorkCity",
				State:          "OldWorkState",
				CountryCode:    222,
				ZIPCode:        "22222",
				Phone:          "777",
				Fax:            "888",
				WebPage:        "http://oldco.example.com",
			},
			Permissions: state.ICQPermissions{
				AuthRequired: true,
				WebAware:     false,
			},
			Interests: state.ICQInterests{
				Code1:    91,
				Keyword1: "old1",
				Code2:    92,
				Keyword2: "old2",
				Code3:    93,
				Keyword3: "old3",
				Code4:    94,
				Keyword4: "old4",
			},
			Affiliations: state.ICQAffiliations{
				CurrentCode1:    81,
				CurrentKeyword1: "oldaff1",
				CurrentCode2:    82,
				CurrentKeyword2: "oldaff2",
				CurrentCode3:    83,
				CurrentKeyword3: "oldaff3",
				PastCode1:       71,
				PastKeyword1:    "oldpast1",
				PastCode2:       72,
				PastKeyword2:    "oldpast2",
				PastCode3:       73,
				PastKeyword3:    "oldpast3",
			},
			Notes: state.ICQUserNotes{
				Notes: "old notes",
			},
			HomepageCategory: state.ICQHomepageCategory{
				Enabled:     false,
				Index:       7,
				Description: "old hpcat",
			},
		},
	}

	setFullInfoMergedHappy := state.ICQInfo{
		Basic: state.ICQBasicInfo{
			FirstName:          "John",
			LastName:           "Doe",
			Nickname:           "Johnny",
			EmailAddress:       "j@d.com",
			PublishEmail:       true,
			City:               "Anytown",
			State:              "CA",
			CountryCode:        840,
			Address:            "123 Main St",
			ZIPCode:            "94016",
			Phone:              "555-1111",
			Fax:                "555-2222",
			CellPhone:          "555-3333",
			GMTOffset:          5,
			OriginallyFromCity: "Birthtown",
		},
		More: state.ICQMoreInfo{
			Gender:       2,
			HomePageAddr: "http://johnd.example.com",
			BirthYear:    1990,
			BirthMonth:   5,
			BirthDay:     15,
			Lang1:        9,
			Lang2:        9,
			Lang3:        9,
		},
		Work: state.ICQWorkInfo{
			Company:        "Acme",
			Department:     "Eng",
			Position:       "SWE",
			OccupationCode: 42,
			Address:        "1 Acme Way",
			City:           "Workville",
			State:          "WA",
			CountryCode:    840,
			ZIPCode:        "98101",
			Phone:          "555-4444",
			Fax:            "555-5555",
			WebPage:        "http://acme.example.com",
		},
		Permissions: state.ICQPermissions{
			AuthRequired: false,
			WebAware:     true,
			AllowSpam:    false,
		},
		Notes: state.ICQUserNotes{Notes: "all about me"},
		Interests: state.ICQInterests{
			Code1: 1, Keyword1: "kw1",
			Code2: 2, Keyword2: "kw2",
		},
		Affiliations: state.ICQAffiliations{
			CurrentCode1: 10, CurrentKeyword1: "aff1",
			PastCode1: 20, PastKeyword1: "past1",
		},
		HomepageCategory: state.ICQHomepageCategory{
			Enabled:     true,
			Index:       3,
			Description: "hpkw",
		},
	}

	setFullInfoMergedFirstName := existingUser.ICQInfo
	setFullInfoMergedFirstName.Basic = state.ICQBasicInfo{
		FirstName:    "Jane",
		LastName:     "OldLast",
		Nickname:     "OldNick",
		EmailAddress: "old@example.com",
		PublishEmail: false,
		City:         "OldCity",
		State:        "OldState",
		CountryCode:  111,
		Address:      "Old Addr",
		ZIPCode:      "11111",
		Phone:        "111",
		Fax:          "222",
		CellPhone:    "333",
		GMTOffset:    1,
	}

	setFullInfoMergedLang := existingUser.ICQInfo
	setFullInfoMergedLang.More = state.ICQMoreInfo{
		Gender:       1,
		HomePageAddr: "http://old.example.com",
		BirthYear:    1980,
		BirthMonth:   1,
		BirthDay:     1,
		Lang1:        1,
		Lang2:        2,
		Lang3:        0,
	}

	sstring := func(tag uint16, v string) wire.TLV {
		return wire.NewTLVLE(tag, struct {
			V string `oscar:"len_prefix=uint16,nullterm"`
		}{V: v})
	}

	expectedReply := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICQ,
			SubGroup:  wire.ICQDBReply,
			RequestID: 1234,
		},
		Body: wire.SNAC_0x15_0x02_DBReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
						Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
							ICQMetadata: wire.ICQMetadata{
								UIN:     100003,
								ReqType: wire.ICQDBQueryMetaReply,
								Seq:     1,
							},
							ReqSubType: wire.ICQDBQueryMetaReplySetFullInfo,
							Success:    wire.ICQStatusCodeOK,
						},
					}),
				},
			},
		},
	}

	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path full update",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						sstring(wire.ICQTLVTagsFirstName, "John"),
						sstring(wire.ICQTLVTagsLastName, "Doe"),
						sstring(wire.ICQTLVTagsNickname, "Johnny"),
						wire.NewTLVLE(wire.ICQTLVTagsEmail, struct {
							Email   string `oscar:"len_prefix=uint16,nullterm"`
							Publish uint8
						}{Email: "j@d.com", Publish: 0}),
						sstring(wire.ICQTLVTagsHomeCityName, "Anytown"),
						sstring(wire.ICQTLVTagsHomeStateAbbr, "CA"),
						wire.NewTLVLE(wire.ICQTLVTagsHomeCountryCode, uint16(840)),
						sstring(wire.ICQTLVTagsHomeStreetAddress, "123 Main St"),
						wire.NewTLVLE(wire.ICQTLVTagsHomeZipCode, uint32(94016)),
						sstring(wire.ICQTLVTagsHomePhoneNumber, "555-1111"),
						sstring(wire.ICQTLVTagsHomeFaxNumber, "555-2222"),
						sstring(wire.ICQTLVTagsHomeCellularPhoneNumber, "555-3333"),
						wire.NewTLVLE(wire.ICQTLVTagsGMTOffset, uint8(5)),

						wire.NewTLVLE(wire.ICQTLVTagsGender, uint8(2)),
						wire.NewTLVLE(wire.ICQTLVTagsBirthdayInfo, struct {
							Year  uint16
							Month uint16
							Day   uint16
						}{Year: 1990, Month: 5, Day: 15}),
						sstring(wire.ICQTLVTagsHomepageURL, "http://johnd.example.com"),
						sstring(wire.ICQTLVTagsWorkCompanyName, "Acme"),
						sstring(wire.ICQTLVTagsWorkDepartmentName, "Eng"),
						sstring(wire.ICQTLVTagsWorkPositionTitle, "SWE"),
						wire.NewTLVLE(wire.ICQTLVTagsWorkOccupationCode, uint16(42)),
						sstring(wire.ICQTLVTagsWorkStreetAddress, "1 Acme Way"),
						sstring(wire.ICQTLVTagsWorkCityName, "Workville"),
						sstring(wire.ICQTLVTagsWorkStateName, "WA"),
						wire.NewTLVLE(wire.ICQTLVTagsWorkCountryCode, uint16(840)),
						wire.NewTLVLE(wire.ICQTLVTagsWorkZipCode, uint32(98101)),
						sstring(wire.ICQTLVTagsWorkPhoneNumber, "555-4444"),
						sstring(wire.ICQTLVTagsWorkFaxNumber, "555-5555"),
						sstring(wire.ICQTLVTagsWorkWebpageURL, "http://acme.example.com"),

						wire.NewTLVLE(wire.ICQTLVTagsAuthorizationPermissions, uint8(1)),
						wire.NewTLVLE(wire.ICQTLVTagsShowWebStatusPermissions, uint8(1)),

						sstring(wire.ICQTLVTagsNotesText, "all about me"),

						wire.NewTLVLE(wire.ICQTLVTagsInterestsNode, wire.ICQInterests{Code: 1, Keyword: "kw1"}),
						wire.NewTLVLE(wire.ICQTLVTagsInterestsNode, wire.ICQInterests{Code: 2, Keyword: "kw2"}),

						wire.NewTLVLE(wire.ICQTLVTagsAffiliationsNode, wire.ICQInterests{Code: 10, Keyword: "aff1"}),
						wire.NewTLVLE(wire.ICQTLVTagsPastInfoNode, wire.ICQInterests{Code: 20, Keyword: "past1"}),

						wire.NewTLVLE(wire.ICQTLVTagsHomepageCategoryKeywords, wire.ICQInterests{Code: 3, Keyword: "hpkw"}),

						sstring(wire.ICQTLVTagsOriginallyFromCity, "Birthtown"),

						// unsupported tags should be ignored without error
						wire.NewTLVLE(wire.ICQTLVTagsUIN, uint32(100003)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN:    100003,
							result: existingUser,
						},
					},
				},
				icqUserUpdaterParams: icqUserUpdaterParams{
					setFullInfoParams: setFullInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							info: setFullInfoMergedHappy,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message:    expectedReply,
						},
					},
				},
			},
		},
		{
			name:     "single field merges with existing user",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						sstring(wire.ICQTLVTagsFirstName, "Jane"),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN:    100003,
							result: existingUser,
						},
					},
				},
				icqUserUpdaterParams: icqUserUpdaterParams{
					setFullInfoParams: setFullInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							info: setFullInfoMergedFirstName,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message:    expectedReply,
						},
					},
				},
			},
		},
		{
			name:     "multi-language replaces all slots",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsSpokenLanguage, uint8(1)),
						wire.NewTLVLE(wire.ICQTLVTagsSpokenLanguage, uint8(2)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN:    100003,
							result: existingUser,
						},
					},
				},
				icqUserUpdaterParams: icqUserUpdaterParams{
					setFullInfoParams: setFullInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							info: setFullInfoMergedLang,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message:    expectedReply,
						},
					},
				},
			},
		},
		{
			name:     "only unsupported TLVs - reply ack and SetFullInfo with unchanged merged profile",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVLE(wire.ICQTLVTagsUIN, uint32(100003)),
						wire.NewTLVLE(wire.ICQTLVTagsAge, uint16(34)),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN:    100003,
							result: existingUser,
						},
					},
				},
				icqUserUpdaterParams: icqUserUpdaterParams{
					setFullInfoParams: setFullInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							info: existingUser.ICQInfo,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message:    expectedReply,
						},
					},
				},
			},
		},
		{
			name:     "FindByUIN error propagates",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0C3A_DBQueryMetaReqSetFullInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						sstring(wire.ICQTLVTagsFirstName, "Jane"),
					},
				},
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 100003,
							err: state.ErrNoUser,
						},
					},
				},
			},
			wantErr: state.ErrNoUser,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), params.UIN).
					Return(params.result, params.err)
			}

			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setFullInfoParams {
				userUpdater.EXPECT().
					SetICQInfo(matchContext(), params.name, params.info).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				logger:         slog.Default(),
				userFinder:     userFinder,
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetICQInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestICQService_SetICQPhone(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0654_DBQueryMetaReqSetICQPhone
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req:      wire.ICQ_0x07D0_0x0654_DBQueryMetaReqSetICQPhone{},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetICQPhone,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				logger:         slog.Default(),
				messageRelayer: messageRelayer,
			}
			err := s.SetICQPhone(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetBasicInfo(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x03EA_DBQueryMetaReqSetBasicInfo
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x03EA_DBQueryMetaReqSetBasicInfo{
				CellPhone:    "123-456-7890",
				CountryCode:  1,
				EmailAddress: "test@example.com",
				FirstName:    "John",
				GMTOffset:    5,
				HomeAddress:  "123 Main St",
				City:         "Anytown",
				Fax:          "098-765-4321",
				Phone:        "111-222-3333",
				State:        "CA",
				LastName:     "Doe",
				Nickname:     "Johnny",
				PublishEmail: wire.ICQUserFlagPublishEmailYes,
				ZIP:          "12345",
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setBasicInfoParams: setBasicInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQBasicInfo{
								CellPhone:    "123-456-7890",
								CountryCode:  1,
								EmailAddress: "test@example.com",
								FirstName:    "John",
								GMTOffset:    5,
								Address:      "123 Main St",
								City:         "Anytown",
								Fax:          "098-765-4321",
								Phone:        "111-222-3333",
								State:        "CA",
								LastName:     "Doe",
								Nickname:     "Johnny",
								PublishEmail: true,
								ZIPCode:      "12345",
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetBasicInfo,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setBasicInfoParams {
				userUpdater.EXPECT().
					SetBasicInfo(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetBasicInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetInterests(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0410_DBQueryMetaReqSetInterests
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0410_DBQueryMetaReqSetInterests{
				Interests: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    1,
						Keyword: "kw1",
					},
					{
						Code:    2,
						Keyword: "kw2",
					},
					{
						Code:    3,
						Keyword: "kw3",
					},
					{
						Code:    4,
						Keyword: "kw4",
					},
				},
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setInterestsParams: setInterestsParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQInterests{
								Code1:    1,
								Keyword1: "kw1",
								Code2:    2,
								Keyword2: "kw2",
								Code3:    3,
								Keyword3: "kw3",
								Code4:    4,
								Keyword4: "kw4",
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetInterests,
													Success:    wire.ICQStatusCodeOK,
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
		},
		{
			name:     "err: unexpected interest count",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0410_DBQueryMetaReqSetInterests{
				Interests: []struct {
					Code    uint16
					Keyword string `oscar:"len_prefix=uint16,nullterm"`
				}{
					{
						Code:    1,
						Keyword: "kw1",
					},
					{
						Code:    2,
						Keyword: "kw2",
					},
				},
			},
			wantErr: errICQBadRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setInterestsParams {
				userUpdater.EXPECT().
					SetInterests(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetInterests(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestICQService_SetMoreInfo(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x03FD_DBQueryMetaReqSetMoreInfo
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x03FD_DBQueryMetaReqSetMoreInfo{
				Age:          0,
				BirthDay:     7,
				BirthMonth:   8,
				BirthYear:    1994,
				Gender:       1,
				HomePageAddr: "http://www.johndoe.com",
				Lang1:        1,
				Lang2:        2,
				Lang3:        3,
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setMoreInfoParams: setMoreInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQMoreInfo{
								BirthDay:     7,
								BirthMonth:   8,
								BirthYear:    1994,
								Gender:       1,
								HomePageAddr: "http://www.johndoe.com",
								Lang1:        1,
								Lang2:        2,
								Lang3:        3,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetMoreInfo,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setMoreInfoParams {
				userUpdater.EXPECT().
					SetMoreInfo(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetMoreInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetPermissions(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0424_DBQueryMetaReqSetPermissions
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "authorization required",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0424_DBQueryMetaReqSetPermissions{
				Authorization: 0,
				WebAware:      1,
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setPermissionsParams: setPermissionsParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQPermissions{
								AuthRequired: true,
								WebAware:     true,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetPermissions,
													Success:    wire.ICQStatusCodeOK,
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
		},
		{
			name:     "authorization NOT required (1 == false)",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0424_DBQueryMetaReqSetPermissions{
				Authorization: 1,
				WebAware:      1,
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setPermissionsParams: setPermissionsParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQPermissions{
								AuthRequired: false,
								WebAware:     true,
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetPermissions,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setPermissionsParams {
				userUpdater.EXPECT().
					SetPermissions(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetPermissions(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetUserNotes(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
				Notes: "here is my note",
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setUserNotesParams: setUserNotesParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQUserNotes{
								Notes: "here is my note",
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetNotes,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setUserNotesParams {
				userUpdater.EXPECT().
					SetUserNotes(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetUserNotes(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetWorkInfo(t *testing.T) {
	tests := []struct {
		name       string
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo
		mockParams mockParams
		wantErr    error
	}{
		{
			name:     "happy path",
			seq:      1,
			instance: newTestInstance("100003", sessOptUIN(100003)),
			req: wire.ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
				Company:        "TechCorp Inc.",
				Department:     "Engineering",
				OccupationCode: 1023,
				Position:       "Staff Software Engineer",
				Address:        "456 Technology Blvd",
				City:           "Innovate City",
				CountryCode:    1,
				Fax:            "987-654-3210",
				Phone:          "222-333-4444",
				State:          "CA",
				WebPage:        "http://www.techcorp.com",
				ZIP:            "67890",
			},
			mockParams: mockParams{
				icqUserUpdaterParams: icqUserUpdaterParams{
					setWorkInfoParams: setWorkInfoParams{
						{
							name: state.NewIdentScreenName("100003"),
							data: state.ICQWorkInfo{
								Company:        "TechCorp Inc.",
								Department:     "Engineering",
								OccupationCode: 1023,
								Position:       "Staff Software Engineer",
								Address:        "456 Technology Blvd",
								City:           "Innovate City",
								CountryCode:    1,
								Fax:            "987-654-3210",
								Phone:          "222-333-4444",
								State:          "CA",
								WebPage:        "http://www.techcorp.com",
								ZIPCode:        "67890",
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("100003"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     100003,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplySetWorkInfo,
													Success:    wire.ICQStatusCodeOK,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userUpdater := newMockICQUserUpdater(t)
			for _, params := range tt.mockParams.setWorkInfoParams {
				userUpdater.EXPECT().
					SetWorkInfo(matchContext(), params.name, params.data).
					Return(params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
			}
			err := s.SetWorkInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_ShortUserInfo(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x04BA_DBQueryMetaReqShortInfo
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x04BA_DBQueryMetaReqShortInfo{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										Gender: 2,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john.doe@example.com",
										PublishEmail: true,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0104_DBQueryMetaReplyShortInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:       wire.ICQStatusCodeOK,
													ReqSubType:    wire.ICQDBQueryMetaReplyShortInfo,
													Nickname:      "CoolUser123",
													FirstName:     "John",
													LastName:      "Doe",
													Email:         "john.doe@example.com",
													Authorization: 0,
													Gender:        2,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "unpublished email hidden from another user",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x04BA_DBQueryMetaReqShortInfo{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										Gender: 2,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john.doe@example.com",
										PublishEmail: false,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0104_DBQueryMetaReplyShortInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:       wire.ICQStatusCodeOK,
													ReqSubType:    wire.ICQDBQueryMetaReplyShortInfo,
													Nickname:      "CoolUser123",
													FirstName:     "John",
													LastName:      "Doe",
													Email:         "",
													Authorization: 0,
													Gender:        2,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
		{
			name: "unpublished email shown to its owner",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("123456789", sessOptUIN(123456789)),
			req: wire.ICQ_0x07D0_0x04BA_DBQueryMetaReqShortInfo{
				UIN: 123456789,
			},
			mockParams: mockParams{
				icqUserFinderParams: icqUserFinderParams{
					findByUINParams: findByUINParams{
						{
							UIN: 123456789,
							result: state.User{
								IdentScreenName: state.NewIdentScreenName("123456789"),
								ICQInfo: state.ICQInfo{
									Permissions: state.ICQPermissions{
										AuthRequired: true,
									},
									More: state.ICQMoreInfo{
										Gender: 2,
									},
									Basic: state.ICQBasicInfo{
										EmailAddress: "john.doe@example.com",
										PublishEmail: false,
										FirstName:    "John",
										LastName:     "Doe",
										Nickname:     "CoolUser123",
									},
								},
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x0104_DBQueryMetaReplyShortInfo{
													ICQMetadata: wire.ICQMetadata{
														UIN:     123456789,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													Success:       wire.ICQStatusCodeOK,
													ReqSubType:    wire.ICQDBQueryMetaReplyShortInfo,
													Nickname:      "CoolUser123",
													FirstName:     "John",
													LastName:      "Doe",
													Email:         "john.doe@example.com",
													Authorization: 0,
													Gender:        2,
												},
											}),
										},
									},
								},
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("123456789"),
							result:     state.NewSession(),
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userFinder := newMockICQUserFinder(t)
			for _, params := range tt.mockParams.findByUINParams {
				userFinder.EXPECT().
					FindByUIN(matchContext(), params.UIN).
					Return(params.result, params.err)
			}

			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}

			s := ICQService{
				messageRelayer: messageRelayer,
				timeNow:        tt.timeNow,
				userFinder:     userFinder,
			}
			err := s.ShortUserInfo(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_XMLReqData(t *testing.T) {
	tests := []struct {
		name       string
		timeNow    func() time.Time
		seq        uint16
		instance   *state.SessionInstance
		req        wire.ICQ_0x07D0_0x0898_DBQueryMetaReqXMLReq
		mockParams mockParams
		wantErr    error
	}{
		{
			name: "happy path",
			timeNow: func() time.Time {
				return time.Date(2020, time.August, 1, 0, 0, 0, 0, time.UTC)
			},
			seq:      1,
			instance: newTestInstance("11111111", sessOptUIN(11111111)),
			req: wire.ICQ_0x07D0_0x0898_DBQueryMetaReqXMLReq{
				XMLRequest: "<xml></xml>",
			},
			mockParams: mockParams{
				messageRelayerParams: messageRelayerParams{
					relayToScreenNameParams: relayToScreenNameParams{
						{
							screenName: state.NewIdentScreenName("11111111"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.ICQ,
									SubGroup:  wire.ICQDBReply,
									RequestID: 1234,
								},
								Body: wire.SNAC_0x15_0x02_DBReply{
									TLVRestBlock: wire.TLVRestBlock{
										TLVList: wire.TLVList{
											wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
												Message: wire.ICQ_0x07DA_0x08A2_DBQueryMetaReplyXMLData{
													ICQMetadata: wire.ICQMetadata{
														UIN:     11111111,
														ReqType: wire.ICQDBQueryMetaReply,
														Seq:     1,
													},
													ReqSubType: wire.ICQDBQueryMetaReplyXMLData,
													Success:    wire.ICQStatusCodeErr,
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
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToScreenNameParams {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, params.screenName, params.message)
			}
			s := ICQService{
				messageRelayer: messageRelayer,
				timeNow:        tt.timeNow,
			}
			err := s.XMLReqData(context.Background(), tt.instance, wire.SNACFrame{RequestID: 1234}, tt.req, tt.seq)
			assert.NoError(t, err)
		})
	}
}

func TestICQService_SetPassword(t *testing.T) {
	ackFor := func(status uint8) wire.SNACMessage {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICQ,
				SubGroup:  wire.ICQDBReply,
				RequestID: 1234,
			},
			Body: wire.SNAC_0x15_0x02_DBReply{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.ICQTLVTagsMetadata, wire.ICQMessageReplyEnvelope{
							Message: wire.ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
								ICQMetadata: wire.ICQMetadata{
									UIN:     100003,
									ReqType: wire.ICQDBQueryMetaReply,
									Seq:     1,
								},
								ReqSubType: wire.ICQDBQueryMetaReplySetPassword,
								Success:    status,
							},
						}),
					},
				},
			},
		}
	}

	tests := []struct {
		name       string
		password   string
		storeErr   error
		wantStatus uint8
		wantErr    error
	}{
		{name: "password changed", password: "newpass1", wantStatus: wire.ICQStatusCodeOK},
		{name: "invalid password length", password: "123", storeErr: state.ErrPasswordInvalid, wantStatus: wire.ICQStatusCodeFail},
		{name: "runtime error", password: "newpass1", storeErr: io.EOF, wantErr: io.EOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			instance := newTestInstance("100003", sessOptUIN(100003))

			userUpdater := newMockICQUserUpdater(t)
			userUpdater.EXPECT().
				SetUserPassword(matchContext(), state.NewIdentScreenName("100003"), tt.password).
				Return(tt.storeErr)

			messageRelayer := newMockMessageRelayer(t)
			if tt.wantErr == nil {
				messageRelayer.EXPECT().RelayToScreenName(mock.Anything, state.NewIdentScreenName("100003"), ackFor(tt.wantStatus))
			}

			s := ICQService{
				userUpdater:    userUpdater,
				messageRelayer: messageRelayer,
				logger:         slog.Default(),
			}
			err := s.SetPassword(context.Background(), instance, wire.SNACFrame{RequestID: 1234},
				wire.ICQ_0x07D0_0x042E_DBQueryMetaReqSetPassword{Password: tt.password}, 1)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}
