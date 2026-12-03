package foodgroup

import (
	"bytes"
	"context"
	"crypto/md5"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/image/bmp"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestBARTService_UpsertItem(t *testing.T) {
	itemData := wire.BlankGIF()
	itemHash := wire.BlankGIFHash()

	invalidData := []byte("<script>alert(1)</script>")
	invalidHash := md5.Sum(invalidData)

	soundData := []byte("not an image")
	soundHashArr := md5.Sum(soundData)
	soundHash := soundHashArr[:]

	oversizeData := gifOfSize(t, 65, 65)
	oversizeHash := md5.Sum(oversizeData)

	smallData := gifOfSize(t, 32, 32)
	smallHashArr := md5.Sum(smallData)
	smallHash := smallHashArr[:]

	bigData := gifOfSize(t, 600, 600)
	bigHashArr := md5.Sum(bigData)
	bigHash := bigHashArr[:]

	regularIcon := wire.BARTID{
		Type: wire.BARTTypesBuddyIcon,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  []byte("regular icon"),
		},
	}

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
		expectOutput wire.SNACMessage
		// wantErr is the expected error
		wantErr error
		// instanceMatch verifies the session state after completion
		instanceMatch func(instance *state.SessionInstance)
	}{
		{
			name: "awaiting upload, icon not yet in the BART store",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
					Hash:  itemHash,
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: itemData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: itemHash,
							payload:  itemData,
							bartType: wire.BARTTypesBuddyIcon,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
							bodyMatcher: func(tlvInfo wire.TLVUserInfo) bool {
								bartID, exists := tlvInfo.Bytes(wire.OServiceUserInfoBARTInfo)
								return exists &&
									tlvInfo.ScreenName == "user_screen_name" &&
									bytes.Contains(bartID, itemHash)
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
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
									return exists &&
										snac.UserInfo[0].ScreenName == "user_screen_name" &&
										bytes.Contains(bartID, itemHash)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  itemHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  itemHash,
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name: "awaiting upload of a small icon, store it as the small icon",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIconSmall,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
					Hash:  smallHash,
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIconSmall,
					Data: smallData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: smallHash,
							payload:  smallData,
							bartType: wire.BARTTypesBuddyIconSmall,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
							bodyMatcher: func(tlvInfo wire.TLVUserInfo) bool {
								bartID, exists := tlvInfo.Bytes(wire.OServiceUserInfoBARTInfo)
								return exists &&
									tlvInfo.ScreenName == "user_screen_name" &&
									bytes.Contains(bartID, smallHash)
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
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
									return exists &&
										snac.UserInfo[0].ScreenName == "user_screen_name" &&
										bytes.Contains(bartID, smallHash)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIconSmall,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  smallHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIconSmall)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIconSmall,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  smallHash,
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name: "awaiting upload of a big icon, store it and keep the regular icon",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(regularIcon), sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIconBig,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
					Hash:  bigHash,
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIconBig,
					Data: bigData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: bigHash,
							payload:  bigData,
							bartType: wire.BARTTypesBuddyIconBig,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
							bodyMatcher: func(tlvInfo wire.TLVUserInfo) bool {
								bartID, exists := tlvInfo.Bytes(wire.OServiceUserInfoBARTInfo)
								return exists &&
									tlvInfo.ScreenName == "user_screen_name" &&
									bytes.Contains(bartID, bigHash)
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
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
									return exists &&
										snac.UserInfo[0].ScreenName == "user_screen_name" &&
										bytes.Contains(bartID, bigHash)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIconBig,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  bigHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				want := []wire.BARTID{
					regularIcon,
					{
						Type: wire.BARTTypesBuddyIconBig,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  bigHash,
						},
					},
				}
				assert.Equal(t, want, instance.Session().BARTItems())
			},
		},
		{
			name: "awaiting upload, icon already in the BART store",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsUnknown,
					Hash:  itemHash,
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: itemData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: itemHash,
							payload:  itemData,
							bartType: wire.BARTTypesBuddyIcon,
							err:      state.ErrBARTItemExists,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
							bodyMatcher: func(tlvInfo wire.TLVUserInfo) bool {
								bartID, exists := tlvInfo.Bytes(wire.OServiceUserInfoBARTInfo)
								return exists &&
									tlvInfo.ScreenName == "user_screen_name" &&
									bytes.Contains(bartID, itemHash)
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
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
									return exists &&
										snac.UserInfo[0].ScreenName == "user_screen_name" &&
										bytes.Contains(bartID, itemHash)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
							Hash:  itemHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  itemHash,
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name: "re-upload of an icon already uploaded this session",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom,
					Hash:  itemHash,
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: itemData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: itemHash,
							payload:  itemData,
							bartType: wire.BARTTypesBuddyIcon,
							err:      state.ErrBARTItemExists,
						},
					},
				},
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
							bodyMatcher: func(tlvInfo wire.TLVUserInfo) bool {
								b, exists := tlvInfo.Bytes(wire.OServiceUserInfoBARTInfo)
								if !exists || !bytes.Contains(b, itemHash) {
									return false
								}
								// buddies must not be told the icon still
								// needs uploading
								bartID := wire.BARTID{}
								if err := wire.UnmarshalBE(&bartID, bytes.NewBuffer(b)); err != nil {
									return false
								}
								return bartID.Flags&wire.BARTFlagsUnknown == 0
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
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
									return exists &&
										snac.UserInfo[0].ScreenName == "user_screen_name" &&
										bytes.Contains(bartID, itemHash)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  itemHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom,
						Hash:  itemHash,
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name:     "insert new buddy icon, get insertion error",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: itemData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: itemHash,
							payload:  itemData,
							bartType: wire.BARTTypesBuddyIcon,
							err:      io.EOF,
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{},
			wantErr:      io.EOF,
		},
		{
			name: "upload of a new buddy icon confirms it with SNAC(0x01,0x21) without assigning it",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
					Hash:  []byte("unrelated icon"),
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: itemData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: itemHash,
							payload:  itemData,
							bartType: wire.BARTTypesBuddyIcon,
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("user_screen_name"),
							message: wire.SNACMessage{
								Frame: wire.SNACFrame{
									FoodGroup: wire.OService,
									SubGroup:  wire.OServiceBartReply,
								},
								Body: func(val any) bool {
									return assert.Equal(t, wire.SNAC_0x01_0x21_OServiceBARTReply{
										BARTID: wire.BARTID{
											Type: wire.BARTTypesBuddyIcon,
											BARTInfo: wire.BARTInfo{
												Flags: wire.BARTFlagsCustom,
												Hash:  itemHash,
											},
										},
									}, val)
								},
							},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  itemHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte("unrelated icon"),
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name: "upload of a non-icon BART item is banned and not stored",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
					Hash:  []byte("unrelated icon"),
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesArriveSound,
					Data: soundData,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesBanned,
					ID: wire.BARTID{
						Type: wire.BARTTypesArriveSound,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  soundHash,
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte("unrelated icon"),
					},
				}
				assert.Equal(t, want, have)
			},
		},
		{
			name:     "buddy icon upload over its size limit is rejected and not stored",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(regularIcon)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: oversizeData,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesTooBig,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  oversizeHash[:],
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				assert.Equal(t, []wire.BARTID{regularIcon}, instance.Session().BARTItems())
			},
		},
		{
			name: "buddy icon upload with non-image data is rejected and not stored",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(wire.BARTID{
				Type: wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{
					Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
					Hash:  []byte("current icon"),
				},
			})),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: invalidData,
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTUploadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesInvalid,
					ID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsCustom,
							Hash:  invalidHash[:],
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				have, hasIcon := instance.Session().BARTItem(wire.BARTTypesBuddyIcon)
				assert.True(t, hasIcon)
				want := wire.BARTID{
					Type: wire.BARTTypesBuddyIcon,
					BARTInfo: wire.BARTInfo{
						Flags: wire.BARTFlagsCustom | wire.BARTFlagsKnown,
						Hash:  []byte("current icon"),
					},
				}
				assert.Equal(t, want, have)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bartItemManager := newMockBARTItemManager(t)
			for _, params := range tc.mockParams.bartItemManagerUpsertParams {
				bartItemManager.EXPECT().
					InsertBARTItem(matchContext(), params.itemHash, params.payload, params.bartType).
					Return(params.err)
			}
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tc.mockParams.broadcastBuddyArrivedParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything,
						state.NewIdentScreenName(params.screenName.String()),
						mock.MatchedBy(params.bodyMatcher)).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tc.mockParams.relayToSelfParams {
				messageRelayer.EXPECT().
					RelayToSelf(matchContext(), matchSession(params.screenName), mock.MatchedBy(func(message wire.SNACMessage) bool {
						return params.message.Frame == message.Frame &&
							params.message.Body.(func(any) bool)(message.Body)
					}))
			}
			svc := NewBARTService(slog.Default(), bartItemManager, messageRelayer, nil, nil)
			svc.buddyUpdateBroadcaster = buddyUpdateBroadcaster

			output, err := svc.UpsertItem(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x10_0x02_BARTUploadQuery))

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, output, tc.expectOutput)

			if tc.instanceMatch != nil {
				tc.instanceMatch(tc.instance)
			}
		})
	}
}

func TestValidateBARTUpload(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	encode := func(enc func(*bytes.Buffer) error) []byte {
		var buf bytes.Buffer
		require.NoError(t, enc(&buf))
		return buf.Bytes()
	}
	gifData := encode(func(b *bytes.Buffer) error { return gif.Encode(b, img, nil) })
	jpegData := encode(func(b *bytes.Buffer) error { return jpeg.Encode(b, img, nil) })
	bmpData := encode(func(b *bytes.Buffer) error { return bmp.Encode(b, img) })
	pngData := encode(func(b *bytes.Buffer) error { return png.Encode(b, img) })

	// paddedGIF returns a 1x1 GIF padded with trailing bytes to size bytes.
	// DecodeConfig reads only the header, so the padding doesn't change how it
	// decodes.
	paddedGIF := func(size int) []byte {
		return append(bytes.Clone(gifData), make([]byte, size-len(gifData))...)
	}

	type testCase struct {
		name     string
		bartType uint16
		data     []byte
		want     uint8
	}
	var cases []testCase

	// the limits are spelled out rather than read from BARTID.BuddyIconLimit so that
	// a change to the table fails here
	limits := []struct {
		name     string
		bartType uint16
		maxDim   int
		maxBytes int
	}{
		{name: "small", bartType: wire.BARTTypesBuddyIconSmall, maxDim: 32, maxBytes: 2048},
		{name: "regular", bartType: wire.BARTTypesBuddyIcon, maxDim: 64, maxBytes: 7168},
		{name: "big", bartType: wire.BARTTypesBuddyIconBig, maxDim: 1024, maxBytes: 65536},
	}
	for _, l := range limits {
		cases = append(cases,
			testCase{name: l.name + " GIF", bartType: l.bartType, data: gifData, want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " JPEG", bartType: l.bartType, data: jpegData, want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " BMP", bartType: l.bartType, data: bmpData, want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " PNG", bartType: l.bartType, data: pngData, want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " WEBP rejected", bartType: l.bartType, data: []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), want: wire.BARTReplyCodesInvalid},
			testCase{name: l.name + " HTML rejected", bartType: l.bartType, data: []byte("<script>alert(1)</script>"), want: wire.BARTReplyCodesInvalid},
			testCase{name: l.name + " truncated GIF rejected", bartType: l.bartType, data: gifData[:6], want: wire.BARTReplyCodesInvalid},
			testCase{name: l.name + " junk rejected", bartType: l.bartType, data: []byte("itemdata"), want: wire.BARTReplyCodesInvalid},
			testCase{name: l.name + " empty rejected", bartType: l.bartType, data: nil, want: wire.BARTReplyCodesInvalid},
			testCase{name: l.name + " width at limit", bartType: l.bartType, data: gifOfSize(t, l.maxDim, 1), want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " width over limit", bartType: l.bartType, data: gifOfSize(t, l.maxDim+1, 1), want: wire.BARTReplyCodesTooBig},
			testCase{name: l.name + " height at limit", bartType: l.bartType, data: gifOfSize(t, 1, l.maxDim), want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " height over limit", bartType: l.bartType, data: gifOfSize(t, 1, l.maxDim+1), want: wire.BARTReplyCodesTooBig},
			testCase{name: l.name + " bytes at limit", bartType: l.bartType, data: paddedGIF(l.maxBytes), want: wire.BARTReplyCodesSuccess},
			testCase{name: l.name + " bytes over limit", bartType: l.bartType, data: paddedGIF(l.maxBytes + 1), want: wire.BARTReplyCodesTooBig},
		)
	}

	cases = append(cases,
		testCase{name: "arrive sound banned", bartType: wire.BARTTypesArriveSound, data: []byte("not an image"), want: wire.BARTReplyCodesBanned},
		testCase{name: "status string banned", bartType: wire.BARTTypesStatusStr, data: []byte("not an image"), want: wire.BARTReplyCodesBanned},
		testCase{name: "background image banned", bartType: wire.BARTTypesImBackground, data: gifData, want: wire.BARTReplyCodesBanned},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, validateBARTUpload(wire.BARTID{Type: tc.bartType}, tc.data))
		})
	}
}

// gifOfSize encodes a blank GIF of the given dimensions.
func gifOfSize(t *testing.T, width, height int) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, gif.Encode(&buf, image.NewRGBA(image.Rect(0, 0, width, height)), nil))
	return buf.Bytes()
}

func TestBARTService_RetrieveItem(t *testing.T) {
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
		expectOutput wire.SNACMessage
		// expectErr is the expected error
		expectErr error
	}{
		{
			name:     "retrieve buddy icon",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x04_BARTDownloadQuery{
					ScreenName: "user_screen_name",
					Command:    1,
					BARTID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsKnown,
							Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   []byte{'i', 't', 'e', 'm', 'd', 'a', 't', 'a'},
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTDownloadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x05_BARTDownloadReply{
					ScreenName: "user_screen_name",
					BARTID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsKnown,
							Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
						},
					},
					Data: []byte{'i', 't', 'e', 'm', 'd', 'a', 't', 'a'},
				},
			},
		},
		{
			name:     "retrieve blank icon used for clearing buddy icon",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x04_BARTDownloadQuery{
					ScreenName: "user_screen_name",
					Command:    1,
					BARTID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsKnown,
							Hash:  wire.ClearIconHash(),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.BART,
					SubGroup:  wire.BARTDownloadReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x05_BARTDownloadReply{
					ScreenName: "user_screen_name",
					BARTID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsKnown,
							Hash:  wire.ClearIconHash(),
						},
					},
					Data: wire.BlankGIF(),
				},
			},
		},
		{
			name:     "retrieve item with error",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x04_BARTDownloadQuery{
					ScreenName: "user_screen_name",
					Command:    1,
					BARTID: wire.BARTID{
						Type: wire.BARTTypesBuddyIcon,
						BARTInfo: wire.BARTInfo{
							Flags: wire.BARTFlagsKnown,
							Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   nil,
							err:      assert.AnError,
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{},
			expectErr:    assert.AnError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bartItemManager := newMockBARTItemManager(t)
			for _, params := range tc.mockParams.bartItemManagerRetrieveParams {
				bartItemManager.EXPECT().
					BARTItem(matchContext(), params.itemHash).
					Return(params.result, params.err)
			}

			svc := NewBARTService(slog.Default(), bartItemManager, nil, nil, nil)

			output, err := svc.RetrieveItem(context.Background(), tc.inputSNAC.Frame, tc.inputSNAC.Body.(wire.SNAC_0x10_0x04_BARTDownloadQuery))

			assert.ErrorIs(t, err, tc.expectErr)
			assert.Equal(t, output, tc.expectOutput)
		})
	}
}

func TestBARTService_RetrieveItemV2(t *testing.T) {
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
		expectOutput []wire.SNACMessage
		// expectErr is the expected error
		expectErr error
	}{
		{
			name:     "retrieve single buddy icon",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x06_BARTDownload2Query{
					ScreenName: "user_screen_name",
					IDs: []wire.BARTID{
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   []byte{'i', 't', 'e', 'm', 'd', 'a', 't', 'a'},
						},
					},
				},
			},
			expectOutput: []wire.SNACMessage{
				{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BART,
						SubGroup:  wire.BARTDownload2Reply,
						RequestID: 1234,
					},
					Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
						ScreenName: "user_screen_name",
						ReplyID: wire.BartQueryReplyID{
							QueryID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
							Code: 0x00, // found
							ReplyID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
						},
						Data: []byte{'i', 't', 'e', 'm', 'd', 'a', 't', 'a'},
					},
				},
			},
		},
		{
			name:     "retrieve multiple buddy icons",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x06_BARTDownload2Query{
					ScreenName: "user_screen_name",
					IDs: []wire.BARTID{
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							},
						},
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   []byte{'f', 'i', 'r', 's', 't', 'i', 'c', 'o', 'n'},
						},
						{
							itemHash: []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
							result:   []byte{'s', 'e', 'c', 'o', 'n', 'd', 'i', 'c', 'o', 'n'},
						},
					},
				},
			},
			expectOutput: []wire.SNACMessage{
				{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BART,
						SubGroup:  wire.BARTDownload2Reply,
						RequestID: 1234,
					},
					Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
						ScreenName: "user_screen_name",
						ReplyID: wire.BartQueryReplyID{
							QueryID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
							Code: 0x00, // found
							ReplyID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
						},
						Data: []byte{'f', 'i', 'r', 's', 't', 'i', 'c', 'o', 'n'},
					},
				},
				{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BART,
						SubGroup:  wire.BARTDownload2Reply,
						RequestID: 1234,
					},
					Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
						ScreenName: "user_screen_name",
						ReplyID: wire.BartQueryReplyID{
							QueryID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
								},
							},
							Code: 0x00, // found
							ReplyID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
								},
							},
						},
						Data: []byte{'s', 'e', 'c', 'o', 'n', 'd', 'i', 'c', 'o', 'n'},
					},
				},
			},
		},
		{
			name:     "retrieve single item with error",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x06_BARTDownload2Query{
					ScreenName: "user_screen_name",
					IDs: []wire.BARTID{
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   nil,
							err:      assert.AnError,
						},
					},
				},
			},
			expectOutput: nil,
			expectErr:    assert.AnError,
		},
		{
			name:     "retrieve multiple items with error on second item",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x06_BARTDownload2Query{
					ScreenName: "user_screen_name",
					IDs: []wire.BARTID{
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							},
						},
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   []byte{'f', 'i', 'r', 's', 't', 'i', 'c', 'o', 'n'},
							err:      nil,
						},
						{
							itemHash: []byte{0x5f, 0xea, 0xd2, 0xa7, 0x56, 0xec, 0x6b, 0xfd, 0xec, 0x06, 0xd8, 0xb3, 0x5f, 0x9f, 0xb1, 0xfe},
							result:   nil,
							err:      assert.AnError,
						},
					},
				},
			},
			expectOutput: nil,
			expectErr:    assert.AnError,
		},
		{
			name:     "retrieve mixed items (regular icon and clear icon)",
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x06_BARTDownload2Query{
					ScreenName: "user_screen_name",
					IDs: []wire.BARTID{
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							},
						},
						{
							Type: wire.BARTTypesBuddyIcon,
							BARTInfo: wire.BARTInfo{
								Flags: wire.BARTFlagsKnown,
								Hash:  wire.ClearIconHash(),
							},
						},
					},
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerRetrieveParams: bartItemManagerRetrieveParams{
						{
							itemHash: []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
							result:   []byte{'r', 'e', 'g', 'u', 'l', 'a', 'r', 'i', 'c', 'o', 'n'},
						},
					},
				},
			},
			expectOutput: []wire.SNACMessage{
				{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BART,
						SubGroup:  wire.BARTDownload2Reply,
						RequestID: 1234,
					},
					Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
						ScreenName: "user_screen_name",
						ReplyID: wire.BartQueryReplyID{
							QueryID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
							Code: 0x00, // found
							ReplyID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  []byte{0x4e, 0xd9, 0xc1, 0x96, 0x45, 0xdb, 0x5a, 0xec, 0xdb, 0xf5, 0xc7, 0xa2, 0x4e, 0x8e, 0xa0, 0xed},
								},
							},
						},
						Data: []byte{'r', 'e', 'g', 'u', 'l', 'a', 'r', 'i', 'c', 'o', 'n'},
					},
				},
				{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BART,
						SubGroup:  wire.BARTDownload2Reply,
						RequestID: 1234,
					},
					Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
						ScreenName: "user_screen_name",
						ReplyID: wire.BartQueryReplyID{
							QueryID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  wire.ClearIconHash(),
								},
							},
							Code: 0x00, // found
							ReplyID: wire.BARTID{
								Type: wire.BARTTypesBuddyIcon,
								BARTInfo: wire.BARTInfo{
									Flags: wire.BARTFlagsKnown,
									Hash:  wire.ClearIconHash(),
								},
							},
						},
						Data: wire.BlankGIF(),
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bartItemManager := newMockBARTItemManager(t)
			for _, params := range tc.mockParams.bartItemManagerRetrieveParams {
				bartItemManager.EXPECT().
					BARTItem(matchContext(), params.itemHash).
					Return(params.result, params.err)
			}

			svc := NewBARTService(slog.Default(), bartItemManager, nil, nil, nil)

			output, err := svc.RetrieveItemV2(context.Background(), tc.inputSNAC.Frame, tc.inputSNAC.Body.(wire.SNAC_0x10_0x06_BARTDownload2Query))

			assert.ErrorIs(t, err, tc.expectErr)
			assert.Equal(t, output, tc.expectOutput)
		})
	}
}

func TestBARTService_RetrieveItem_BlankIcon(t *testing.T) {
	storedItem := []byte("stored item")

	tests := []struct {
		name     string
		bartID   wire.BARTID
		wantData []byte
	}{
		{
			name: "buddy icon with the clear icon hash gets the blank GIF",
			bartID: wire.BARTID{
				Type:     wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{Hash: wire.ClearIconHash()},
			},
			wantData: wire.BlankGIF(),
		},
		{
			name:     "buddy icon with the blank GIF hash gets the blank GIF",
			bartID:   blankGIFBARTID(wire.BARTTypesBuddyIcon),
			wantData: wire.BlankGIF(),
		},
		{
			name:     "big buddy icon with the blank GIF hash gets the blank GIF",
			bartID:   blankGIFBARTID(wire.BARTTypesBuddyIconBig),
			wantData: wire.BlankGIF(),
		},
		{
			name: "non-icon item with the clear icon hash comes from the BART store",
			bartID: wire.BARTID{
				Type:     wire.BARTTypesArriveSound,
				BARTInfo: wire.BARTInfo{Hash: wire.ClearIconHash()},
			},
			wantData: storedItem,
		},
		{
			name: "non-icon item with the blank GIF hash comes from the BART store",
			bartID: wire.BARTID{
				Type:     wire.BARTTypesArriveSound,
				BARTInfo: wire.BARTInfo{Hash: wire.BlankGIFHash()},
			},
			wantData: storedItem,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bartItemManager := newMockBARTItemManager(t)
			if !bytes.Equal(tc.wantData, wire.BlankGIF()) {
				bartItemManager.EXPECT().
					BARTItem(matchContext(), tc.bartID.Hash).
					Return(storedItem, nil).
					Twice()
			}
			svc := NewBARTService(slog.Default(), bartItemManager, nil, nil, nil)

			output, err := svc.RetrieveItem(context.Background(), wire.SNACFrame{RequestID: 1234}, wire.SNAC_0x10_0x04_BARTDownloadQuery{
				ScreenName: "user",
				BARTID:     tc.bartID,
			})
			assert.NoError(t, err)
			assert.Equal(t, tc.wantData, output.Body.(wire.SNAC_0x10_0x05_BARTDownloadReply).Data)

			outputs, err := svc.RetrieveItemV2(context.Background(), wire.SNACFrame{RequestID: 1234}, wire.SNAC_0x10_0x06_BARTDownload2Query{
				ScreenName: "user",
				IDs:        []wire.BARTID{tc.bartID},
			})
			assert.NoError(t, err)
			assert.Len(t, outputs, 1)
			assert.Equal(t, tc.wantData, outputs[0].Body.(wire.SNAC_0x10_0x07_BARTDownload2Reply).Data)
		})
	}
}
