package foodgroup

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"log/slog"
	"slices"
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
	itemStored := reencodedGIF(t, itemData)

	// the same icon with HTML after its trailer
	trailingData := append(wire.BlankGIF(), "<html><script>alert(1)</script>"...)
	trailingHashArr := md5.Sum(trailingData)
	trailingHash := trailingHashArr[:]

	invalidData := []byte("<script>alert(1)</script>")
	invalidHash := md5.Sum(invalidData)

	soundData := []byte("not an image")
	soundHashArr := md5.Sum(soundData)
	soundHash := soundHashArr[:]

	oversizeData := gifOfSize(t, 65, 65)
	oversizeHash := md5.Sum(oversizeData)

	// a GIF header for a 1x1 image with no color table, followed by HTML
	headerOnlyData := []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00<html><script>alert(1)</script>")
	headerOnlyHash := md5.Sum(headerOnlyData)

	smallData := gifOfSize(t, 32, 32)
	smallHashArr := md5.Sum(smallData)
	smallHash := smallHashArr[:]
	smallStored := reencodedGIF(t, smallData)

	bigData := gifOfSize(t, 600, 600)
	bigHashArr := md5.Sum(bigData)
	bigHash := bigHashArr[:]
	bigStored := reencodedGIF(t, bigData)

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
							payload:  itemStored,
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
							payload:  smallStored,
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
							payload:  bigStored,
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
							payload:  itemStored,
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
							payload:  itemStored,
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
							payload:  itemStored,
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
							payload:  itemStored,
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
			name: "data after an uploaded icon is dropped from the stored image, which keeps the uploaded hash",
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
					Data: trailingData,
				},
			},
			mockParams: mockParams{
				bartItemManagerParams: bartItemManagerParams{
					bartItemManagerUpsertParams: bartItemManagerUpsertParams{
						{
							itemHash: trailingHash,
							payload:  itemStored,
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
												Hash:  trailingHash,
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
							Hash:  trailingHash,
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
		{
			name:     "buddy icon upload with a valid header but image data that won't decode is rejected and not stored",
			instance: newTestInstance("user_screen_name", sessOptBARTItem(regularIcon)),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x10_0x02_BARTUploadQuery{
					Type: wire.BARTTypesBuddyIcon,
					Data: headerOnlyData,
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
							Hash:  headerOnlyHash[:],
						},
					},
				},
			},
			instanceMatch: func(instance *state.SessionInstance) {
				assert.Equal(t, []wire.BARTID{regularIcon}, instance.Session().BARTItems())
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

func TestSanitizeBARTUpload(t *testing.T) {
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

	animatedGIF := encode(func(b *bytes.Buffer) error {
		pal := color.Palette{color.Black, color.White}
		frame := func() *image.Paletted { return image.NewPaletted(image.Rect(0, 0, 1, 1), pal) }
		return gif.EncodeAll(b, &gif.GIF{Image: []*image.Paletted{frame(), frame()}, Delay: []int{0, 0}})
	})

	// paddedGIF returns a 1x1 GIF padded with trailing bytes to size bytes.
	paddedGIF := func(size int) []byte {
		return append(bytes.Clone(gifData), make([]byte, size-len(gifData))...)
	}

	// each of these has a valid header but image data that won't decode
	badBody := []struct {
		name string
		data []byte
	}{
		// a 1x1 logical screen with no color table, then HTML
		{name: "GIF header followed by HTML", data: []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00<html><script>alert(1)</script>")},
		{name: "GIF with truncated image data", data: gifData[:len(gifData)-4]},
		{name: "JPEG with truncated image data", data: jpegData[:len(jpegData)-4]},
		{name: "BMP with truncated image data", data: bmpData[:len(bmpData)-2]},
		{name: "PNG with truncated image data", data: pngData[:len(pngData)-16]},
	}
	for _, b := range badBody {
		_, _, err := image.DecodeConfig(bytes.NewReader(b.data))
		require.NoError(t, err, "%s: header should decode", b.name)
	}

	// each of these is a valid image carrying marker bytes that re-encoding
	// drops
	marker := []byte("<html><script>alert(1)</script>")
	withExtra := []struct {
		name string
		data []byte
	}{
		{name: "GIF with trailing data", data: append(bytes.Clone(gifData), marker...)},
		{name: "GIF with a comment", data: gifWithComment(t, gifData, marker)},
		{name: "JPEG with trailing data", data: append(bytes.Clone(jpegData), marker...)},
		{name: "JPEG with a comment", data: jpegWithComment(jpegData, marker)},
		{name: "BMP with trailing data", data: append(bytes.Clone(bmpData), marker...)},
		{name: "PNG with trailing data", data: append(bytes.Clone(pngData), marker...)},
		{name: "PNG with a text chunk", data: pngWithTextChunk(pngData, marker)},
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
		{name: "big", bartType: wire.BARTTypesBuddyIconBig, maxDim: 600, maxBytes: 65536},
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
			testCase{name: l.name + " animated GIF", bartType: l.bartType, data: animatedGIF, want: wire.BARTReplyCodesSuccess},
		)
		for _, b := range badBody {
			cases = append(cases, testCase{name: l.name + " " + b.name + " rejected", bartType: l.bartType, data: b.data, want: wire.BARTReplyCodesInvalid})
		}
		for _, e := range withExtra {
			cases = append(cases, testCase{name: l.name + " " + e.name, bartType: l.bartType, data: e.data, want: wire.BARTReplyCodesSuccess})
		}
	}

	cases = append(cases,
		testCase{name: "arrive sound banned", bartType: wire.BARTTypesArriveSound, data: []byte("not an image"), want: wire.BARTReplyCodesBanned},
		testCase{name: "status string banned", bartType: wire.BARTTypesStatusStr, data: []byte("not an image"), want: wire.BARTReplyCodesBanned},
		testCase{name: "background image banned", bartType: wire.BARTTypesImBackground, data: gifData, want: wire.BARTReplyCodesBanned},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := BARTService{logger: slog.Default()}
			out, code := svc.sanitizeBARTUpload(context.Background(), wire.BARTID{Type: tc.bartType}, tc.data)
			assert.Equal(t, tc.want, code)
			if code != wire.BARTReplyCodesSuccess {
				assert.Nil(t, out)
				return
			}
			// the output is the same image in the same format, without the
			// marker bytes
			wantCfg, wantFormat, err := image.DecodeConfig(bytes.NewReader(tc.data))
			require.NoError(t, err)
			haveCfg, haveFormat, err := image.DecodeConfig(bytes.NewReader(out))
			require.NoError(t, err)
			assert.Equal(t, wantFormat, haveFormat)
			assert.Equal(t, wantCfg.Width, haveCfg.Width)
			assert.Equal(t, wantCfg.Height, haveCfg.Height)
			assert.NotContains(t, string(out), string(marker))
		})
	}
}

func TestReencodeImage(t *testing.T) {
	t.Run("animated GIF keeps its frames, delays, and loop count", func(t *testing.T) {
		pal := color.Palette{color.Black, color.White, color.Transparent}
		frame := func(i uint8) *image.Paletted {
			img := image.NewPaletted(image.Rect(0, 0, 2, 2), pal)
			img.SetColorIndex(0, 0, i)
			return img
		}
		in := &gif.GIF{
			Image:     []*image.Paletted{frame(0), frame(1), frame(2)},
			Delay:     []int{10, 20, 30},
			Disposal:  []byte{gif.DisposalNone, gif.DisposalBackground, gif.DisposalPrevious},
			LoopCount: 3,
		}
		var buf bytes.Buffer
		require.NoError(t, gif.EncodeAll(&buf, in))

		out, err := reencodeImage("gif", buf.Bytes(), 1<<16)
		require.NoError(t, err)

		have, err := gif.DecodeAll(bytes.NewReader(out))
		require.NoError(t, err)
		assert.Len(t, have.Image, 3)
		assert.Equal(t, in.Delay, have.Delay)
		assert.Equal(t, in.Disposal, have.Disposal)
		assert.Equal(t, in.LoopCount, have.LoopCount)
		for i := range in.Image {
			assert.Equal(t, in.Image[i].Pix, have.Image[i].Pix)
		}
	})

	t.Run("output over the byte limit", func(t *testing.T) {
		img := image.NewRGBA(image.Rect(0, 0, 8, 8))
		for format, enc := range map[string]func(*bytes.Buffer) error{
			"gif":  func(b *bytes.Buffer) error { return gif.Encode(b, img, nil) },
			"jpeg": func(b *bytes.Buffer) error { return jpeg.Encode(b, img, nil) },
			"bmp":  func(b *bytes.Buffer) error { return bmp.Encode(b, img) },
			"png":  func(b *bytes.Buffer) error { return png.Encode(b, img) },
		} {
			var buf bytes.Buffer
			require.NoError(t, enc(&buf))
			_, err := reencodeImage(format, buf.Bytes(), 10)
			assert.ErrorIs(t, err, errImageTooBig, format)
		}
	})

	// noise is a 64x64 image that compresses poorly, so JPEG size tracks
	// quality.
	noise := image.NewRGBA(image.Rect(0, 0, 64, 64))
	seed := uint32(1)
	for i := range noise.Pix {
		seed = seed*1664525 + 1013904223
		noise.Pix[i] = byte(seed >> 24)
	}
	jpegAt := func(img image.Image, quality int) []byte {
		var buf bytes.Buffer
		require.NoError(t, jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}))
		return buf.Bytes()
	}

	t.Run("JPEG is re-encoded no larger than the upload", func(t *testing.T) {
		in := jpegAt(noise, 60)
		decoded, err := jpeg.Decode(bytes.NewReader(in))
		require.NoError(t, err)
		require.Greater(t, len(jpegAt(decoded, 90)), len(in), "the highest quality should grow the upload")

		out, err := reencodeImage("jpeg", in, 1<<16)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(out), len(in))
	})

	t.Run("JPEG without a JFIF segment keeps its quality", func(t *testing.T) {
		in := jpegAt(noise, 90)
		decoded, err := jpeg.Decode(bytes.NewReader(in))
		require.NoError(t, err)
		same := jpegAt(decoded, 90)
		require.LessOrEqual(t, len(same), len(in), "re-encoding at the same quality should fit")
		require.Greater(t, len(same)+18, len(in), "adding the JFIF segment should not fit")

		out, err := reencodeImage("jpeg", in, 1<<16)
		require.NoError(t, err)
		app0 := []byte{
			0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
			0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
		}
		assert.Equal(t, slices.Concat(same[:2], app0, same[2:]), out)
	})

	t.Run("JPEG that grows at every quality uses the lowest", func(t *testing.T) {
		in := jpegAt(noise, 5)
		decoded, err := jpeg.Decode(bytes.NewReader(in))
		require.NoError(t, err)
		lowest := 20 // the lowest quality reencodeImage tries
		require.Greater(t, len(jpegAt(decoded, lowest)), len(in), "the lowest quality should grow the upload")

		out, err := reencodeImage("jpeg", in, 1<<16)
		require.NoError(t, err)
		want := jpegAt(decoded, lowest)
		app0 := []byte{
			0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
			0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
		}
		assert.Equal(t, slices.Concat(want[:2], app0, want[2:]), out)
	})

	t.Run("JPEG is re-encoded as JFIF", func(t *testing.T) {
		out, err := reencodeImage("jpeg", jpegAt(noise, 90), 1<<16)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xFF, 0xD8}, out[:2], "SOI marker")
		assert.Equal(t, []byte("JFIF\x00"), out[6:11], "JFIF identifier")
		cfg, format, err := image.DecodeConfig(bytes.NewReader(out))
		require.NoError(t, err)
		assert.Equal(t, "jpeg", format)
		assert.Equal(t, 64, cfg.Width)
	})
}

// gifWithComment inserts a comment extension holding text after the GIF's
// screen descriptor and global color table.
func gifWithComment(t *testing.T, data []byte, text []byte) []byte {
	t.Helper()
	require.Less(t, len(text), 256)
	at := 13
	if fields := data[10]; fields&0x80 != 0 {
		at += 3 << (fields&0x07 + 1)
	}
	ext := append([]byte{0x21, 0xFE, byte(len(text))}, text...)
	ext = append(ext, 0)
	return slices.Concat(data[:at], ext, data[at:])
}

// jpegWithComment inserts a COM segment holding text after the JPEG's SOI
// marker.
func jpegWithComment(data []byte, text []byte) []byte {
	seg := []byte{0xFF, 0xFE}
	seg = binary.BigEndian.AppendUint16(seg, uint16(len(text)+2))
	seg = append(seg, text...)
	return slices.Concat(data[:2], seg, data[2:])
}

// pngWithTextChunk inserts a tEXt chunk holding text after the PNG's IHDR
// chunk.
func pngWithTextChunk(data []byte, text []byte) []byte {
	// 8-byte signature, then IHDR: length, type, 13 bytes of data, CRC
	const at = 8 + 4 + 4 + 13 + 4
	body := append([]byte("tEXt"), append([]byte("Comment\x00"), text...)...)
	chunk := binary.BigEndian.AppendUint32(nil, uint32(len(body)-4))
	chunk = append(chunk, body...)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(body))
	return slices.Concat(data[:at], chunk, data[at:])
}

// reencodedGIF returns data as the BART service stores it after an upload.
func reencodedGIF(t *testing.T, data []byte) []byte {
	t.Helper()
	out, err := reencodeImage("gif", data, 1<<16)
	require.NoError(t, err)
	return out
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

func TestStoreBuddyListPicture(t *testing.T) {
	picture := gifOfSize(t, 120, 60)
	// paddedGIF returns picture padded with trailing bytes to size bytes.
	paddedGIF := func(size int) []byte {
		return append(bytes.Clone(picture), make([]byte, size-len(picture))...)
	}
	var pngData bytes.Buffer
	require.NoError(t, png.Encode(&pngData, image.NewRGBA(image.Rect(0, 0, 1, 1))))

	tests := []struct {
		// name is the unit test name
		name string
		// picture is the content of the picture file
		picture []byte
		// setupMocks sets the expected store calls for the picture's hash
		setupMocks func(bm *mockBARTItemManager, hash []byte)
		// wantErr is the expected error text
		wantErr string
	}{
		{
			name:    "bytes at limit, picture is not in the store",
			picture: paddedGIF(65000),
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return(nil, nil)
				bm.EXPECT().DeleteBARTItem(matchContext(), hash).Return(state.ErrBARTItemNotFound)
				bm.EXPECT().InsertBARTItem(matchContext(), hash, paddedGIF(65000), wire.BARTTypesBuddylistImage).Return(nil)
			},
		},
		{
			name:    "identical copy is left alone",
			picture: picture,
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return(picture, nil)
			},
		},
		{
			name:    "re-encoded copy is replaced",
			picture: picture,
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return([]byte("re-encoded"), nil)
				bm.EXPECT().DeleteBARTItem(matchContext(), hash).Return(nil)
				bm.EXPECT().InsertBARTItem(matchContext(), hash, picture, wire.BARTTypesBuddylistImage).Return(nil)
			},
		},
		{
			name:    "BARTItem returns an error",
			picture: picture,
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return(nil, assert.AnError)
			},
			wantErr: "BARTItem",
		},
		{
			name:    "DeleteBARTItem returns an error",
			picture: picture,
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return(nil, nil)
				bm.EXPECT().DeleteBARTItem(matchContext(), hash).Return(assert.AnError)
			},
			wantErr: "DeleteBARTItem",
		},
		{
			name:    "InsertBARTItem returns an error",
			picture: picture,
			setupMocks: func(bm *mockBARTItemManager, hash []byte) {
				bm.EXPECT().BARTItem(matchContext(), hash).Return(nil, nil)
				bm.EXPECT().DeleteBARTItem(matchContext(), hash).Return(state.ErrBARTItemNotFound)
				bm.EXPECT().InsertBARTItem(matchContext(), hash, picture, wire.BARTTypesBuddylistImage).Return(assert.AnError)
			},
			wantErr: "InsertBARTItem",
		},
		{
			name:    "bytes over limit",
			picture: paddedGIF(65001),
			wantErr: "picture is 65001 bytes, the limit is 65000",
		},
		{
			name:    "width over limit",
			picture: gifOfSize(t, 121, 60),
			wantErr: "picture is 121 pixels wide, the limit is 120",
		},
		{
			name:    "PNG",
			picture: pngData.Bytes(),
			wantErr: "picture is not a valid GIF",
		},
		{
			name:    "empty file",
			picture: []byte{},
			wantErr: "picture is not a valid GIF",
		},
		{
			name:    "GIF with truncated image data",
			picture: picture[:len(picture)-4],
			wantErr: "picture is not a valid GIF",
		},
		{
			name:    "GIF header followed by HTML",
			picture: []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00<html></html>"),
			wantErr: "picture is not a valid GIF",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hash := md5.Sum(tc.picture)
			bartItemManager := newMockBARTItemManager(t)
			if tc.setupMocks != nil {
				tc.setupMocks(bartItemManager, hash[:])
			}

			have, err := StoreBuddyListPicture(context.Background(), tc.picture, bartItemManager)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, hash[:], have)
		})
	}
}
