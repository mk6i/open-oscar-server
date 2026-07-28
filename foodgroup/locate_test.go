package foodgroup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestLocateService_UserInfoQuery(t *testing.T) {
	cases := []struct {
		// name is the unit test name
		name string
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// instance is the session of the user requesting user info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from client to server
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC sent from the server to client
		expectOutput wire.SNACMessage
	}{
		{
			name: "request user info, expect user info response",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("user_screen_name"),
							them: state.NewIdentScreenName("requested-user"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("requested-user"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnYourList:  true,
								IsOnTheirList: true,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("requested-user"),
							result: newTestInstance("requested-user",
								sessOptCannedSignonTime,
								sessOptCannedAwayMessage,
								sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)).Session(),
						},
					},
				},
			},
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x05_LocateUserInfoQuery{
					Type:       0,
					ScreenName: "requested-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateUserInfoReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x06_LocateUserInfoReply{
					TLVUserInfo: newTestInstance("requested-user",
						sessOptCannedSignonTime,
						sessOptCannedAwayMessage,
						sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)).
						Session().TLVUserInfo(),
					LocateInfo: wire.TLVRestBlock{},
				},
			},
		},
		{
			name: "request user info + profile, expect user info response + profile",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("user_screen_name"),
							them: state.NewIdentScreenName("requested-user"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("requested-user"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnYourList:  true,
								IsOnTheirList: true,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("requested-user"),
							result: newTestInstance("requested-user",
								sessOptCannedSignonTime,
								sessOptCannedAwayMessage,
								sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable),
								sessOptProfile(state.UserProfile{
									ProfileText: "this is my profile!",
									MIMEType:    "text/aolrtf; charset=\"us-ascii\"",
									UpdateTime:  time.Now(),
								})).Session(),
						},
					},
				},
			},
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x05_LocateUserInfoQuery{
					// 2048 is a dummy to make sure bitmask check works
					Type:       uint16(wire.LocateTypeSig) | 2048,
					ScreenName: "requested-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateUserInfoReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x06_LocateUserInfoReply{
					TLVUserInfo: newTestInstance("requested-user",
						sessOptCannedSignonTime,
						sessOptCannedAwayMessage,
						sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)).Session().TLVUserInfo(),
					LocateInfo: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.LocateTLVTagsInfoSigMime, `text/aolrtf; charset="us-ascii"`),
							wire.NewTLVBE(wire.LocateTLVTagsInfoSigData, "this is my profile!"),
						},
					},
				},
			},
		},
		{
			name: "request user info + away message, expect user info response + away message",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("user_screen_name"),
							them: state.NewIdentScreenName("requested-user"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("requested-user"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnYourList:  true,
								IsOnTheirList: true,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("requested-user"),
							result: newTestInstance("requested-user",
								sessOptCannedSignonTime,
								sessOptCannedAwayMessage,
								sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)).Session(),
						},
					},
				},
			},
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x05_LocateUserInfoQuery{
					// 2048 is a dummy to make sure bitmask check works
					Type:       uint16(wire.LocateTypeUnavailable) | 2048,
					ScreenName: "requested-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateUserInfoReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x06_LocateUserInfoReply{
					TLVUserInfo: newTestInstance("requested-user",
						sessOptCannedSignonTime,
						sessOptCannedAwayMessage,
						sessOptUserInfoFlag(wire.OServiceUserFlagUnavailable)).
						Session().TLVUserInfo(),
					LocateInfo: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableMime, `text/aolrtf; charset="us-ascii"`),
							wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, "this is my away message!"),
						},
					},
				},
			},
		},
		{
			name: "request user info of user who blocked requester, expect not logged in error",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("user_screen_name"),
							them: state.NewIdentScreenName("requested-user"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("requested-user"),
								BlocksYou:     true,
								YouBlock:      false,
								IsOnYourList:  true,
								IsOnTheirList: true,
							},
						},
					},
				},
			},
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x05_LocateUserInfoQuery{
					ScreenName: "requested-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateErr,
					RequestID: 1234,
				},
				Body: wire.SNACError{
					Code: wire.ErrorCodeNotLoggedOn,
				},
			},
		},
		{
			name: "request user info of user who does not exist, expect not logged in error",
			mockParams: mockParams{
				relationshipFetcherParams: relationshipFetcherParams{
					relationshipParams: relationshipParams{
						{
							me:   state.NewIdentScreenName("user_screen_name"),
							them: state.NewIdentScreenName("non_existent_requested_user"),
							result: state.Relationship{
								User:          state.NewIdentScreenName("non_existent_requested_user"),
								BlocksYou:     false,
								YouBlock:      false,
								IsOnYourList:  true,
								IsOnTheirList: true,
							},
						},
					},
				},
				sessionRetrieverParams: sessionRetrieverParams{
					retrieveSessionParams: retrieveSessionParams{
						{
							screenName: state.NewIdentScreenName("non_existent_requested_user"),
							result:     nil,
						},
					},
				},
			},
			instance: newTestInstance("user_screen_name"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x05_LocateUserInfoQuery{
					ScreenName: "non_existent_requested_user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateErr,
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
			for _, params := range tc.mockParams.relationshipParams {
				relationshipFetcher.EXPECT().
					Relationship(matchContext(), params.me, params.them).
					Return(params.result, params.err)
			}
			sessionRetriever := newMockSessionRetriever(t)
			for _, val := range tc.mockParams.retrieveSessionParams {
				sessionRetriever.EXPECT().
					RetrieveSession(val.screenName).
					Return(val.result)
			}
			messageRelayer := newMockMessageRelayer(t)
			svc := LocateService{
				relationshipFetcher: relationshipFetcher,
				messageRelayer:      messageRelayer,
				sessionRetriever:    sessionRetriever,
			}
			outputSNAC, err := svc.UserInfoQuery(context.Background(), tc.instance, tc.inputSNAC.Frame,
				tc.inputSNAC.Body.(wire.SNAC_0x02_0x05_LocateUserInfoQuery))
			assert.NoError(t, err)
			assert.Equal(t, tc.expectOutput, outputSNAC)
		})
	}
}

func TestLocateService_SetKeywordInfo(t *testing.T) {
	tests := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user setting info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from client to server
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC sent from the server to client
		expectOutput wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:     "set exactly 5 interests",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0F_LocateSetKeywordInfo{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ODirTLVInterest, "interest1"),
							wire.NewTLVBE(wire.ODirTLVFirstName, "first_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest2"),
							wire.NewTLVBE(wire.ODirTLVLastName, "last_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest3"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest4"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest5"),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateSetKeywordReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x10_LocateSetKeywordReply{
					Unknown: 1,
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					setKeywordsParams: setKeywordsParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							keywords: [5]string{
								"interest1",
								"interest2",
								"interest3",
								"interest4",
								"interest5",
							},
						},
					},
				},
			},
		},
		{
			name:     "set less than 5 interests",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0F_LocateSetKeywordInfo{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ODirTLVInterest, "interest1"),
							wire.NewTLVBE(wire.ODirTLVFirstName, "first_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest2"),
							wire.NewTLVBE(wire.ODirTLVLastName, "last_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest3"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest4"),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateSetKeywordReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x10_LocateSetKeywordReply{
					Unknown: 1,
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					setKeywordsParams: setKeywordsParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							keywords: [5]string{
								"interest1",
								"interest2",
								"interest3",
								"interest4",
							},
						},
					},
				},
			},
		},
		{
			name:     "set more than 5 interests",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0F_LocateSetKeywordInfo{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ODirTLVInterest, "interest1"),
							wire.NewTLVBE(wire.ODirTLVFirstName, "first_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest2"),
							wire.NewTLVBE(wire.ODirTLVLastName, "last_name"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest3"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest4"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest5"),
							wire.NewTLVBE(wire.ODirTLVInterest, "interest6"),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateSetKeywordReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x10_LocateSetKeywordReply{
					Unknown: 1,
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					setKeywordsParams: setKeywordsParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							keywords: [5]string{
								"interest1",
								"interest2",
								"interest3",
								"interest4",
								"interest5",
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profileManager := newMockProfileManager(t)
			for _, params := range tt.mockParams.setKeywordsParams {
				profileManager.EXPECT().
					SetKeywords(matchContext(), params.screenName, params.keywords).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			svc := NewLocateService(nil, messageRelayer, profileManager, nil, nil, nil)
			outputSNAC, err := svc.SetKeywordInfo(context.Background(), tt.instance, tt.inputSNAC.Frame, tt.inputSNAC.Body.(wire.SNAC_0x02_0x0F_LocateSetKeywordInfo))
			assert.NoError(t, err)
			assert.Equal(t, tt.expectOutput, outputSNAC)
		})
	}
}

func TestLocateService_SetDirInfo(t *testing.T) {
	tests := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user setting info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from client to server
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC sent from the server to client
		expectOutput wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:     "set directory info",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x09_LocateSetDirInfo{
					TLVRestBlock: wire.TLVRestBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ODirTLVFirstName, "first_name"),
							wire.NewTLVBE(wire.ODirTLVLastName, "last_name"),
							wire.NewTLVBE(wire.ODirTLVMiddleName, "middle_name"),
							wire.NewTLVBE(wire.ODirTLVMaidenName, "maiden_name"),
							wire.NewTLVBE(wire.ODirTLVCountry, "country"),
							wire.NewTLVBE(wire.ODirTLVState, "state"),
							wire.NewTLVBE(wire.ODirTLVCity, "city"),
							wire.NewTLVBE(wire.ODirTLVNickName, "nick_name"),
							wire.NewTLVBE(wire.ODirTLVZIP, "zip"),
							wire.NewTLVBE(wire.ODirTLVAddress, "address"),
						},
					},
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateSetDirReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0A_LocateSetDirReply{
					Result: 1,
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					setDirectoryInfoParams: setDirectoryInfoParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							info: state.AIMNameAndAddr{
								FirstName:  "first_name",
								LastName:   "last_name",
								MiddleName: "middle_name",
								MaidenName: "maiden_name",
								Country:    "country",
								State:      "state",
								City:       "city",
								NickName:   "nick_name",
								ZIPCode:    "zip",
								Address:    "address",
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profileManager := newMockProfileManager(t)
			for _, params := range tt.mockParams.setDirectoryInfoParams {
				profileManager.EXPECT().
					SetDirectoryInfo(matchContext(), params.screenName, params.info).
					Return(nil)
			}
			messageRelayer := newMockMessageRelayer(t)
			svc := NewLocateService(nil, messageRelayer, profileManager, nil, nil, nil)
			outputSNAC, err := svc.SetDirInfo(context.Background(), tt.instance, tt.inputSNAC.Frame, tt.inputSNAC.Body.(wire.SNAC_0x02_0x09_LocateSetDirInfo))
			assert.NoError(t, err)
			assert.Equal(t, tt.expectOutput, outputSNAC)
		})
	}
}

func TestLocateService_SetInfo(t *testing.T) {
	tests := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user setting info
		instance *state.SessionInstance
		// inBody is the message sent from client to server
		inBody wire.SNAC_0x02_0x04_LocateSetInfo
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// checkSession validates the state of the session
		checkSession func(*testing.T, *state.Session)
		// wantErr is the expected error
		wantErr error
	}{
		{
			name: "set session profile (AIM < 6)",
			instance: func() *state.SessionInstance {
				curInstance := newTestInstance("test-user")
				curInstance.SetKerberosAuth(false)

				// set up other concurrent instances
				instance2 := curInstance.Session().AddInstance()
				instance2.SetKerberosAuth(true)

				instance3 := curInstance.Session().AddInstance()
				instance3.SetKerberosAuth(false)
				return curInstance
			}(),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoSigData, "profile-result"),
						wire.NewTLVBE(wire.LocateTLVTagsInfoSigMime, `text/aolrtf; charset="us-ascii"`),
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				require.Equal(t, 3, session.InstanceCount())

				assert.Equal(t, "profile-result", session.Instance(1).Profile().ProfileText)
				assert.Equal(t, `text/aolrtf; charset="us-ascii"`, session.Instance(1).Profile().MIMEType)
				assert.NotZero(t, session.Instance(1).Profile().UpdateTime)

				assert.True(t, session.Instance(2).Profile().IsZero())
				assert.True(t, session.Instance(3).Profile().IsZero())
			},
		},
		{
			name: "set stored profile (AIM 6-7)",
			instance: func() *state.SessionInstance {
				curInstance := newTestInstance("test-user", sessOptSetFoodGroupVersion(wire.OService, 4))
				curInstance.SetKerberosAuth(true)

				// set up other concurrent instances
				instance2 := curInstance.Session().AddInstance()
				instance2.SetKerberosAuth(true)

				instance3 := curInstance.Session().AddInstance()
				instance3.SetKerberosAuth(false)
				return curInstance
			}(),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoSigData, "profile-result"),
						wire.NewTLVBE(wire.LocateTLVTagsInfoSigMime, `text/aolrtf; charset="us-ascii"`),
					},
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					setProfileParams: setProfileParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							body: state.UserProfile{
								ProfileText: "profile-result",
								MIMEType:    `text/aolrtf; charset="us-ascii"`,
								UpdateTime:  time.Now(),
							},
						},
					},
				},
				messageRelayerParams: messageRelayerParams{
					// The profile is account-level, so every connection is told about
					// it: one update each, carrying that connection's own block.
					relayToSelfParams: relayToSelfParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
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
									require.Len(t, snac.UserInfo, 1)
									_, hasSigTime := snac.UserInfo[0].Uint32BE(wire.OServiceUserInfoSigTime)

									return assert.True(t, hasSigTime, "has signature update time")
								},
							},
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				require.Equal(t, 3, session.InstanceCount())

				assert.Equal(t, "profile-result", session.Instance(1).Profile().ProfileText)
				assert.Equal(t, `text/aolrtf; charset="us-ascii"`, session.Instance(1).Profile().MIMEType)
				assert.NotZero(t, session.Instance(1).Profile().UpdateTime)

				assert.Equal(t, "profile-result", session.Instance(2).Profile().ProfileText)
				assert.Equal(t, `text/aolrtf; charset="us-ascii"`, session.Instance(2).Profile().MIMEType)
				assert.NotZero(t, session.Instance(2).Profile().UpdateTime)

				assert.True(t, session.Instance(3).Profile().IsZero())

			},
		},
		{
			name:     "set away message during sign on flow",
			instance: newTestInstance("user_screen_name"),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, "this is my away message!"),
					},
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.True(t, session.Instance(1).Profile().IsZero())
			},
		},
		{
			name:     "set away message after sign on flow",
			instance: newTestInstance("user_screen_name", sessOptSignonComplete),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, "this is my away message!"),
					},
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.True(t, session.Instance(1).Profile().IsZero())
			},
		},
		{
			name: "clear away message during sign on flow",
			instance: func() *state.SessionInstance {
				instance := newTestInstance("user_screen_name")
				instance.SetUserInfoFlag(wire.OServiceUserFlagUnavailable)
				instance.SetAwayMessage("this is my away message!")
				return instance
			}(),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, ""),
					},
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.Zero(t, session.Instance(1).UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				awayMsg, _ := session.Instance(1).AwayMessage()
				assert.Empty(t, awayMsg)
			},
		},
		{
			name: "clear away message after sign on flow",
			instance: func() *state.SessionInstance {
				instance := newTestInstance("user_screen_name", sessOptSignonComplete)
				instance.SetUserInfoFlag(wire.OServiceUserFlagUnavailable)
				instance.SetAwayMessage("this is my away message!")
				return instance
			}(),
			inBody: wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, ""),
					},
				},
			},
			mockParams: mockParams{
				buddyBroadcasterParams: buddyBroadcasterParams{
					broadcastBuddyArrivedParams: broadcastBuddyArrivedParams{
						{
							screenName: state.DisplayScreenName("user_screen_name"),
						},
					},
				},
			},
			checkSession: func(t *testing.T, session *state.Session) {
				assert.Zero(t, session.Instance(1).UserInfoBitmask()&wire.OServiceUserFlagUnavailable)
				awayMsg, _ := session.Instance(1).AwayMessage()
				assert.Empty(t, awayMsg)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profileManager := newMockProfileManager(t)
			for _, params := range tt.mockParams.setProfileParams {
				profileManager.EXPECT().
					SetProfile(matchContext(), params.screenName, mock.MatchedBy(func(profile state.UserProfile) bool {
						return profile.ProfileText == params.body.ProfileText &&
							profile.MIMEType == params.body.MIMEType &&
							!profile.UpdateTime.IsZero()
					})).
					Return(nil)
			}
			buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
			for _, params := range tt.mockParams.broadcastBuddyArrivedParams {
				buddyUpdateBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName(params.screenName.String()), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
						return userInfo.ScreenName == params.screenName.String()
					})).
					Return(params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			for _, params := range tt.mockParams.relayToOtherInstancesParams {
				if matcherFn, ok := params.message.Body.(func(val any) bool); ok {
					messageRelayer.EXPECT().
						RelayToOtherInstances(matchContext(), matchSession(params.screenName), mock.MatchedBy(func(message wire.SNACMessage) bool {
							return params.message.Frame == message.Frame &&
								matcherFn(message.Body)
						}))
				} else {
					t.Fail()
				}
			}
			for _, params := range tt.mockParams.relayToSelfParams {
				matcherFn, ok := params.message.Body.(func(val any) bool)
				require.True(t, ok, "relayToSelfParams needs a body matcher")
				messageRelayer.EXPECT().
					RelayToSelf(matchContext(), matchSession(params.screenName), mock.MatchedBy(func(message wire.SNACMessage) bool {
						return params.message.Frame == message.Frame &&
							matcherFn(message.Body)
					}))
			}
			svc := NewLocateService(nil, messageRelayer, profileManager, nil, nil, nil)
			svc.buddyBroadcaster = buddyUpdateBroadcaster

			err := svc.SetInfo(context.Background(), tt.instance, tt.inBody)
			assert.Equal(t, tt.wantErr, err)

			tt.checkSession(t, tt.instance.Session())
		})
	}
}

func TestLocateService_SetInfo_SetCaps(t *testing.T) {
	messageRelayer := newMockMessageRelayer(t)
	svc := NewLocateService(nil, messageRelayer, nil, nil, nil, nil)

	instance := newTestInstance("screen-name")
	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, []byte{
					// chat: "748F2420-6287-11D1-8222-444553540000"
					0x74, 0x8f, 0x24, 0x20, 0x62, 0x87, 0x11, 0xd1, 0x82, 0x22, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
					// avatar: "09461346-4c7f-11d1-8222-444553540000"
					9, 70, 19, 70, 76, 127, 17, 209, 130, 34, 68, 69, 83, 84, 0, 0,
					// 0946134a-4c7f-11d1-8222-444553540000 (games)
					9, 70, 19, 74, 76, 127, 17, 209, 130, 34, 68, 69, 83, 84, 0, 0,
					// 0946134d-4c7f-11d1-8222-444553540000 (ICQ inter-op)
					9, 70, 19, 77, 76, 127, 17, 209, 130, 34, 68, 69, 83, 84, 0, 0,
					// 09461341-4c7f-11d1-8222-444553540000 (voice chat)
					9, 70, 19, 65, 76, 127, 17, 209, 130, 34, 68, 69, 83, 84, 0, 0,
				}),
			},
		},
	}
	assert.NoError(t, svc.SetInfo(context.Background(), instance, inBody))

	expect := [][16]byte{
		// 748F2420-6287-11D1-8222-444553540000 (chat)
		{0x74, 0x8f, 0x24, 0x20, 0x62, 0x87, 0x11, 0xd1, 0x82, 0x22, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00},
		// 09461346-4C7F-11D1-8222-444553540000 (avatar)
		{9, 70, 19, 70, 76, 127, 17, 209, 130, 34, 68, 69, 83, 84, 0, 0},
	}
	assert.ElementsMatch(t, expect, instance.Session().Caps())
}

// A mood is one of the capabilities, and the client re-renders its own status from
// the user info update the server relays back. Sending that update when the mood
// did not change makes the client re-render on every capability write.
func TestLocateService_SetInfo_MoodChange(t *testing.T) {
	// chat: 748F2420-6287-11D1-8222-444553540000
	chatCap := uuid.MustParse("748F2420-6287-11D1-8222-444553540000")

	setCaps := func(caps ...uuid.UUID) wire.SNAC_0x02_0x04_LocateSetInfo {
		var b []byte
		for _, c := range caps {
			b = append(b, c[:]...)
		}
		return wire.SNAC_0x02_0x04_LocateSetInfo{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, b)},
			},
		}
	}

	tests := []struct {
		name string
		// mood is the mood the instance already advertises, if any.
		mood uuid.UUID
		// signedOn reports whether sign-on completed, which gates both messages.
		signedOn bool
		inBody   wire.SNAC_0x02_0x04_LocateSetInfo
		// wantRelay reports whether the user info update must reach the client.
		wantRelay bool
	}{
		{
			name:      "a new mood relays a user info update",
			signedOn:  true,
			inBody:    setCaps(chatCap, wire.CapXStatusPlate),
			wantRelay: true,
		},
		{
			name:      "a different mood relays a user info update",
			mood:      wire.CapXStatusPlate,
			signedOn:  true,
			inBody:    setCaps(wire.CapXStatusBeer),
			wantRelay: true,
		},
		{
			name:      "clearing the mood relays a user info update",
			mood:      wire.CapXStatusPlate,
			signedOn:  true,
			inBody:    setCaps(chatCap),
			wantRelay: true,
		},
		{
			name:     "the same mood relays nothing",
			mood:     wire.CapXStatusPlate,
			signedOn: true,
			inBody:   setCaps(chatCap, wire.CapXStatusPlate),
		},
		{
			name:     "a capability change with no mood relays nothing",
			signedOn: true,
			inBody:   setCaps(chatCap),
		},
		{
			// Sign-on sends the user info itself, so nothing goes out before it.
			name:   "a mood set before sign-on completes relays nothing",
			inBody: setCaps(wire.CapXStatusPlate),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := []func(*state.SessionInstance){}
			if tt.signedOn {
				opts = append(opts, sessOptSignonComplete)
			}
			instance := newTestInstance("screen-name", opts...)
			if tt.mood != (uuid.UUID{}) {
				instance.SetCaps([][16]byte{tt.mood})
			}

			messageRelayer := newMockMessageRelayer(t)
			if tt.wantRelay {
				messageRelayer.EXPECT().
					RelayToSelf(mock.Anything, instance, mock.MatchedBy(func(msg wire.SNACMessage) bool {
						return msg.Frame.FoodGroup == wire.OService &&
							msg.Frame.SubGroup == wire.OServiceUserInfoUpdate
					})).
					Once()
			}

			buddyBroadcaster := newMockbuddyBroadcaster(t)
			if tt.signedOn {
				buddyBroadcaster.EXPECT().
					BroadcastBuddyArrived(mock.Anything, mock.Anything, mock.Anything).
					Return(nil).
					Once()
			}

			svc := NewLocateService(nil, messageRelayer, nil, nil, nil, nil)
			svc.buddyBroadcaster = buddyBroadcaster

			assert.NoError(t, svc.SetInfo(context.Background(), instance, tt.inBody))
		})
	}
}

// A mood is account-level, so a change made on one connection reaches the rest.
func TestLocateService_SetInfo_MoodChangeReachesEveryInstance(t *testing.T) {
	instance := newTestInstance("screen-name", sessOptSignonComplete)
	other := instance.Session().AddInstance()

	messageRelayer := newMockMessageRelayer(t)
	for _, target := range []*state.SessionInstance{instance, other} {
		messageRelayer.EXPECT().
			RelayToSelf(mock.Anything, target, mock.MatchedBy(func(msg wire.SNACMessage) bool {
				return msg.Frame.FoodGroup == wire.OService &&
					msg.Frame.SubGroup == wire.OServiceUserInfoUpdate
			})).
			Once()
	}

	buddyBroadcaster := newMockbuddyBroadcaster(t)
	buddyBroadcaster.EXPECT().
		BroadcastBuddyArrived(mock.Anything, mock.Anything, mock.Anything).
		Return(nil).
		Once()

	svc := NewLocateService(nil, messageRelayer, nil, nil, nil, nil)
	svc.buddyBroadcaster = buddyBroadcaster

	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, wire.CapXStatusPlate[:]),
			},
		},
	}
	assert.NoError(t, svc.SetInfo(context.Background(), instance, inBody))
}

func TestLocateService_SetInfo_WirelessFlag(t *testing.T) {
	cases := []struct {
		name     string
		caps     []byte
		wantFlag bool
	}{
		{
			name:     "mobile client cap sets wireless flag",
			caps:     wire.CapMobileClient[:],
			wantFlag: true,
		},
		{
			name:     "non-mobile cap does not set wireless flag",
			caps:     wire.CapChat[:],
			wantFlag: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
			instance := newTestInstance("screen-name")
			inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{
						wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, tc.caps),
					},
				},
			}
			assert.NoError(t, svc.SetInfo(context.Background(), instance, inBody))
			hasFlag := instance.UserInfoBitmask()&wire.OServiceUserFlagWireless != 0
			assert.Equal(t, tc.wantFlag, hasFlag)
		})
	}
}

func TestLocateService_SetInfo_WirelessFlagPersistsAfterMobileCapRemoved(t *testing.T) {
	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	instance := newTestInstance("screen-name")

	makeBody := func(caps []byte) wire.SNAC_0x02_0x04_LocateSetInfo {
		return wire.SNAC_0x02_0x04_LocateSetInfo{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, caps),
				},
			},
		}
	}

	mobileCap := wire.CapMobileClient
	require.NoError(t, svc.SetInfo(context.Background(), instance, makeBody(mobileCap[:])))
	assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagWireless, "wireless flag should be set after mobile cap")

	chatCap := wire.CapChat
	require.NoError(t, svc.SetInfo(context.Background(), instance, makeBody(chatCap[:])))
	assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagWireless, "wireless flag should persist after removing mobile cap")
}

func TestLocateService_SetInfo_WirelessFlagSetButNotBroadcastBeforeSignon(t *testing.T) {
	// Before signon completes there is nobody to notify, so no buddy arrival
	// broadcast should fire — but the wireless flag must still be recorded on
	// the instance so it is included in the initial arrival broadcast sent
	// once signon completes. The mock broadcaster has no expectations set, so
	// any BroadcastBuddyArrived call fails the test.
	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	svc.buddyBroadcaster = newMockbuddyBroadcaster(t)

	instance := newTestInstance("screen-name") // signon not complete
	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, wire.CapMobileClient[:]),
			},
		},
	}
	require.NoError(t, svc.SetInfo(context.Background(), instance, inBody))
	assert.NotZero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagWireless, "wireless flag should be set even before signon completes")
}

func TestLocateService_SetInfo_WirelessFlagIncludedInCapsBroadcast(t *testing.T) {
	// the buddy arrival broadcast triggered by a post-signon capabilities
	// update must include the wireless flag in the broadcast user info
	buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
	buddyUpdateBroadcaster.EXPECT().
		BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName("screen-name"), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
			flags, _ := userInfo.Uint16BE(wire.OServiceUserInfoUserFlags)
			return flags&wire.OServiceUserFlagWireless != 0
		})).
		Return(nil)

	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	svc.buddyBroadcaster = buddyUpdateBroadcaster

	instance := newTestInstance("screen-name", sessOptSignonComplete)
	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, wire.CapMobileClient[:]),
			},
		},
	}
	assert.NoError(t, svc.SetInfo(context.Background(), instance, inBody))
}

func TestLocateService_SetInfo_WirelessFlagIncludedInAwayMessageBroadcast(t *testing.T) {
	// the buddy arrival broadcast triggered by an away-message update must
	// include the wireless flag in the broadcast user info, even when the
	// same SetInfo call carries no capabilities TLV (version-based mobile
	// detection relies solely on ClientInfo restored at login)
	buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
	buddyUpdateBroadcaster.EXPECT().
		BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName("screen-name"), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
			flags, _ := userInfo.Uint16BE(wire.OServiceUserInfoUserFlags)
			return flags&wire.OServiceUserFlagWireless != 0
		})).
		Return(nil)

	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	svc.buddyBroadcaster = buddyUpdateBroadcaster

	instance := newTestInstance("screen-name", sessOptSignonComplete)
	instance.SetClientInfo(state.ClientInfo{IDNum: 4, MajorVer: 1, MinorVer: 75})

	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, "brb"),
			},
		},
	}
	assert.NoError(t, svc.SetInfo(context.Background(), instance, inBody))
}

func TestLocateService_SetInfo_CapsBroadcastError(t *testing.T) {
	// a buddy arrival broadcast failure triggered by a post-signon
	// capabilities update must propagate the error to the caller
	wantErr := errors.New("broadcast failed")
	buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
	buddyUpdateBroadcaster.EXPECT().
		BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName("screen-name"), mock.Anything).
		Return(wantErr)

	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	svc.buddyBroadcaster = buddyUpdateBroadcaster

	instance := newTestInstance("screen-name", sessOptSignonComplete)
	inBody := wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, wire.CapChat[:]),
			},
		},
	}
	assert.ErrorIs(t, svc.SetInfo(context.Background(), instance, inBody), wantErr)
}

func TestLocateService_RightsQuery(t *testing.T) {
	messageRelayer := newMockMessageRelayer(t)
	svc := NewLocateService(nil, messageRelayer, nil, nil, nil, nil)

	outputSNAC := svc.RightsQuery(context.Background(), wire.SNACFrame{RequestID: 1234})
	expectSNAC := wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Locate,
			SubGroup:  wire.LocateRightsReply,
			RequestID: 1234,
		},
		Body: wire.SNAC_0x02_0x03_LocateRightsReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.LocateTLVTagsRightsMaxSigLen, uint16(1000)),
					wire.NewTLVBE(wire.LocateTLVTagsRightsMaxCapabilitiesLen, uint16(1000)),
					wire.NewTLVBE(wire.LocateTLVTagsRightsMaxFindByEmailList, uint16(1000)),
					wire.NewTLVBE(wire.LocateTLVTagsRightsMaxCertsLen, uint16(1000)),
					wire.NewTLVBE(wire.LocateTLVTagsRightsMaxMaxShortCapabilities, uint16(1000)),
				},
			},
		},
	}

	assert.Equal(t, expectSNAC, outputSNAC)
}

func TestLocateService_DirInfo(t *testing.T) {
	tests := []struct {
		// name is the unit test name
		name string
		// instance is the session of the user setting info
		instance *state.SessionInstance
		// inputSNAC is the SNAC sent from client to server
		inputSNAC wire.SNACMessage
		// expectOutput is the SNAC sent from the server to client
		expectOutput wire.SNACMessage
		// mockParams is the list of params sent to mocks that satisfy this
		// method's dependencies
		mockParams mockParams
		// wantErr is the expected error
		wantErr error
	}{
		{
			name:     "happy path",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0B_LocateGetDirInfo{
					ScreenName: "test-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateGetDirReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0C_LocateGetDirReply{
					Status: wire.LocateGetDirReplyOK,
					TLVBlock: wire.TLVBlock{
						TLVList: wire.TLVList{
							wire.NewTLVBE(wire.ODirTLVFirstName, "John"),
							wire.NewTLVBE(wire.ODirTLVLastName, "Doe"),
							wire.NewTLVBE(wire.ODirTLVMiddleName, "A"),
							wire.NewTLVBE(wire.ODirTLVMaidenName, "Smith"),
							wire.NewTLVBE(wire.ODirTLVCountry, "USA"),
							wire.NewTLVBE(wire.ODirTLVState, "CA"),
							wire.NewTLVBE(wire.ODirTLVCity, "San Francisco"),
							wire.NewTLVBE(wire.ODirTLVNickName, "Johnny"),
							wire.NewTLVBE(wire.ODirTLVZIP, "94107"),
							wire.NewTLVBE(wire.ODirTLVAddress, "123 Main St"),
						},
					},
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					getUserParams: getUserParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							result: &state.User{
								AIMDirectoryInfo: state.AIMNameAndAddr{
									FirstName:  "John",
									LastName:   "Doe",
									MiddleName: "A",
									MaidenName: "Smith",
									Country:    "USA",
									State:      "CA",
									City:       "San Francisco",
									NickName:   "Johnny",
									ZIPCode:    "94107",
									Address:    "123 Main St",
								},
							},
						},
					},
				},
			},
		},
		{
			name:     "user not found",
			instance: newTestInstance("test-user"),
			inputSNAC: wire.SNACMessage{
				Frame: wire.SNACFrame{
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0B_LocateGetDirInfo{
					ScreenName: "test-user",
				},
			},
			expectOutput: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Locate,
					SubGroup:  wire.LocateGetDirReply,
					RequestID: 1234,
				},
				Body: wire.SNAC_0x02_0x0C_LocateGetDirReply{
					Status: wire.LocateGetDirReplyOK,
					TLVBlock: wire.TLVBlock{
						TLVList: wire.TLVList{},
					},
				},
			},
			mockParams: mockParams{
				profileManagerParams: profileManagerParams{
					getUserParams: getUserParams{
						{
							screenName: state.NewIdentScreenName("test-user"),
							result:     nil,
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profileManager := newMockProfileManager(t)
			for _, params := range tt.mockParams.profileManagerParams.getUserParams {
				profileManager.EXPECT().
					User(matchContext(), params.screenName).
					Return(params.result, params.err)
			}
			messageRelayer := newMockMessageRelayer(t)
			svc := NewLocateService(nil, messageRelayer, profileManager, nil, nil, nil)
			outputSNAC, err := svc.DirInfo(context.Background(), tt.inputSNAC.Frame, tt.inputSNAC.Body.(wire.SNAC_0x02_0x0B_LocateGetDirInfo))
			assert.NoError(t, err)
			assert.Equal(t, tt.expectOutput, outputSNAC)
		})
	}
}

func TestLocateService_SetInfo_WirelessFlagByVersion(t *testing.T) {
	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)

	cases := []struct {
		name     string
		info     state.ClientInfo
		wantFlag bool
	}{
		{
			name:     "client ID 4 + version 1.75 sets wireless flag",
			info:     state.ClientInfo{IDNum: 4, MajorVer: 1, MinorVer: 75},
			wantFlag: true,
		},
		{
			name:     "client ID 284 (MX240a) sets wireless flag",
			info:     state.ClientInfo{IDNum: 284},
			wantFlag: true,
		},
		{
			name:     "client ID 265 (normal AIM) does not set wireless flag",
			info:     state.ClientInfo{IDNum: 265},
			wantFlag: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			instance := newTestInstance("screen-name")
			instance.SetClientInfo(tc.info)
			assert.NoError(t, svc.SetInfo(context.Background(), instance, wire.SNAC_0x02_0x04_LocateSetInfo{}))
			hasFlag := instance.UserInfoBitmask()&wire.OServiceUserFlagWireless != 0
			assert.Equal(t, tc.wantFlag, hasFlag)
		})
	}
}

func TestLocateService_SetInfo_NormalDesktopClientNotFlaggedWireless(t *testing.T) {
	// A real AIM 5.2 desktop login, per the captured "Normal Login" packet
	// signature (client ID 265, major 5, minor 2), sending the standard
	// desktop capability set (chat, voice, file transfer, direct ICBM,
	// avatar) and an away message. None of that should ever cause the
	// wireless flag to be set or broadcast, even though "Mobile Login"
	// spoofers send an identical capability list and differ only in the
	// client ID/version TLVs.
	buddyUpdateBroadcaster := newMockbuddyBroadcaster(t)
	buddyUpdateBroadcaster.EXPECT().
		BroadcastBuddyArrived(mock.Anything, state.NewIdentScreenName("screen-name"), mock.MatchedBy(func(userInfo wire.TLVUserInfo) bool {
			flags, _ := userInfo.Uint16BE(wire.OServiceUserInfoUserFlags)
			return flags&wire.OServiceUserFlagWireless == 0
		})).
		Return(nil).
		Times(2) // once for the caps update, once for the away message

	svc := NewLocateService(nil, newMockMessageRelayer(t), nil, nil, nil, nil)
	svc.buddyBroadcaster = buddyUpdateBroadcaster

	instance := newTestInstance("screen-name", sessOptSignonComplete)
	instance.SetClientInfo(state.ClientInfo{
		ID:       "AOL Instant Messenger, version 5.2.3255/WIN32",
		IDNum:    265,
		MajorVer: 5,
		MinorVer: 2,
	})

	var caps []byte
	for _, c := range []uuid.UUID{wire.CapChat, wire.CapVoiceChat, wire.CapFileTransfer, wire.CapDirectICBM, wire.CapAvatarService} {
		caps = append(caps, c[:]...)
	}
	require.NoError(t, svc.SetInfo(context.Background(), instance, wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoCapabilities, caps),
			},
		},
	}))
	assert.Zero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagWireless)

	require.NoError(t, svc.SetInfo(context.Background(), instance, wire.SNAC_0x02_0x04_LocateSetInfo{
		TLVRestBlock: wire.TLVRestBlock{
			TLVList: wire.TLVList{
				wire.NewTLVBE(wire.LocateTLVTagsInfoUnavailableData, "brb"),
			},
		},
	}))
	assert.Zero(t, instance.UserInfoBitmask()&wire.OServiceUserFlagWireless)
}

func TestIsMobileClient(t *testing.T) {
	cases := []struct {
		name       string
		caps       [][16]byte
		info       state.ClientInfo
		wantMobile bool
	}{
		{
			name:       "CapMobileClient UUID returns true",
			caps:       [][16]byte{[16]byte(wire.CapMobileClient)},
			wantMobile: true,
		},
		{
			name:       "no mobile caps or version returns false",
			caps:       [][16]byte{},
			wantMobile: false,
		},
		{
			name:       "client ID 4 + version 1.75 (mobile login spoof signature) returns true",
			info:       state.ClientInfo{IDNum: 4, MajorVer: 1, MinorVer: 75},
			wantMobile: true,
		},
		{
			name:       "client ID 4 + wrong version returns false",
			info:       state.ClientInfo{IDNum: 4, MajorVer: 5, MinorVer: 2},
			wantMobile: false,
		},
		{
			name:       "client ID 284 (MX240a) returns true",
			info:       state.ClientInfo{IDNum: 284},
			wantMobile: true,
		},
		{
			name:       "client ID 265 (normal AIM) returns false",
			info:       state.ClientInfo{IDNum: 265},
			wantMobile: false,
		},
		{
			name:       "cap + version both present, still returns true",
			caps:       [][16]byte{[16]byte(wire.CapMobileClient)},
			info:       state.ClientInfo{IDNum: 4, MajorVer: 1, MinorVer: 75},
			wantMobile: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isMobileClient(tc.caps, tc.info)
			assert.Equal(t, tc.wantMobile, got)
		})
	}
}
