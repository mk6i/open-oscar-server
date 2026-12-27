package foodgroup

import (
	"context"
	"fmt"
	"slices"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// NewBuddyService creates a new instance of BuddyService.
func NewBuddyService(
	messageRelayer MessageRelayer,
	clientSideBuddyListManager ClientSideBuddyListManager,
	relationshipFetcher RelationshipFetcher,
	sessionRetriever SessionRetriever,
	bartItemManager BARTItemManager,
	contactPreAuthorizer ContactPreAuthorizer,
) *BuddyService {
	return &BuddyService{
		buddyBroadcaster:           newBuddyNotifier(bartItemManager, relationshipFetcher, messageRelayer, sessionRetriever),
		clientSideBuddyListManager: clientSideBuddyListManager,
		contactPreAuthorizer:       contactPreAuthorizer,
	}
}

// BuddyService provides functionality for the Buddy food group.
type BuddyService struct {
	clientSideBuddyListManager ClientSideBuddyListManager
	buddyBroadcaster           buddyBroadcaster
	contactPreAuthorizer       ContactPreAuthorizer
}

// RightsQuery returns buddy list service parameters.
func (s BuddyService) RightsQuery(_ context.Context, frameIn wire.SNACFrame) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Buddy,
			SubGroup:  wire.BuddyRightsReply,
			RequestID: frameIn.RequestID,
		},
		Body: wire.SNAC_0x03_0x03_BuddyRightsReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.BuddyTLVTagsParmMaxBuddies, uint16(100)),
					wire.NewTLVBE(wire.BuddyTLVTagsParmMaxWatchers, uint16(100)),
					wire.NewTLVBE(wire.BuddyTLVTagsParmMaxIcqBroad, uint16(100)),
					wire.NewTLVBE(wire.BuddyTLVTagsParmMaxTempBuddies, uint16(100)),
				},
			},
		},
	}
}

// AddBuddies adds buddies to my client-side buddy list.
// It returns a single SNAC(03,0x0A) listing buddies rejected for lack of
// pre-authorization (ICQ UIN contacts only), or nil when none were rejected.
func (s BuddyService) AddBuddies(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x03_0x04_BuddyAddBuddies) (*wire.SNACMessage, error) {
	var rejected []struct {
		ScreenName string `oscar:"len_prefix=uint8"`
	}
	var added []state.IdentScreenName

	for _, entry := range inBody.Buddies {
		them := state.NewIdentScreenName(entry.ScreenName)
		if them.UIN() != 0 {
			if instance.IdentScreenName().UIN() == 0 {
				// AIM may not add ICQ UIN buddies on the client-side buddy path; only the
				// feedbag route supports ICQ interop for AIM with proper authorization.
				// Otherwise an AIM session could subscribe to buddy presence ("snoop" on ICQ
				// status) without completing the authorization flow.
				rejected = append(rejected, struct {
					ScreenName string `oscar:"len_prefix=uint8"`
				}{ScreenName: entry.ScreenName})
				continue
			}
			blocked, err := s.contactPreAuthorizer.RequiresAuthorization(ctx, them, instance.IdentScreenName())
			if err != nil {
				return nil, err
			}
			if blocked {
				rejected = append(rejected, struct {
					ScreenName string `oscar:"len_prefix=uint8"`
				}{ScreenName: entry.ScreenName})
				continue
			}
		}
		if err := s.clientSideBuddyListManager.AddBuddy(ctx, instance.IdentScreenName(), them); err != nil {
			return nil, err
		}
		added = append(added, them)
	}

	if !instance.SignonComplete() {
		// client has not completed sign-on sequence, so any arrival
		// messages sent at this point would be ignored by the client.
		return nil, nil
	}

	if len(added) > 0 {
		if err := s.buddyBroadcaster.BroadcastVisibility(ctx, instance, added, true); err != nil {
			return nil, fmt.Errorf("buddyBroadcaster.BroadcastVisibility: %w", err)
		}
	}

	if len(rejected) > 0 {
		return &wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Buddy,
				SubGroup:  wire.BuddyRejectNotification,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNAC_0x03_0x0A_BuddyRejectNotification{Buddies: rejected},
		}, nil
	}

	return nil, nil
}

// DelBuddies deletes buddies from my client-side buddy list.
func (s BuddyService) DelBuddies(ctx context.Context, instance *state.SessionInstance, inBody wire.SNAC_0x03_0x05_BuddyDelBuddies) error {
	var toNotify []state.IdentScreenName

	for _, entry := range inBody.Buddies {
		sn := state.NewIdentScreenName(entry.ScreenName)
		if err := s.clientSideBuddyListManager.RemoveBuddy(ctx, instance.IdentScreenName(), sn); err != nil {
			return err
		}
		toNotify = append(toNotify, sn)
	}

	if err := s.buddyBroadcaster.BroadcastVisibility(ctx, instance, toNotify, true); err != nil {
		return fmt.Errorf("buddyBroadcaster.BroadcastVisibility: %w", err)
	}

	return nil
}

// AddTempBuddies adds temporary buddies to the user's buddy list that persist
// for the duration of the user's session.
func (s BuddyService) AddTempBuddies(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x03_0x0F_BuddyAddTempBuddies) (*wire.SNACMessage, error) {
	var b wire.SNAC_0x03_0x04_BuddyAddBuddies

	for _, buddy := range inBody.Buddies {
		b.Buddies = append(b.Buddies, struct {
			ScreenName string `oscar:"len_prefix=uint8"`
		}{ScreenName: buddy.ScreenName})
	}

	return s.AddBuddies(ctx, instance, inFrame, b)
}

// DelTempBuddies deletes temporary buddies from the user's buddy list.
func (s BuddyService) DelTempBuddies(ctx context.Context, instance *state.SessionInstance, inBody wire.SNAC_0x03_0x10_BuddyDelTempBuddies) error {
	var b wire.SNAC_0x03_0x05_BuddyDelBuddies

	for _, buddy := range inBody.Buddies {
		b.Buddies = append(b.Buddies, struct {
			ScreenName string `oscar:"len_prefix=uint8"`
		}{ScreenName: buddy.ScreenName})
	}

	return s.DelBuddies(ctx, instance, b)
}

// BroadcastBuddyArrived broadcasts buddy arrival with custom user info (implements DepartureNotifier)
func (s BuddyService) BroadcastBuddyArrived(ctx context.Context, screenName state.IdentScreenName, userInfo wire.TLVUserInfo) error {
	return s.buddyBroadcaster.BroadcastBuddyArrived(ctx, screenName, userInfo)
}

func (s BuddyService) BroadcastBuddyDeparted(ctx context.Context, screenName state.IdentScreenName) error {
	return s.buddyBroadcaster.BroadcastBuddyDeparted(ctx, screenName)
}

// BroadcastPresence tells adjacent users about a change of the user's status or
// visibility lists.
func (s BuddyService) BroadcastPresence(ctx context.Context, you *state.Session, viewers []state.IdentScreenName) error {
	return s.buddyBroadcaster.BroadcastPresence(ctx, you, viewers)
}

func (s BuddyService) BroadcastVisibility(ctx context.Context, you *state.SessionInstance, filter []state.IdentScreenName, doSendDepartures bool) error {
	return s.buddyBroadcaster.BroadcastVisibility(ctx, you, filter, doSendDepartures)
}

func newBuddyNotifier(
	bartItemManager BARTItemManager,
	relationshipFetcher RelationshipFetcher,
	messageRelayer MessageRelayer,
	sessionRetriever SessionRetriever,
) buddyNotifier {
	return buddyNotifier{
		bartItemManager:     bartItemManager,
		relationshipFetcher: relationshipFetcher,
		messageRelayer:      messageRelayer,
		sessionRetriever:    sessionRetriever,
	}
}

// buddyNotifier centralizes logic for sending buddy arrival and departure
// notifications.
type buddyNotifier struct {
	bartItemManager     BARTItemManager
	relationshipFetcher RelationshipFetcher
	messageRelayer      MessageRelayer
	sessionRetriever    SessionRetriever
}

// BroadcastBuddyArrived sends the latest user info to the adjacent users who may
// see the user (state.Session.VisibleTo).
// While updates are sent via the wire.BuddyArrived SNAC, the message is not
// only used to indicate the user coming online. It can also notify changes to
// buddy icons, warning levels, etc.
func (s buddyNotifier) BroadcastBuddyArrived(ctx context.Context, screenName state.IdentScreenName, userInfo wire.TLVUserInfo) error {
	sess := s.sessionRetriever.RetrieveSession(screenName)
	if sess == nil && userInfo.IsInvisible() {
		return nil
	}
	watchers, err := s.watchers(ctx, screenName, nil)
	if err != nil {
		return err
	}
	if sess != nil {
		watchers, _ = splitByVisibility(sess, watchers)
	}
	s.messageRelayer.RelayToScreenNames(ctx, watchers, buddyArrivedMsg(userInfo))
	return nil
}

// BroadcastBuddyDeparted tells the adjacent users that the user signed off. While
// the session of the user is still open, users who could not see the user are
// left out.
func (s buddyNotifier) BroadcastBuddyDeparted(ctx context.Context, screenName state.IdentScreenName) error {
	watchers, err := s.watchers(ctx, screenName, nil)
	if err != nil {
		return err
	}
	if sess := s.sessionRetriever.RetrieveSession(screenName); sess != nil {
		watchers, _ = splitByVisibility(sess, watchers)
	}
	s.messageRelayer.RelayToScreenNames(ctx, watchers, buddyDepartedMsg(screenName))
	return nil
}

// BroadcastPresence tells adjacent users about a change of the user's status or
// visibility lists: an arrival to those who may see the user, a departure to the
// others. If viewers is empty, it goes to all adjacent users, but those on the
// user's hiddenFrom list learn nothing, because a departure would reveal that the
// user is online.
func (s buddyNotifier) BroadcastPresence(ctx context.Context, you *state.Session, viewers []state.IdentScreenName) error {
	watchers, err := s.watchers(ctx, you.IdentScreenName(), viewers)
	if err != nil {
		return err
	}
	visible, hidden := splitByVisibility(you, watchers)
	if len(visible) > 0 {
		s.messageRelayer.RelayToScreenNames(ctx, visible, buddyArrivedMsg(you.TLVUserInfo()))
	}
	if len(viewers) == 0 {
		hidden = slices.DeleteFunc(hidden, you.HiddenFrom)
	}
	if len(hidden) > 0 {
		s.messageRelayer.RelayToScreenNames(ctx, hidden, buddyDepartedMsg(you.IdentScreenName()))
	}
	return nil
}

// watchers returns the users who have the user on their buddy list, without
// those who block or are blocked. A filter that is not empty limits the result.
func (s buddyNotifier) watchers(ctx context.Context, screenName state.IdentScreenName, filter []state.IdentScreenName) ([]state.IdentScreenName, error) {
	users, err := s.relationshipFetcher.AllRelationships(ctx, screenName, filter)
	if err != nil {
		return nil, fmt.Errorf("retrieving relationships: %w", err)
	}
	var watchers []state.IdentScreenName
	for _, user := range users {
		if !user.YouBlock && !user.BlocksYou && user.IsOnTheirList {
			watchers = append(watchers, user.User)
		}
	}
	return watchers, nil
}

// splitByVisibility separates the viewers who may see the owner of a session from
// those who may not.
func splitByVisibility(sess *state.Session, viewers []state.IdentScreenName) (visible, hidden []state.IdentScreenName) {
	for _, viewer := range viewers {
		if sess.VisibleTo(viewer) {
			visible = append(visible, viewer)
		} else {
			hidden = append(hidden, viewer)
		}
	}
	return visible, hidden
}

// userInfoForViewer returns user info without the invisible flag. Clients show a
// user with that flag as offline or invisible, even to viewers who may see the
// user.
func userInfoForViewer(userInfo wire.TLVUserInfo) wire.TLVUserInfo {
	if !userInfo.IsInvisible() {
		return userInfo
	}
	status, _ := userInfo.Uint32BE(wire.OServiceUserInfoStatus)
	userInfo.TLVList = slices.Clone(userInfo.TLVList)
	for i, tlv := range userInfo.TLVList {
		if tlv.Tag == wire.OServiceUserInfoStatus {
			userInfo.TLVList[i] = wire.NewTLVBE(wire.OServiceUserInfoStatus, status&^wire.OServiceUserStatusInvisible)
		}
	}
	return userInfo
}

func buddyArrivedMsg(userInfo wire.TLVUserInfo) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Buddy,
			SubGroup:  wire.BuddyArrived,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x03_0x0B_BuddyArrived{
			TLVUserInfo: userInfoForViewer(userInfo),
		},
	}
}

func buddyDepartedMsg(screenName state.IdentScreenName) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Buddy,
			SubGroup:  wire.BuddyDeparted,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x03_0x0C_BuddyDeparted{
			TLVUserInfo: wire.TLVUserInfo{
				// don't include the TLV block, otherwise the AIM client fails
				// to process the block event
				ScreenName:   screenName.String(),
				WarningLevel: 0,
				TLVBlock: wire.TLVBlock{
					TLVList: wire.TLVList{
						// this TLV needs to be set in order for departure
						// events to work in ICQ
						wire.NewTLVBE(wire.OServiceUserInfoUserFlags, uint16(0)),
					},
				},
			},
		},
	}
}

// BroadcastVisibility sends you and related users arrival/departure
// notifications that reflect your buddy list and privacy preferences.
//
// Behavior:
//   - Sends you arrival notifications for users on your buddy list that I do
//     not block.
//   - Sends arrival notifications to users that you block who have you on
//     their buddy lists.
//   - Sends you departure notifications for users on your buddy list that you
//     block  (if doSendDepartures is true).
//   - Sends departure notifications to users that you block who have you on
//     their buddy lists (if doSendDepartures is true).
//   - Don't send notifications for any user that blocks you.
//   - Don't send arrival notifications about a user to someone who may not see
//     that user (state.Session.VisibleTo).
//
// This method is called when your visibility settings change, ensuring that
// all relevant users are notified of your arrival or departure status.
func (s buddyNotifier) BroadcastVisibility(
	ctx context.Context,
	you *state.SessionInstance,
	filter []state.IdentScreenName,
	doSendDepartures bool,
) error {

	relationships, err := s.relationshipFetcher.AllRelationships(ctx, you.IdentScreenName(), filter)
	if err != nil {
		return fmt.Errorf("retrieving relationships: %w", err)
	}

	yourTLVInfo := you.Session().TLVUserInfo()

	for _, relationship := range relationships {
		if relationship.BlocksYou {
			continue // they block you, don't send them notifications
		}

		theirSess := s.sessionRetriever.RetrieveSession(relationship.User)
		if theirSess == nil {
			continue // they are offline
		}

		if !relationship.YouBlock {
			if relationship.IsOnTheirList && you.Session().VisibleTo(relationship.User) {
				// tell them you're online
				s.unicastBuddyArrived(ctx, yourTLVInfo, theirSess.IdentScreenName())
			}
			if relationship.IsOnYourList && theirSess.VisibleTo(you.IdentScreenName()) {
				theirInfo := theirSess.TLVUserInfo()
				// tell you they're online
				s.unicastBuddyArrived(ctx, theirInfo, you.IdentScreenName())
			}
		} else if relationship.YouBlock && doSendDepartures {
			if relationship.IsOnTheirList {
				// tell them you're offline
				s.unicastBuddyDeparted(ctx, you.Session(), theirSess.IdentScreenName())
			}
			if relationship.IsOnYourList {
				// tell you they're offline
				s.unicastBuddyDeparted(ctx, theirSess, you.IdentScreenName())
			}
		}
	}

	return nil
}

func (s buddyNotifier) unicastBuddyDeparted(ctx context.Context, from *state.Session, to state.IdentScreenName) {
	s.messageRelayer.RelayToScreenName(ctx, to, wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.Buddy,
			SubGroup:  wire.BuddyDeparted,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x03_0x0C_BuddyDeparted{
			TLVUserInfo: wire.TLVUserInfo{
				// don't include the TLV block, otherwise the AIM client fails
				// to process the block event
				ScreenName:   from.IdentScreenName().String(),
				WarningLevel: from.Warning(),
			},
		},
	})
}

// unicastBuddyArrived sends the latest user info to a particular user.
// While updates are sent via the wire.BuddyArrived SNAC, the message is not
// only used to indicate the user coming online. It can also notify changes to
// buddy icons, warning levels, etc.
func (s buddyNotifier) unicastBuddyArrived(ctx context.Context, userInfo wire.TLVUserInfo, to state.IdentScreenName) {
	s.messageRelayer.RelayToScreenName(ctx, to, buddyArrivedMsg(userInfo))
}
