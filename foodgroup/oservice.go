package foodgroup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// defaultSystemMsgScreenName is the screen name system messages are sent from
// when SYSTEM_MSG_SCREEN_NAME is not set.
const defaultSystemMsgScreenName = "OOS System Msg"

// OServiceService provides functionality for the OService food group, which
// provides an assortment of services useful across multiple food groups.
type OServiceService struct {
	buddyBroadcaster buddyBroadcaster
	cfg              config.Config // todo remove
	logger           *slog.Logger
	snacRateLimits   wire.SNACRateLimits
	timeNow          func() time.Time
	// how often MonitorRateLimits observes changes; a field so tests can shorten it
	rateLimitMonitorInterval time.Duration

	chatRoomManager       ChatRoomRegistry
	cookieIssuer          CookieBaker
	messageRelayer        MessageRelayer
	chatMessageRelayer    ChatMessageRelayer
	profileManager        ProfileManager
	offlineMessageManager OfflineMessageManager
	feedbagManager        FeedbagManager
}

// NewOServiceService creates a new instance of NewOServiceService.
func NewOServiceService(
	cfg config.Config,
	messageRelayer MessageRelayer,
	logger *slog.Logger,
	cookieIssuer CookieBaker,
	chatRoomManager ChatRoomRegistry,
	relationshipFetcher RelationshipFetcher,
	sessionRetriever SessionRetriever,
	bartItemManager BARTItemManager,
	snacRateLimits wire.SNACRateLimits,
	chatMessageRelayer ChatMessageRelayer,
	profileManager ProfileManager,
	offlineMessageManager OfflineMessageManager,
	feedbagManager FeedbagManager,
) *OServiceService {
	return &OServiceService{
		cookieIssuer:             cookieIssuer,
		messageRelayer:           messageRelayer,
		buddyBroadcaster:         newBuddyNotifier(bartItemManager, relationshipFetcher, messageRelayer, sessionRetriever),
		cfg:                      cfg,
		logger:                   logger,
		snacRateLimits:           snacRateLimits,
		timeNow:                  time.Now,
		rateLimitMonitorInterval: time.Second,
		chatRoomManager:          chatRoomManager,
		chatMessageRelayer:       chatMessageRelayer,
		profileManager:           profileManager,
		offlineMessageManager:    offlineMessageManager,
		feedbagManager:           feedbagManager,
	}
}

// ClientVersions informs the server what food group versions the client
// supports and returns to the client what food group versions it supports.
// This method simply regurgitates versions supplied by the client in inBody
// back to the client in a OServiceHostVersions SNAC. The server doesn't
// attempt to accommodate any particular food group version. The server
// implicitly accommodates any food group version for Windows AIM clients 5.x.
// It returns SNAC wire.OServiceHostVersions containing the server's supported
// food group versions followed by SNAC wire.OServiceMotd containing Message of
// the Day. MOTD is sent here because some clients such as Jimm wait for it
// before sending RateParamsQuery, causing the login flow to stall if omitted.
// AIM clients then get a second wire.OServiceMotd with their settings. It turns
// off AIM Today if DISABLE_AIM_TODAY is true, and selects the box that shows
// image files at the top of the Buddy List window if a picture is set.
// todo this documentation
func (s OServiceService) ClientVersions(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x01_0x17_OServiceClientVersions) []wire.SNACMessage {
	var versions [wire.MDir + 1]uint16

	if len(inBody.Versions)%2 != 0 {
		s.logger.ErrorContext(ctx, "got uneven food group length")
		return nil
	}

	for i := 0; i < len(inBody.Versions); i += 2 {
		fg := inBody.Versions[i]
		if fg < wire.OService || fg > wire.MDir {
			s.logger.ErrorContext(ctx, "invalid food group ID", "id", fg)
			continue
		}
		ver := inBody.Versions[i+1]
		if ver < 1 {
			s.logger.ErrorContext(ctx, "invalid food group version", "version", ver)
			continue
		}
		versions[fg] = ver
	}

	instance.SetFoodGroupVersions(versions)

	msgs := []wire.SNACMessage{
		{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostVersions,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNAC_0x01_0x18_OServiceHostVersions(inBody),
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

	var settings wire.TLVList
	if s.cfg.DisableAIMToday && isAIM(instance) {
		settings.Append(wire.NewTLVBE(wire.OServiceTLVTagsMOTDNoAIMToday, []byte{}))
	}
	if s.cfg.BuddyListPictureHash != "" && isAIM(instance) {
		settings.Append(wire.NewTLVBE(wire.OServiceTLVTagsMOTDAdBox, wire.OServiceMOTDAdBoxImage))
	}
	if len(settings) > 0 {
		msgs = append(msgs, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceMotd,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x01_0x13_OServiceMOTD{
				MessageType:  0x0005, // client settings
				TLVRestBlock: wire.TLVRestBlock{TLVList: settings},
			},
		})
	}

	return msgs
}

// RateParamsQuery returns SNAC rate limits. It returns SNAC
// wire.OServiceRateParamsReply containing rate limits for all food groups
// supported by this server.
//
// The purpose of this method is to convey per-SNAC server-side rate limits to
// the client. The response consists of two main parts: rate classes and rate
// groups. Rate classes define limits based on specific parameters, while rate
// groups associate these limits with relevant SNAC types.
//
// The current implementation does not enforce server-side rate limiting.
// Instead, the provided values inform the client about the recommended
// client-side rate limits.
//
// AIM clients silently fail when they expect a rate limit rule that does not
// exist in this response. When support for a new food group is added to the
// server, update this function accordingly.
func (s OServiceService) RateParamsQuery(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame) wire.SNACMessage {
	// not contain LastTime and CurrentStatus fields.
	var limits = wire.SNAC_0x01_0x07_OServiceRateParamsReply{
		RateClasses: []wire.RateParamsSNAC{},
		RateGroups: []struct {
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
				}{},
			},
			{
				ID: 2,
				Pairs: []struct {
					FoodGroup uint16
					SubGroup  uint16
				}{},
			},
			{
				ID: 3,
				Pairs: []struct {
					FoodGroup uint16
					SubGroup  uint16
				}{},
			},
			{
				ID: 4,
				Pairs: []struct {
					FoodGroup uint16
					SubGroup  uint16
				}{},
			},
			{
				ID: 5,
				Pairs: []struct {
					FoodGroup uint16
					SubGroup  uint16
				}{},
			},
		},
	}

	for _, class := range instance.RateLimitStates() {
		str := wire.RateParamsSNAC{
			ID:              uint16(class.ID),
			WindowSize:      uint32(class.WindowSize),
			ClearLevel:      uint32(class.ClearLevel),
			AlertLevel:      uint32(class.AlertLevel),
			LimitLevel:      uint32(class.LimitLevel),
			DisconnectLevel: uint32(class.DisconnectLevel),
			CurrentLevel:    uint32(class.CurrentLevel),
			MaxLevel:        uint32(class.MaxLevel),
		}
		if instance.FoodGroupVersions()[wire.OService] > 1 {
			str.V2Params = &struct {
				LastTime      uint32
				DroppingSNACs uint8
			}{
				LastTime: uint32(s.timeNow().Add(-time.Second).Unix()),
			}
		}
		limits.RateClasses = append(limits.RateClasses, str)
	}

	for snacClass := range s.snacRateLimits.All() {
		classID := int(snacClass.RateLimitClass) - 1
		limits.RateGroups[classID].Pairs = append(limits.RateGroups[classID].Pairs,
			struct {
				FoodGroup uint16
				SubGroup  uint16
			}{FoodGroup: snacClass.FoodGroup, SubGroup: snacClass.SubGroup})
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceRateParamsReply,
			RequestID: inFrame.RequestID,
		},
		Body: limits,
	}
}

// UserInfoQuery returns SNAC wire.OServiceUserInfoUpdate containing
// the user's info.
func (s OServiceService) UserInfoQuery(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame) wire.SNACMessage {
	multiInstance := instance.FoodGroupVersions()[wire.OService] >= 4

	userInfo := []wire.TLVUserInfo{sessionUserInfo(instance, multiInstance)}

	if multiInstance {
		for _, cur := range instance.Session().Instances() {
			userInfo = append(userInfo, instanceUserInfo(cur))
		}
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceUserInfoUpdate,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate{
			UserInfo: userInfo,
		},
	}
}

// SetUserInfoFields updates user info fields (e.g., invisible, away) and broadcasts
// presence changes to buddies. It relays an updated user info message back to the
// instance that made the change.
func (s OServiceService) SetUserInfoFields(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x01_0x1E_OServiceSetUserInfoFields) error {
	var statusChanged bool

	if status, hasStatus := inBody.Uint32BE(wire.OServiceUserInfoStatus); hasStatus {
		// if a user status is set to one of the unavailable flags, mark the user
		// unavailable in user info accordingly. some clients set the away message in
		// LocateService.SetInfo and the away status via this method—probably for
		// AIM/ICQ interop—without calling LocateService.SetInfo to clear the away
		// message.
		unavailable := wire.OServiceUserStatusAway |
			wire.OServiceUserStatusBusy |
			wire.OServiceUserStatusDND |
			wire.OServiceUserStatusOut

		if status&unavailable != 0 {
			instance.SetUserInfoFlag(wire.OServiceUserFlagUnavailable)
		} else if instance.UserStatusBitmask()&unavailable != 0 {
			instance.ClearUserInfoFlag(wire.OServiceUserFlagUnavailable)
			instance.SetAwayMessage("")
		}

		instance.SetUserStatusBitmask(status)
		statusChanged = true
	}

	var statusMsgChanged bool
	if b, hasBART := inBody.Bytes(wire.OServiceUserInfoBARTInfo); hasBART {
		var ids []wire.BARTID
		if err := wire.UnmarshalBE(&ids, bytes.NewReader(b)); err != nil {
			return err
		}
		for _, id := range ids {
			if id.Type == wire.BARTTypesStatusStr {
				instance.Session().SetBARTItem(id)
				statusMsgChanged = true
				break
			}
		}
	}
	if dcBytes, hasDC := inBody.Bytes(wire.OServiceUserInfoICQDC); hasDC {
		var dc wire.ICQDCInfo
		if err := wire.UnmarshalBE(&dc, bytes.NewReader(dcBytes)); err != nil {
			return err
		}
		instance.SetICQDCInfo(dc)
	}

	// presence is announced at sign-on, so don't broadcast changes before then
	if (statusChanged || statusMsgChanged) && instance.SignonComplete() {
		if instance.Session().Invisible() {
			if err := s.buddyBroadcaster.BroadcastBuddyDeparted(ctx, instance.IdentScreenName()); err != nil {
				return err
			}
		} else {
			if err := s.buddyBroadcaster.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), instance.Session().TLVUserInfo()); err != nil {
				return err
			}
		}
	}

	if statusMsgChanged {
		sendUserInfoUpdateToAll(ctx, s.messageRelayer, instance)
	} else {
		sendUserInfoUpdate(ctx, s.messageRelayer, instance)
	}

	return nil
}

// IdleNotification sets the user idle time.
// Set session idle time to the value of bodyIn.IdleTime. Return a user arrival
// message to all users who have this user on their buddy list.
func (s OServiceService) IdleNotification(ctx context.Context, instance *state.SessionInstance, inBody wire.SNAC_0x01_0x11_OServiceIdleNotification) error {
	if inBody.IdleTime == 0 {
		instance.UnsetIdle()
	} else {
		instance.SetIdle(time.Duration(inBody.IdleTime) * time.Second)
	}
	return s.buddyBroadcaster.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), instance.Session().TLVUserInfo())
}

// SetPrivacyFlags sets client privacy settings. Currently, there's no action
// to take when these flags are set. This method simply logs the flags set by
// the client.
func (s OServiceService) SetPrivacyFlags(ctx context.Context, inBody wire.SNAC_0x01_0x14_OServiceSetPrivacyFlags) {
	attrs := slog.Group("request",
		slog.String("food_group", wire.FoodGroupName(wire.OService)),
		slog.String("sub_group", wire.SubGroupName(wire.OService, wire.OServiceSetPrivacyFlags)))

	if inBody.MemberFlag() {
		s.logger.LogAttrs(ctx, slog.LevelDebug, "client set member privacy flag, but we're not going to do anything", attrs)
	}
	if inBody.IdleFlag() {
		s.logger.LogAttrs(ctx, slog.LevelDebug, "client set idle privacy flag, but we're not going to do anything", attrs)
	}
}

// ProbeReq responds to client probe requests. Some ICQ clients send probe
// requests to test server connectivity before authenticating. This returns a
// simple ProbeAck to indicate the server is responsive.
func (s OServiceService) ProbeReq(ctx context.Context, inFrame wire.SNACFrame) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceProbeAck,
			RequestID: inFrame.RequestID,
		},
	}
}

// RateParamsSubAdd subscribes to rate parameter changes. AOL's OSCAR spec says
// that notifications will be queued after calling this method. I don't see the
// point of doing that since all clients appear to call RateParamsQuery at
// sign-on for all rate classes.
func (s OServiceService) RateParamsSubAdd(ctx context.Context, instance *state.SessionInstance, inBody wire.SNAC_0x01_0x08_OServiceRateParamsSubAdd) {
	ids := make([]wire.RateLimitClassID, 0, len(inBody.ClassIDs))

	for _, id := range inBody.ClassIDs {
		if id < 1 || id > 5 {
			s.logger.DebugContext(ctx, "snac class ID out of range")
			continue
		}
		ids = append(ids, wire.RateLimitClassID(id))
	}

	if len(ids) == 0 {
		return
	}

	s.logger.DebugContext(ctx, "subscribing to rate limit updates", "classes", ids)
	instance.Session().SubscribeRateLimits(ids)
}

// HostOnline returns SNAC wire.OServiceHostOnline containing the list of food
// groups supported by the particular service.
func (s OServiceService) HostOnline(service uint16) wire.SNACMessage {
	switch service {
	case wire.Admin:
		return wire.SNACMessage{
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
		}
	case wire.Alert:
		return wire.SNACMessage{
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
		}
	case wire.BART:
		return wire.SNACMessage{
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
		}
	case wire.BOS:
		return wire.SNACMessage{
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
		}
	case wire.Chat:
		return wire.SNACMessage{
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
		}
	case wire.ChatNav:
		return wire.SNACMessage{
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
		}
	case wire.ODir:
		return wire.SNACMessage{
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
		}
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceErr,
		},
	}
}

// MonitorRateLimits observes account-wide rate limit changes on a fixed cadence
// and broadcasts each transition to every instance in the session.
//
// Session.ObserveRateChanges is a single-consumer delta — it reports each
// transition once, then overwrites its baseline — so one monitor per account is
// the only correct consumer.
//
// Only classes a client on the account has subscribed to are broadcast. Fanout is
// account-wide: the budget is shared, so a connection that spent nothing cannot
// send either. That does mean an idle Web API tab raises its rate limit banner
// when another tab spends the budget.
//
// Start it once per account from a Session.RunOnce block, with a server-lifetime
// context; it runs until the session closes or that context is cancelled.
func (s OServiceService) MonitorRateLimits(ctx context.Context, session *state.Session) {
	ticker := time.NewTicker(s.rateLimitMonitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done(): // server shutdown
			return
		case <-session.Closed(): // account signed off; a later sign-on starts a fresh monitor
			return
		case <-ticker.C:
			now := s.timeNow()
			classDelta, stateDelta := session.ObserveRateChanges(now)
			if len(classDelta) == 0 && len(stateDelta) == 0 {
				continue
			}
			instances := session.Instances()

			for _, curRate := range classDelta {
				s.logger.DebugContext(ctx, "rate limit class changed", "class", curRate.ID)
				for _, inst := range instances {
					inst.RelayMessageToInstance(buildRateLimitUpdate(1, curRate, inst, now))
				}
			}

			for _, curRate := range stateDelta {
				var code uint16
				switch curRate.CurrentStatus {
				case wire.RateLimitStatusLimited:
					code = 3
				case wire.RateLimitStatusAlert:
					code = 2
				case wire.RateLimitStatusClear:
					code = 4
				case wire.RateLimitStatusDisconnect:
					continue // the connection is torn down anyway
				}
				s.logger.DebugContext(ctx, "rate limit state changed",
					"class", curRate.ID,
					"state", curRate.CurrentStatus)
				for _, inst := range instances {
					inst.RelayMessageToInstance(buildRateLimitUpdate(code, curRate, inst, now))
				}
			}
		}
	}
}

// buildRateLimitUpdate constructs a SNAC message notifying the client of a rate limit
// threshold update or a change in rate limiting status for a specific class.
//
// The message format varies depending on the client's supported protocol version.
// If OService version 2 or higher is supported, additional metadata such as
// time since last status change and whether SNACs are currently being dropped
// will be included.
func buildRateLimitUpdate(code uint16, curRate state.RateClassState, instance *state.SessionInstance, now time.Time) wire.SNACMessage {
	var droppingSNACs uint8
	if curRate.CurrentStatus == wire.RateLimitStatusLimited {
		droppingSNACs = 1
	}

	rate := wire.RateParamsSNAC{
		ID:              uint16(curRate.ID),
		WindowSize:      uint32(curRate.WindowSize),
		ClearLevel:      uint32(curRate.ClearLevel),
		AlertLevel:      uint32(curRate.AlertLevel),
		LimitLevel:      uint32(curRate.LimitLevel),
		DisconnectLevel: uint32(curRate.DisconnectLevel),
		CurrentLevel:    uint32(curRate.CurrentLevel),
		MaxLevel:        uint32(curRate.MaxLevel),
	}

	if instance.FoodGroupVersions()[wire.OService] > 1 {
		rate.V2Params = &struct {
			LastTime      uint32
			DroppingSNACs uint8
		}{
			LastTime:      uint32(max(0, now.Unix()-curRate.LastTime.Unix())),
			DroppingSNACs: droppingSNACs,
		}
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceRateParamChange,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x01_0x0A_OServiceRateParamsChange{
			Code: code,
			Rate: rate,
		},
	}
}

// ServiceRequest handles service discovery, providing a host name and metadata
// for connecting to the food group service specified in inFrame.
func (s OServiceService) ServiceRequest(ctx context.Context, service uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x01_0x04_OServiceServiceRequest, listenerGroup config.ListenerGroup) (wire.SNACMessage, error) {
	if service != wire.BOS {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceErr,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNACError{
				Code: wire.ErrorCodeNotSupportedByHost,
			},
		}, nil
	}

	fnIssueCookie := func(val any) ([]byte, error) {
		buf := &bytes.Buffer{}
		if err := wire.MarshalBE(val, buf); err != nil {
			return nil, err
		}
		return s.cookieIssuer.Issue(buf.Bytes(), state.DefaultCookieTTL)
	}

	cookie, err := func() ([]byte, error) {
		switch inBody.FoodGroup {
		case wire.Admin, wire.Alert, wire.BART, wire.ChatNav, wire.ODir:
			return fnIssueCookie(state.ServerCookie{
				Service:    inBody.FoodGroup,
				ScreenName: instance.DisplayScreenName(),
				SessionNum: instance.Num(),
			})
		case wire.Chat:
			roomMeta, ok := inBody.Bytes(0x01)
			if !ok {
				return nil, errors.New("missing room info")
			}

			roomSNAC := wire.SNAC_0x01_0x04_TLVRoomInfo{}
			if err := wire.UnmarshalBE(&roomSNAC, bytes.NewBuffer(roomMeta)); err != nil {
				return nil, err
			}

			room, err := s.chatRoomManager.ChatRoomByCookie(ctx, roomSNAC.Cookie)
			if err != nil {
				return nil, fmt.Errorf("unable to retrieve room info: %w", err)
			}

			return fnIssueCookie(state.ServerCookie{
				Service:    wire.Chat,
				ChatCookie: room.Cookie(),
				ScreenName: instance.DisplayScreenName(),
				SessionNum: instance.Num(),
			})
		case wire.OService:
			// Linked Account signon request
			_, ok := inBody.Bytes(0x0028)
			if !ok {
				return nil, errors.New("unknown OService request")
			}
			snBytes, ok := inBody.Bytes(0x01)
			if !ok {
				return nil, errors.New("new session request missing linked screenname TLV 0x01")
			}
			linkedScreenName := state.NewIdentScreenName(string(snBytes))
			s.logger.Debug("Linked Account signon request", "primary", instance.IdentScreenName(), "linked", linkedScreenName.String())

			items, err := s.feedbagManager.Feedbag(ctx, instance.IdentScreenName())
			if err != nil {
				return nil, fmt.Errorf("unable to check linked account: %w", err)
			}
			if !state.NewFeedbagList(items, nil).HasLinkedScreenName(linkedScreenName.String()) {
				return nil, errors.New("linked account session requested but accounts are not linked")
			}
			return fnIssueCookie(state.ServerCookie{
				Service:       wire.BOS,
				ScreenName:    state.DisplayScreenName(snBytes),
				MultiConnFlag: uint8(instance.MultiConnFlag()),
			})
		default:
			return nil, nil
		}
	}()

	if err != nil {
		return wire.SNACMessage{}, err
	}

	if cookie == nil {
		s.logger.InfoContext(ctx, "client service request for unsupported service", "food_group", wire.FoodGroupName(inBody.FoodGroup))
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceErr,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNACError{
				Code: wire.ErrorCodeServiceUnavailable,
			},
		}, nil
	}

	host := listenerGroup.BOSAdvertisedHostPlain
	stateCode := wire.OServiceServiceResponseSSLStateNotUsed

	if inBody.HasTag(wire.OserviceTLVTagsSSLUseSSL) {
		if listenerGroup.HasSSL() {
			host = listenerGroup.BOSAdvertisedHostSSL
			stateCode = wire.OServiceServiceResponseSSLStateResume
			if inBody.FoodGroup == wire.Admin || inBody.FoodGroup == wire.BART {
				// Per Pidgin, AOL's Admin and BART servers advertised SSL but
				// did not support it, so clients connect to them in plaintext
				// despite the SSL state, so claim SSL while advertising the
				// plaintext host.
				host = listenerGroup.BOSAdvertisedHostPlain
			}
		} else {
			// redirect to the plaintext host and let the client decide whether
			// to downgrade or give up
			s.logger.DebugContext(ctx, "service request for SSL but the listener doesn't support SSL")
		}
	}

	tlvs := wire.TLVList{
		wire.NewTLVBE(wire.OServiceTLVTagsGroupID, inBody.FoodGroup),
		wire.NewTLVBE(wire.OServiceTLVTagsReconnectHere, host),
		wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, cookie),
		wire.NewTLVBE(wire.OServiceTLVTagsSSLState, stateCode),
	}
	// a linked account signs on with this response, not a login response
	if bits := s.cfg.DisabledAIMFeatureBits(); inBody.FoodGroup == wire.OService && bits != 0 {
		tlvs.Append(wire.NewTLVBE(wire.OServiceTLVTagsClientUIBits, bits))
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceServiceResponse,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x01_0x05_OServiceServiceResponse{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: tlvs,
			},
		},
	}, nil
}

// ClientOnline runs when the current user is ready to join.
// If BOS:
//   - Announce current user's arrival to users who have the current user on their buddy list.
//     ICQBasic (i.e. ICQ 5) clients that have not yet activated their feedbag get the initial
//     broadcast from FeedbagService.Use instead.
//
// If Chat:
//   - Send current user the chat room metadata
//   - Announce current user's arrival to other chat room participants
//   - Send current user the chat room participant list
func (s OServiceService) ClientOnline(ctx context.Context, service uint16, inBody wire.SNAC_0x01_0x02_OServiceClientOnline, instance *state.SessionInstance) error {
	instance.SetSignonComplete()

	switch service {
	case wire.BOS:
		if !isICQBasic(instance) || instance.FeedbagActive() {
			if err := s.buddyBroadcaster.BroadcastVisibility(ctx, instance, nil, false); err != nil {
				return fmt.Errorf("unable to send buddy arrival notification: %w", err)
			}
		}

		msg := wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Stats,
				SubGroup:  wire.StatsSetMinReportInterval,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x0B_0x02_StatsSetMinReportInterval{
				MinReportInterval: 1,
			},
		}
		s.messageRelayer.RelayToScreenName(ctx, instance.IdentScreenName(), msg)

		// set stored profile
		if instance.KerberosAuth() {
			// normally, the SupportHostSig TLV indicates that the profile should
			// be stored server-side. however, some AIM 6 clients expect server-side
			// profiles but do not send this TLV. in order to cover all bases, just
			// save the profile for all kerberos-based clients.
			profile, err := s.profileManager.Profile(ctx, instance.IdentScreenName())
			if err != nil {
				return fmt.Errorf("unable to reload profile: %w", err)
			}

			if !profile.IsZero() {
				instance.SetProfile(profile)
				// notify client that the server-side profile is ready for retrieval
				sendUserInfoUpdate(ctx, s.messageRelayer, instance)
			}
		}

		if instance.UIN() == 0 && instance.OfflineMsgCount() > 0 {
			if err := s.sendOfflineMessageNotification(ctx, instance); err != nil {
				return fmt.Errorf("send offline message notification: %w", err)
			}
		}

		if !s.cfg.DisableMultiLoginNotif && instance.Session().InstanceCount() > 1 {
			if err := s.sendMultipleInstanceNotification(ctx, instance); err != nil {
				return fmt.Errorf("send multiple instance notification: %w", err)
			}
		}

		return nil
	case wire.Chat:
		room, err := s.chatRoomManager.ChatRoomByCookie(ctx, instance.ChatRoomCookie())
		if err != nil {
			return fmt.Errorf("error getting chat room: %w", err)
		}

		// Do not change the order of the following 3 methods. macOS client v4.0.9
		// requires this exact sequence, otherwise the chat session prematurely
		// closes seconds after users join a chat room.
		setOnlineChatUsers(ctx, instance, s.chatMessageRelayer)
		sendChatRoomInfoUpdate(ctx, instance, s.chatMessageRelayer, room)
		alertUserJoined(ctx, instance, s.chatMessageRelayer)
		return nil
	default:
		s.logger.DebugContext(ctx, "client is online", "group_versions", inBody.GroupVersions)
		return nil
	}
}

// isICQBasic reports whether the client is ICQBasic (ICQ 5), which is the only
// official client that calls FeedbagUse -after- ClientOnline. ClientOnline is
// the method that reports presence to users. If FeedbagUse has not yet been
// called, ClientOnline operates on the default privacy settings. That means
// blocked users could get a presence notification without any mitigations in
// place.
//
// To mitigate what is arguably a bug in ICQ 5, ClientOnline refrains from
// sending presence if the client ID is "ICQBasic". Presence is finally sent
// on a subsequent call to FeedbagUse.
func isICQBasic(instance *state.SessionInstance) bool {
	return instance.ClientID() == "ICQBasic"
}

// is it AIM? Determined by client identification at login.
func isAIM(instance *state.SessionInstance) bool {
	return strings.HasPrefix(instance.ClientID(), "AOL Instant Messenger")
}

// sendOfflineMessageNotification sends an IM notifying the user of their
// offline message count and resets the count to zero.
func (s OServiceService) sendOfflineMessageNotification(ctx context.Context, instance *state.SessionInstance) error {
	if err := s.offlineMessageManager.SetOfflineMsgCount(ctx, instance.IdentScreenName(), 0); err != nil {
		return fmt.Errorf("deleting offline messages: %w", err)
	}

	msg := fmt.Sprintf("You just received %d IM(s) while you were offline. If you do "+
		"not wish to receive offline messages, please go to "+
		"<a href=\"https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1&pp=ygUJcmljayByb2xsoAcB\">IM Settings</a>.", instance.OfflineMsgCount())

	message, err := systemMessage(s.systemMsgScreenName(), msg)
	if err != nil {
		return err
	}

	s.messageRelayer.RelayToScreenName(ctx, instance.IdentScreenName(), message)

	instance.Session().SetOfflineMsgCount(0)

	return nil
}

// sendMultipleInstanceNotification sends an IM notifying the user that their
// account is signed in to multiple locations.
func (s OServiceService) sendMultipleInstanceNotification(ctx context.Context, instance *state.SessionInstance) error {
	msg := fmt.Sprintf("Your screen name (%s) is now signed into Open OSCAR Server in %d locations. Click "+
		"<a href=\"https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1&pp=ygUJcmljayByb2xsoAcB\">here</a> "+
		"for more information.", instance.DisplayScreenName(), instance.Session().InstanceCount())

	message, err := systemMessage(s.systemMsgScreenName(), msg)
	if err != nil {
		return err
	}

	s.messageRelayer.RelayToOtherInstances(ctx, instance, message)

	return nil
}

// systemMsgScreenName returns the screen name that system messages are sent
// from.
func (s OServiceService) systemMsgScreenName() string {
	if s.cfg.SystemMsgScreenName != "" {
		return s.cfg.SystemMsgScreenName
	}
	return defaultSystemMsgScreenName
}

func systemMessage(screenName string, msg string) (wire.SNACMessage, error) {
	frags, err := wire.ICBMFragmentListASCII(msg)
	if err != nil {
		return wire.SNACMessage{}, fmt.Errorf("creating ICBM fragments: %w", err)
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMChannelMsgToClient,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
			ChannelID: wire.ICBMChannelIM,
			TLVUserInfo: wire.TLVUserInfo{
				ScreenName: screenName,
			},
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: []wire.TLV{
					wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags),
				},
			},
		},
	}, nil
}

// sessionUserInfo builds the account-level user info block sent to instance.
// multiInstance reports whether the client understands the AIM 6+ fields that
// describe a multi-instance session.
func sessionUserInfo(instance *state.SessionInstance, multiInstance bool) wire.TLVUserInfo {
	sess := instance.Session()
	instances := sess.Instances()

	info := wire.TLVUserInfo{
		ScreenName:   sess.DisplayScreenName().String(),
		WarningLevel: sess.Warning(),
	}

	if multiInstance {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoMySubscriptions, uint32(0)))
		appendExternalIP(&info.TLVList, instance)
		if len(instances) > 0 {
			// the oldest instance is the primary one
			info.Append(wire.NewTLVBE(wire.OServiceUserInfoPrimaryInstance, []byte{instances[0].Num()}))
		}
	}

	// capabilities are the union of the capabilities of every instance
	if caps := sess.Caps(); len(caps) > 0 {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoOscarCaps, caps))
	}

	if bartIDs := sess.BARTItems(); len(bartIDs) > 0 {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, bartIDs))
	}

	var sigTime uint32
	if updated := instance.Profile().UpdateTime; !updated.IsZero() {
		sigTime = uint32(updated.Unix())
	}
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoSigTime, sigTime))

	// user flags are the same for every instance, except for the away and
	// wireless flags, which are only set when every instance is away or mobile
	userFlags := instance.UserInfoBitmask()
	if sess.Away() {
		userFlags |= wire.OServiceUserFlagUnavailable
	} else {
		userFlags &^= wire.OServiceUserFlagUnavailable
	}
	if sess.Wireless() {
		userFlags |= wire.OServiceUserFlagWireless
	} else {
		userFlags &^= wire.OServiceUserFlagWireless
	}
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoUserFlags, userFlags))

	info.Append(wire.NewTLVBE(wire.OServiceUserInfoStatus, instance.UserStatusBitmask()))

	// idle time of the instance that went idle most recently, set only when
	// every instance is idle
	if sess.Idle() {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoIdleTime, uint16(time.Since(sess.IdleTime()).Minutes())))
	}

	// ICQ direct-connect info. The TLV is required for buddy arrival events to
	// work in ICQ, even if the values are set to default.
	if userFlags&wire.OServiceUserFlagICQ == wire.OServiceUserFlagICQ {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoICQDC, instance.ICQDCInfo()))
	}

	info.Append(wire.NewTLVBE(wire.OServiceUserInfoSignonTOD, uint32(sess.SignonTime().Unix())))
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoOnlineTime, uint32(time.Since(sess.SignonTime()).Seconds())))
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoMemberSince, uint32(sess.MemberSince().Unix())))

	return info
}

// instanceUserInfo builds the user info block that describes a single
// connection within the session.
func instanceUserInfo(instance *state.SessionInstance) wire.TLVUserInfo {
	sess := instance.Session()

	info := wire.TLVUserInfo{
		ScreenName:   instance.DisplayScreenName().String(),
		WarningLevel: instance.Warning(),
	}

	info.Append(wire.NewTLVBE(wire.OServiceUserInfoMySubscriptions, uint32(0)))
	appendExternalIP(&info.TLVList, instance)
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoMyInstanceNum, []byte{instance.Num()}))

	if caps := instance.Caps(); len(caps) > 0 {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoOscarCaps, caps))
	}

	// BART items such as buddy icons and the status message are shared by
	// every instance
	if bartIDs := sess.BARTItems(); len(bartIDs) > 0 {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoBARTInfo, bartIDs))
	}

	userFlags := instance.UserInfoBitmask()
	if instance.Away() {
		userFlags |= wire.OServiceUserFlagUnavailable
	}
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoUserFlags, userFlags))
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoStatus, instance.UserStatusBitmask()))

	if instance.Idle() {
		info.Append(wire.NewTLVBE(wire.OServiceUserInfoIdleTime, uint16(time.Since(instance.IdleTime()).Minutes())))
	}

	info.Append(wire.NewTLVBE(wire.OServiceUserInfoSignonTOD, uint32(instance.SignonTime().Unix())))
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoOnlineTime, uint32(time.Since(instance.SignonTime()).Seconds())))
	info.Append(wire.NewTLVBE(wire.OServiceUserInfoMemberSince, uint32(sess.MemberSince().Unix())))

	return info
}

// appendExternalIP appends the instance's IP address in both binary and string
// form. Nothing is appended for a connection with no IPv4 address.
func appendExternalIP(tlvs *wire.TLVList, instance *state.SessionInstance) {
	addrPort := instance.RemoteAddr()
	if addrPort == nil {
		return
	}
	addr := addrPort.Addr().Unmap()
	if !addr.Is4() {
		return
	}
	ip := addr.As4()
	tlvs.Append(wire.NewTLVBE(wire.OServiceUserInfoExternalIP, ip[:]))
	tlvs.Append(wire.NewTLVBE(wire.OServiceUserInfoExternalIPStr, addr.String()))
}

func sendUserInfoUpdateToAll(ctx context.Context, relayer MessageRelayer, instance *state.SessionInstance) {
	for _, inst := range instance.Session().Instances() {
		sendUserInfoUpdate(ctx, relayer, inst)
	}
}

func sendUserInfoUpdate(ctx context.Context, relayer MessageRelayer, instance *state.SessionInstance) {
	relayer.RelayToSelf(ctx, instance, wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceUserInfoUpdate,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate{
			UserInfo: []wire.TLVUserInfo{sessionUserInfo(instance, false)},
		},
	})
}
