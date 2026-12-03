package foodgroup

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"log/slog"

	_ "golang.org/x/image/bmp"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// blankGIFBARTID returns the BART item that advertises the blank GIF as a
// buddy icon of the given type.
func blankGIFBARTID(bartType uint16) wire.BARTID {
	return wire.BARTID{
		Type: bartType,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  wire.BlankGIFHash(),
		},
	}
}

// isBlankIconHash reports whether info's hash is served as the blank GIF: the
// clear-icon hash or the blank GIF's own hash.
func isBlankIconHash(info wire.BARTInfo) bool {
	return info.HasClearIconHash() || bytes.Equal(info.Hash, wire.BlankGIFHash())
}

func NewBARTService(
	logger *slog.Logger,
	bartItemManager BARTItemManager,
	messageRelayer MessageRelayer,
	relationshipFetcher RelationshipFetcher,
	sessionRetriever SessionRetriever,
) BARTService {
	return BARTService{
		bartItemManager:        bartItemManager,
		buddyUpdateBroadcaster: newBuddyNotifier(bartItemManager, relationshipFetcher, messageRelayer, sessionRetriever),
		messageRelayer:         messageRelayer,
		logger:                 logger,
	}
}

type BARTService struct {
	bartItemManager        BARTItemManager
	buddyUpdateBroadcaster buddyBroadcaster
	messageRelayer         MessageRelayer
	logger                 *slog.Logger
}

func (s BARTService) UpsertItem(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x10_0x02_BARTUploadQuery) (wire.SNACMessage, error) {
	h := md5.New()
	if _, err := h.Write(inBody.Data); err != nil {
		return wire.SNACMessage{}, err
	}
	hash := h.Sum(nil)

	bartID := wire.BARTID{
		Type: inBody.Type,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
			Hash:  hash,
		},
	}

	if code := validateBARTUpload(bartID, inBody.Data); code != wire.BARTReplyCodesSuccess {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.BART,
				SubGroup:  wire.BARTUploadReply,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNAC_0x10_0x03_BARTUploadReply{
				Code: code,
				ID:   bartID,
			},
		}, nil
	}

	if err := s.bartItemManager.InsertBARTItem(ctx, hash, inBody.Data, inBody.Type); err != nil {
		if !errors.Is(err, state.ErrBARTItemExists) {
			return wire.SNACMessage{}, fmt.Errorf("failed to insert BART item: %w", err)
		}
	}

	s.logger.DebugContext(ctx, "successfully uploaded BART item", "hash", fmt.Sprintf("%x", hash))

	if err := s.updateBuddyIcon(ctx, instance, bartID); err != nil {
		return wire.SNACMessage{}, err
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.BART,
			SubGroup:  wire.BARTUploadReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x10_0x03_BARTUploadReply{
			Code: wire.BARTReplyCodesSuccess,
			ID:   bartID,
		},
	}, nil
}

// validateBARTUpload checks an uploaded BART item against the limits for its
// type and returns the BART upload reply code: BARTReplyCodesBanned for a type
// other than a buddy icon, BARTReplyCodesTooBig for an image over its byte or
// pixel limit, BARTReplyCodesInvalid for data that isn't a JPEG, GIF, BMP, or
// PNG image, and BARTReplyCodesSuccess otherwise.
func validateBARTUpload(bartID wire.BARTID, data []byte) uint8 {
	if !bartID.IsBuddyIcon() {
		return wire.BARTReplyCodesBanned
	}
	limits := bartID.BuddyIconLimit()
	if len(data) > limits.MaxBytes {
		return wire.BARTReplyCodesTooBig
	}

	// DecodeConfig reads only the image header.
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return wire.BARTReplyCodesInvalid
	}
	switch format {
	case "jpeg", "gif", "bmp", "png":
	default:
		return wire.BARTReplyCodesInvalid
	}

	if cfg.Width > limits.MaxDim || cfg.Height > limits.MaxDim {
		return wire.BARTReplyCodesTooBig
	}
	return wire.BARTReplyCodesSuccess
}

func (s BARTService) updateBuddyIcon(ctx context.Context, instance *state.SessionInstance, newID wire.BARTID) error {
	curID, hasIcon := instance.Session().BARTItem(newID.Type)

	if hasIcon && bytes.Equal(curID.Hash, newID.Hash) {
		// client set icon metadata in prior FeedbagService call before upload
		if err := setBARTItemState(ctx, instance, newID, s.buddyUpdateBroadcaster, s.messageRelayer); err != nil {
			return err
		}
	} else {
		// client uploads buddy icon now and sets icon metadata in subsequent
		// call to FeedbagService
		s.messageRelayer.RelayToSelf(ctx, instance, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceBartReply,
			},
			Body: wire.SNAC_0x01_0x21_OServiceBARTReply{
				BARTID: newID,
			},
		})
	}

	return nil
}

// RetrieveItem fetches a BART item from the data store. The item is selected
// based on inBody.Hash. It's unclear what effect inBody.Flags is supposed to
// have on the request.
func (s BARTService) RetrieveItem(ctx context.Context, inFrame wire.SNACFrame, inBody wire.SNAC_0x10_0x04_BARTDownloadQuery) (wire.SNACMessage, error) {
	var item []byte
	if inBody.IsBuddyIcon() && isBlankIconHash(inBody.BARTInfo) {
		item = wire.BlankGIF()
	} else {
		var err error
		if item, err = s.bartItemManager.BARTItem(ctx, inBody.Hash); err != nil {
			return wire.SNACMessage{}, err
		}
	}

	// todo... how to reply if requested item doesn't exist
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.BART,
			SubGroup:  wire.BARTDownloadReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x10_0x05_BARTDownloadReply{
			ScreenName: inBody.ScreenName,
			BARTID:     inBody.BARTID,
			Data:       item,
		},
	}, nil
}

// RetrieveItemV2 implements the SNAC handler for SNAC(0x10,0x06) BARTDownload2Query.
func (s BARTService) RetrieveItemV2(ctx context.Context, inFrame wire.SNACFrame, inBody wire.SNAC_0x10_0x06_BARTDownload2Query) ([]wire.SNACMessage, error) {
	var result []wire.SNACMessage

	for _, id := range inBody.IDs {
		var item []byte

		if id.IsBuddyIcon() && isBlankIconHash(id.BARTInfo) {
			item = wire.BlankGIF()
		} else {
			var err error
			if item, err = s.bartItemManager.BARTItem(ctx, id.Hash); err != nil {
				return nil, err
			}
		}

		result = append(result, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.BART,
				SubGroup:  wire.BARTDownload2Reply,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNAC_0x10_0x07_BARTDownload2Reply{
				ScreenName: inBody.ScreenName,
				ReplyID: wire.BartQueryReplyID{
					QueryID: id,
					Code:    0x00, // found
					ReplyID: wire.BARTID{
						Type:     id.Type,
						BARTInfo: id.BARTInfo,
					},
				},
				Data: item,
			},
		})
	}

	return result, nil
}

// setBARTItemState stores bid as the session's BART item of its type, then
// sends the updated user info to the user's instances and to their buddies.
func setBARTItemState(ctx context.Context, instance *state.SessionInstance, bid wire.BARTID, buddyBroadcaster buddyBroadcaster, messageRelayer MessageRelayer) error {
	instance.Session().SetBARTItem(bid)
	return announceUserInfo(ctx, instance, buddyBroadcaster, messageRelayer)
}

// announceUserInfo sends the session's current user info to the user's
// instances and to their buddies.
func announceUserInfo(ctx context.Context, instance *state.SessionInstance, buddyBroadcaster buddyBroadcaster, messageRelayer MessageRelayer) error {
	sendUserInfoUpdateToAll(ctx, messageRelayer, instance)

	if err := buddyBroadcaster.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), instance.Session().TLVUserInfo()); err != nil {
		return fmt.Errorf("BroadcastBuddyArrived: %w", err)
	}
	return nil
}
