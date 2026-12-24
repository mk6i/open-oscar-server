package foodgroup

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"log/slog"

	"golang.org/x/image/bmp"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// errImageTooBig reports an image that re-encodes to more bytes than its
// limit.
var errImageTooBig = errors.New("image too big")

// maxBuddyListPictureWidth is the width in pixels of the box at the top of the
// AIM 5.9 Buddy List window.
const maxBuddyListPictureWidth = 120

// maxBuddyListPictureBytes leaves room in a FLAP frame for the rest of the
// download reply.
const maxBuddyListPictureBytes = 65000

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

	data, code := s.sanitizeBARTUpload(ctx, bartID, inBody.Data)
	if code != wire.BARTReplyCodesSuccess {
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

	// The re-encoded image is stored under the hash of the uploaded bytes,
	// since that's the hash clients advertise and download by.
	if err := s.bartItemManager.InsertBARTItem(ctx, hash, data, inBody.Type); err != nil {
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

// sanitizeBARTUpload checks an uploaded BART item against the limits for its
// type and returns the image re-encoded in its own format, which drops
// metadata, comments, and anything after the image. The pixel limit is checked
// against the header before the image is decoded. The reply code is:
//   - BARTReplyCodesBanned for a type other than a buddy icon
//   - BARTReplyCodesTooBig for an image over its byte or pixel limit, before
//     or after re-encoding
//   - BARTReplyCodesInvalid for data that doesn't decode as a JPEG, GIF, BMP,
//     or PNG image
//   - BARTReplyCodesSuccess otherwise
func (s BARTService) sanitizeBARTUpload(ctx context.Context, bartID wire.BARTID, data []byte) ([]byte, uint8) {
	reject := func(code uint8, reason string, attrs ...any) ([]byte, uint8) {
		attrs = append([]any{"type", bartID.Type, "code", code, "data_len", len(data)}, attrs...)
		s.logger.InfoContext(ctx, "rejected BART upload: "+reason, attrs...)
		return nil, code
	}

	if !bartID.IsBuddyIcon() {
		return reject(wire.BARTReplyCodesBanned, "not a buddy icon type")
	}
	limits := wire.BuddyIconLimitFor(bartID.Type)
	if len(data) > limits.MaxBytes {
		return reject(wire.BARTReplyCodesTooBig, "over the byte limit", "max_bytes", limits.MaxBytes)
	}

	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return reject(wire.BARTReplyCodesInvalid, "not an image", "err", err.Error())
	}
	switch format {
	case "jpeg", "gif", "bmp", "png":
	default:
		return reject(wire.BARTReplyCodesInvalid, "unsupported image format", "format", format)
	}

	if cfg.Width > limits.MaxDim || cfg.Height > limits.MaxDim {
		return reject(wire.BARTReplyCodesTooBig, "over the pixel limit",
			"width", cfg.Width, "height", cfg.Height, "max_dim", limits.MaxDim)
	}

	out, err := reencodeImage(format, data, limits.MaxBytes)
	if err != nil {
		code := wire.BARTReplyCodesInvalid
		if errors.Is(err, errImageTooBig) {
			code = wire.BARTReplyCodesTooBig
		}
		return reject(code, "image doesn't re-encode",
			"format", format, "width", cfg.Width, "height", cfg.Height, "err", err.Error())
	}
	return out, wire.BARTReplyCodesSuccess
}

// reencodeImage decodes data as an image of the given format and encodes it
// again in that format. Every GIF frame is kept, along with its delay and
// disposal and the loop count. A JPEG is re-encoded as JFIF at the highest
// quality from 90 down to 20, in steps of 10, whose output is no larger than
// data and maxBytes, or else at 20. If data has no JFIF segment, the output may
// exceed data by the segment's 18 bytes. It returns errImageTooBig if the
// result is over maxBytes.
func reencodeImage(format string, data []byte, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	switch format {
	case "gif":
		g, err := gif.DecodeAll(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		if err := gif.EncodeAll(&buf, g); err != nil {
			return nil, err
		}
	case "png":
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&buf, img); err != nil {
			return nil, err
		}
	case "bmp":
		img, err := bmp.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		if err := bmp.Encode(&buf, img); err != nil {
			return nil, err
		}
	case "jpeg":
		img, err := jpeg.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		// The output may grow by the JFIF APP0 segment encodeJFIF adds, 18
		// bytes, when data has none, without counting as a larger image.
		target := len(data)
		if !bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF, 0xE0}) {
			target += 18
		}
		target = min(target, maxBytes)
		for _, quality := range []int{90, 80, 70, 60, 50, 40, 30, 20} {
			if err := encodeJFIF(&buf, img, quality); err != nil {
				return nil, err
			}
			if buf.Len() <= target {
				return buf.Bytes(), nil
			}
		}
	default:
		return nil, fmt.Errorf("unsupported image format %q", format)
	}
	if buf.Len() > maxBytes {
		return nil, fmt.Errorf("%w: re-encoded to %d bytes", errImageTooBig, buf.Len())
	}
	return buf.Bytes(), nil
}

// encodeJFIF replaces buf's contents with img encoded as a JPEG at the given
// quality, with a JFIF APP0 segment after the SOI marker. image/jpeg writes no
// APP0 segment, and some clients recognize a JPEG only by its JFIF identifier.
func encodeJFIF(buf *bytes.Buffer, img image.Image, quality int) error {
	buf.Reset()
	if err := jpeg.Encode(buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return err
	}
	// A JFIF APP0 segment: version 1.01, 1:1 pixel aspect ratio, no
	// thumbnail.
	app0 := []byte{
		0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
		0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
	}
	// Grow buf by the segment's length, shift everything after SOI to make
	// room, then write the segment there.
	buf.Write(app0)
	b := buf.Bytes()
	copy(b[2+len(app0):], b[2:len(b)-len(app0)])
	copy(b[2:], app0)
	return nil
}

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

// StoreBuddyListPicture stores picture as the BART asset that AIM 5.9 shows at
// the top of the Buddy List window and returns its hash. The picture must be a
// GIF within the width and byte limits.
func StoreBuddyListPicture(ctx context.Context, picture []byte, bartItemManager BARTItemManager) ([]byte, error) {
	if len(picture) > maxBuddyListPictureBytes {
		return nil, fmt.Errorf("picture is %d bytes, the limit is %d", len(picture), maxBuddyListPictureBytes)
	}
	g, err := gif.DecodeAll(bytes.NewReader(picture))
	if err != nil {
		return nil, fmt.Errorf("picture is not a valid GIF: %w", err)
	}
	if g.Config.Width > maxBuddyListPictureWidth {
		return nil, fmt.Errorf("picture is %d pixels wide, the limit is %d", g.Config.Width, maxBuddyListPictureWidth)
	}

	hash := md5.Sum(picture)
	stored, err := bartItemManager.BARTItem(ctx, hash[:])
	if err != nil {
		return nil, fmt.Errorf("BARTItem: %w", err)
	}
	if bytes.Equal(stored, picture) {
		return hash[:], nil
	}
	// The store may hold a re-encoded copy under this hash, from a buddy icon
	// upload of the same file.
	if err := bartItemManager.DeleteBARTItem(ctx, hash[:]); err != nil && !errors.Is(err, state.ErrBARTItemNotFound) {
		return nil, fmt.Errorf("DeleteBARTItem: %w", err)
	}
	if err := bartItemManager.InsertBARTItem(ctx, hash[:], picture, wire.BARTTypesBuddylistImage); err != nil {
		return nil, fmt.Errorf("InsertBARTItem: %w", err)
	}
	return hash[:], nil
}
