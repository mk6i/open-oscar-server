package webapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// blankIconGIF stands in for the blank placeholder the real BART service returns
// for the clear-icon hash; distinct from iconGIF so tests can tell them apart.
var blankIconGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0xff}

// newExpressionsHandler builds a handler whose target user has the given BART
// items, or no icon when ids is nil. Its BART mock mirrors the real service: the
// clear-icon hash resolves to the blank placeholder, any other hash to iconGIF.
func newExpressionsHandler(t *testing.T, ids []wire.BARTID) *ExpressionsHandler {
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).Return(ids, nil).Maybe()

	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything,
		mock.MatchedBy(func(q wire.SNAC_0x10_0x04_BARTDownloadQuery) bool { return q.HasClearIconHash() })).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: blankIconGIF}}, nil).Maybe()
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: iconGIF}}, nil).Maybe()

	return NewExpressionsHandler(BuddyIconSource{
		IconRetriever: iconRetriever,
		BARTService:   bartService,
		Logger:        slog.Default(),
	}, nil, nil, slog.Default())
}

func TestExpressionsHandler_Get_ServesIconBytes(t *testing.T) {
	h := newExpressionsHandler(t, regularIcon([]byte{0xde, 0xad}))

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon&bartId=dead", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, iconGIF, w.Body.Bytes())
	assert.Equal(t, "image/gif", w.Header().Get("Content-Type"))
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "default-src 'none'; sandbox", w.Header().Get("Content-Security-Policy"))
	// The URL pins the icon hash, so it always resolves to the same image.
	assert.Equal(t, "public, max-age=31536000, immutable", w.Header().Get("Cache-Control"))
}

func TestExpressionsHandler_Get_NonImageNotServed(t *testing.T) {
	// A stored BART item that doesn't sniff as an image isn't served, so a
	// browser never renders one as a page.
	cases := []struct {
		name string
		data []byte
	}{
		{name: "HTML", data: []byte("<html><script>alert(1)</script></html>")},
		{name: "XML", data: []byte(`<?xml version="1.0"?><x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>`)},
		{name: "plain text", data: []byte("not an image")},
		{name: "binary", data: []byte{0x13, 0x37, 0x13, 0x37}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iconRetriever := newMockBuddyIconRetriever(t)
			bartService := newMockBARTService(t)
			bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything, mock.Anything).
				Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: tc.data}}, nil).Once()

			h := NewExpressionsHandler(BuddyIconSource{
				IconRetriever: iconRetriever,
				BARTService:   bartService,
				Logger:        slog.Default(),
			}, nil, nil, slog.Default())

			r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon&bartId=aa", nil)
			w := httptest.NewRecorder()
			h.Get(w, r)

			assert.Equal(t, http.StatusNotFound, w.Code)
			assert.NotContains(t, w.Body.String(), string(tc.data))
			assert.Empty(t, w.Header().Get("Cache-Control"))
		})
	}
}

func TestExpressionsHandler_Get_IconWithoutHashIsNotCached(t *testing.T) {
	// Without a hash the URL keeps resolving to whatever the current icon is, so
	// caching it would pin a stale image.
	h := newExpressionsHandler(t, regularIcon([]byte{0xde, 0xad}))

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
}

func TestExpressionsHandler_Get_MissingIconServesPlaceholder(t *testing.T) {
	// A user with no icon still serves the blank placeholder for the hash-less
	// URL, so the client's <img> renders something and a cleared icon stops
	// showing the previous one rather than 404ing.
	h := newExpressionsHandler(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, blankIconGIF, w.Body.Bytes())
	assert.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
}

func TestExpressionsHandler_Get_BartIdServesRequestedHash(t *testing.T) {
	// Even though the user's *current* icon is hash B, a URL pinned to hash A must
	// serve A's bytes and cache immutably — otherwise a cached URL could later
	// resolve to a different image.
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).
		Return(regularIcon([]byte{0xbb}), nil).Maybe()

	bytesA := []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0xa1}
	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything,
		mock.MatchedBy(func(q wire.SNAC_0x10_0x04_BARTDownloadQuery) bool {
			return bytes.Equal(q.Hash, []byte{0xaa})
		})).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: bytesA}}, nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{
		IconRetriever: iconRetriever,
		BARTService:   bartService,
		Logger:        slog.Default(),
	}, nil, nil, slog.Default())

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon&bartId=aa", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, bytesA, w.Body.Bytes())
	assert.Equal(t, "public, max-age=31536000, immutable", w.Header().Get("Cache-Control"))
}

func TestExpressionsHandler_Get_UnknownBartIdNotFound(t *testing.T) {
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).
		Return(regularIcon([]byte{0xbb}), nil).Maybe()

	// An empty reply means the hash is not stored.
	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{}}, nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{
		IconRetriever: iconRetriever,
		BARTService:   bartService,
		Logger:        slog.Default(),
	}, nil, nil, slog.Default())

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type=buddyIcon&bartId=abcdef", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestExpressionsHandler_Get_ListsBigBuddyIcon(t *testing.T) {
	// This is the shape the client scans for its large icon rendering.
	h := newExpressionsHandler(t, regularIcon([]byte{0xde, 0xad}))

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly", nil)
	r.Host = "api.example.com"
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)

	var got struct {
		Response struct {
			StatusCode int `json:"statusCode"`
			Data       struct {
				Expressions []struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"expressions"`
			} `json:"data"`
		} `json:"response"`
	}
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))

	assert.Equal(t, 200, got.Response.StatusCode)
	assert.Len(t, got.Response.Data.Expressions, 1)
	assert.Equal(t, "bigBuddyIcon", got.Response.Data.Expressions[0].Type)
	assert.Equal(t,
		"http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=dead",
		got.Response.Data.Expressions[0].URL)
}

func TestExpressionsHandler_Get_ListsNothingWithoutIcon(t *testing.T) {
	h := newExpressionsHandler(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"expressions":[]`)
}

func TestExpressionsHandler_Get_Redirect(t *testing.T) {
	h := newExpressionsHandler(t, regularIcon([]byte{0xde, 0xad}))

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&f=redirect", nil)
	r.Host = "api.example.com"
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t,
		"http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=dead",
		w.Header().Get("Location"))
}

func TestExpressionsHandler_Get_RedirectWithoutIcon(t *testing.T) {
	h := newExpressionsHandler(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&f=redirect", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestExpressionsHandler_Get_MissingTarget(t *testing.T) {
	h := newExpressionsHandler(t, nil)

	r := httptest.NewRequest(http.MethodGet, "/expressions/get", nil)
	w := httptest.NewRecorder()
	h.Get(w, r)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func newUploadSession() *Session {
	return &Session{
		AimSID:       "sid",
		ScreenName:   state.DisplayScreenName("testuser"),
		OSCARSession: state.NewSession().AddInstance(),
	}
}

// The Android client posts the raw JPEG with a Content-Type of
// application/x-www-form-urlencoded. The handler must read the body as bytes and
// must not let anything parse it as a form.
func TestExpressionsHandler_Upload_StoresAndPublishesIcon(t *testing.T) {
	image := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}
	hash := []byte{0xde, 0xad, 0xbe, 0xef}

	uploader := newMockBARTService(t)
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything,
		wire.SNACFrame{FoodGroup: wire.BART, SubGroup: wire.BARTUploadQuery},
		wire.SNAC_0x10_0x02_BARTUploadQuery{Type: wire.BARTTypesBuddyIcon, Data: image},
	).Return(wire.SNACMessage{
		Body: wire.SNAC_0x10_0x03_BARTUploadReply{
			Code: wire.BARTReplyCodesSuccess,
			ID: wire.BARTID{
				Type:     wire.BARTTypesBuddyIcon,
				BARTInfo: wire.BARTInfo{Flags: wire.BARTFlagsCustom, Hash: hash},
			},
		},
	}, nil).Once()

	fs := newMockFeedbagService(t)
	fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{
			Items: []wire.FeedbagItem{
				// The root group, which lives at GroupID 0 / ItemID 0.
				{ClassID: wire.FeedbagClassIdGroup},
			},
		}}, nil).Once()

	var (
		upserted    []wire.FeedbagItem
		upsertFrame wire.SNACFrame
	)
	fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
			upsertFrame = inFrame
			upserted = items
		}).Return((*wire.SNACMessage)(nil), nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())

	req := httptest.NewRequest(http.MethodPost,
		"/expressions/upload?f=json&aimsid=sid&type=buddyIcon", bytes.NewReader(image))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	h.Upload(rr, req, newUploadSession())

	assert.Equal(t, http.StatusOK, rr.Code)

	var got struct {
		Response struct {
			StatusCode int `json:"statusCode"`
			Data       struct {
				ID string `json:"id"`
			} `json:"data"`
		} `json:"response"`
	}
	assert.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	assert.Equal(t, 200, got.Response.StatusCode)
	// type as 4 hex digits, then the content hash.
	assert.Equal(t, "0001deadbeef", got.Response.Data.ID)

	// The icon must be published to the feedbag, or expressions/get never sees it.
	assert.Len(t, upserted, 1)
	assert.Equal(t, wire.FeedbagClassIdBart, upserted[0].ClassID)
	assert.Equal(t, "1", upserted[0].Name)
	// A first icon must not land on the root group's (0, 0) row.
	assert.NotZero(t, upserted[0].ItemID)
	assert.Equal(t, uint16(wire.FeedbagInsertItem), upsertFrame.SubGroup)
	b, ok := upserted[0].Bytes(wire.FeedbagAttributesBartInfo)
	assert.True(t, ok)
	info := wire.BARTInfo{}
	assert.NoError(t, wire.UnmarshalBE(&info, bytes.NewBuffer(b)))
	assert.Equal(t, hash, info.Hash)
}

// An existing icon is replaced in place rather than added alongside.
func TestExpressionsHandler_Upload_ReusesExistingFeedbagItem(t *testing.T) {
	uploader := newMockBARTService(t)
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{
			Body: wire.SNAC_0x10_0x03_BARTUploadReply{
				Code: wire.BARTReplyCodesSuccess,
				ID:   wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: []byte{0x01}}},
			},
		}, nil).Once()

	fs := newMockFeedbagService(t)
	fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{
			Items: []wire.FeedbagItem{
				{GroupID: 7, ItemID: 9, ClassID: wire.FeedbagClassIdBart, Name: "1"},
			},
		}}, nil).Once()

	var (
		upserted    []wire.FeedbagItem
		upsertFrame wire.SNACFrame
	)
	fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
			upsertFrame = inFrame
			upserted = items
		}).
		Return((*wire.SNACMessage)(nil), nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
	req := httptest.NewRequest(http.MethodPost,
		"/expressions/upload?type=buddyIcon", bytes.NewReader([]byte{0x01, 0x02}))
	rr := httptest.NewRecorder()

	h.Upload(rr, req, newUploadSession())

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Len(t, upserted, 1)
	assert.Equal(t, uint16(7), upserted[0].GroupID)
	assert.Equal(t, uint16(9), upserted[0].ItemID)
	// Other instances are relayed this frame verbatim, so replacing an icon has
	// to go out as an update of an item they already hold, not an insert.
	assert.Equal(t, uint16(wire.FeedbagUpdateItem), upsertFrame.SubGroup)
}

func TestExpressionsHandler_Upload_RejectsBadRequests(t *testing.T) {
	cases := []struct {
		name string
		url  string
		body []byte
	}{
		{"missing type", "/expressions/upload?f=json", []byte{0x01}},
		{"unsupported type", "/expressions/upload?type=wallpaper", []byte{0x01}},
		{"empty body", "/expressions/upload?type=buddyIcon", nil},
		{"oversized body", "/expressions/upload?type=buddyIcon", make([]byte, bartUploadMaxBytes+1)},
		{"bmp image", "/expressions/upload?type=bigBuddyIcon", []byte("BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uploader := newMockBARTService(t)
			fs := newMockFeedbagService(t)
			h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())

			req := httptest.NewRequest(http.MethodPost, tc.url, bytes.NewReader(tc.body))
			rr := httptest.NewRecorder()
			h.Upload(rr, req, newUploadSession())

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			// Nothing may be stored or published when the request is rejected.
			uploader.AssertNotCalled(t, "UpsertItem", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			fs.AssertNotCalled(t, "UpsertItem", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestExpressionsHandler_Upload_MapsTypeToBARTType(t *testing.T) {
	cases := []struct {
		uploadType string
		bartType   uint16
		// itemNames are the feedbag BART items published. The undecodable
		// test image yields no rendition, so a big icon's regular icon is
		// published cleared.
		itemNames []string
		idPrefix  string
	}{
		{uploadType: "buddyIcon", bartType: wire.BARTTypesBuddyIcon, itemNames: []string{"1"}, idPrefix: "0001"},
		{uploadType: "bigBuddyIcon", bartType: wire.BARTTypesBuddyIconBig, itemNames: []string{"12", "1"}, idPrefix: "000c"},
		{uploadType: "largeBuddyIcon", bartType: wire.BARTTypesBuddyIconBig, itemNames: []string{"12", "1"}, idPrefix: "000c"},
	}
	for _, tc := range cases {
		t.Run(tc.uploadType, func(t *testing.T) {
			image := []byte{0xff, 0xd8, 0xff}
			uploader := newMockBARTService(t)
			uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything,
				wire.SNAC_0x10_0x02_BARTUploadQuery{Type: tc.bartType, Data: image},
			).Return(wire.SNACMessage{
				Body: wire.SNAC_0x10_0x03_BARTUploadReply{
					Code: wire.BARTReplyCodesSuccess,
					ID:   wire.BARTID{Type: tc.bartType, BARTInfo: wire.BARTInfo{Hash: []byte{0xab}}},
				},
			}, nil).Once()

			fs := newMockFeedbagService(t)
			fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
				Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{}}, nil).Once()
			var upserted []wire.FeedbagItem
			fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
					upserted = items
				}).Return((*wire.SNACMessage)(nil), nil).Once()

			h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
			req := httptest.NewRequest(http.MethodPost,
				"/expressions/upload?f=json&type="+tc.uploadType, bytes.NewReader(image))
			rr := httptest.NewRecorder()
			h.Upload(rr, req, newUploadSession())

			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Contains(t, rr.Body.String(), `"id":"`+tc.idPrefix+`ab"`)
			var names []string
			for _, item := range upserted {
				names = append(names, item.Name)
			}
			assert.Equal(t, tc.itemNames, names)
		})
	}
}

func TestExpressionsHandler_Upload_RejectedImage(t *testing.T) {
	cases := []struct {
		name string
		code uint8
	}{
		{name: "unsupported image", code: wire.BARTReplyCodesInvalid},
		{name: "image over its size limit", code: wire.BARTReplyCodesTooBig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uploader := newMockBARTService(t)
			uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(wire.SNACMessage{
					Body: wire.SNAC_0x10_0x03_BARTUploadReply{Code: tc.code},
				}, nil).Once()
			fs := newMockFeedbagService(t)

			h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
			req := httptest.NewRequest(http.MethodPost,
				"/expressions/upload?f=json&type=buddyIcon", bytes.NewReader([]byte{0x01}))
			rr := httptest.NewRecorder()
			h.Upload(rr, req, newUploadSession())

			// a parameter error tells the client not to retry the upload
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			var got struct {
				Response struct {
					StatusCode int `json:"statusCode"`
				} `json:"response"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
			assert.Equal(t, statusParameterError, got.Response.StatusCode)
			// a rejected image is never published
			fs.AssertNotCalled(t, "Query", mock.Anything, mock.Anything, mock.Anything)
			fs.AssertNotCalled(t, "UpsertItem", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestExpressionsHandler_Get_PrefersBigIcon(t *testing.T) {
	ids := []wire.BARTID{
		iconOfType(wire.BARTTypesBuddyIcon, []byte{0xaa}),
		iconOfType(wire.BARTTypesBuddyIconBig, []byte{0xbb}),
	}

	t.Run("expressions list points at the big icon", func(t *testing.T) {
		h := newExpressionsHandler(t, ids)
		r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly", nil)
		r.Host = "api.example.com"
		w := httptest.NewRecorder()
		h.Get(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		var got struct {
			Response struct {
				Data struct {
					Expressions []Expression `json:"expressions"`
				} `json:"data"`
			} `json:"response"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.Equal(t, []Expression{{
			Type: "bigBuddyIcon",
			URL:  "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=bb",
		}}, got.Response.Data.Expressions)
	})

	t.Run("redirect points at the big icon", func(t *testing.T) {
		h := newExpressionsHandler(t, ids)
		r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&f=redirect", nil)
		r.Host = "api.example.com"
		w := httptest.NewRecorder()
		h.Get(w, r)

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t,
			"http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=bb",
			w.Header().Get("Location"))
	})

	for _, iconType := range []string{"buddyIcon", "bigBuddyIcon"} {
		t.Run("type="+iconType+" without a bartId serves the big icon", func(t *testing.T) {
			iconRetriever := newMockBuddyIconRetriever(t)
			iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).Return(ids, nil).Once()

			bigBytes := []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0xbb}
			bartService := newMockBARTService(t)
			bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything,
				mock.MatchedBy(func(q wire.SNAC_0x10_0x04_BARTDownloadQuery) bool {
					return bytes.Equal(q.Hash, []byte{0xbb})
				})).
				Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: bigBytes}}, nil).Once()

			h := NewExpressionsHandler(BuddyIconSource{
				IconRetriever: iconRetriever,
				BARTService:   bartService,
				Logger:        slog.Default(),
			}, nil, nil, slog.Default())
			r := httptest.NewRequest(http.MethodGet, "/expressions/get?t=mikekelly&type="+iconType, nil)
			w := httptest.NewRecorder()
			h.Get(w, r)

			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, bigBytes, w.Body.Bytes())
		})
	}
}

// iconGIF stands in for buddy icon image bytes.
var iconGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00}

// iconOfType returns a buddy icon BART item of the given type.
func iconOfType(bartType uint16, hash []byte) wire.BARTID {
	return wire.BARTID{
		Type:     bartType,
		BARTInfo: wire.BARTInfo{Flags: wire.BARTFlagsCustom, Hash: hash},
	}
}

// regularIcon returns the feedbag BART items of a user whose only icon is a
// regular buddy icon with the given hash.
func regularIcon(hash []byte) []wire.BARTID {
	return []wire.BARTID{iconOfType(wire.BARTTypesBuddyIcon, hash)}
}

func TestBuddyIconSource_URL(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		ids     []wire.BARTID
		idErr   error
		want    string
	}{
		{
			name:    "user with an icon gets a URL carrying the icon hash",
			baseURL: "http://api.example.com",
			ids:     regularIcon([]byte{0xde, 0xad, 0xbe, 0xef}),
			want:    "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=deadbeef",
		},
		{
			name:    "user without an icon gets no URL",
			baseURL: "http://api.example.com",
			ids:     nil,
			want:    "",
		},
		{
			name:    "a cleared icon is not published",
			baseURL: "http://api.example.com",
			ids:     regularIcon(wire.ClearIconHash()),
			want:    "",
		},
		{
			name:    "a lookup failure is not fatal, it just yields no icon",
			baseURL: "http://api.example.com",
			idErr:   errors.New("db exploded"),
			want:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iconRetriever := newMockBuddyIconRetriever(t)
			iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, state.NewIdentScreenName("mikekelly")).
				Return(tt.ids, tt.idErr).Once()

			s := BuddyIconSource{IconRetriever: iconRetriever, Logger: slog.Default()}
			got := s.URL(context.Background(), tt.baseURL, state.NewIdentScreenName("mikekelly"))

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuddyIconSource_URL_NoBaseURLSkipsLookup(t *testing.T) {
	// Callers with no origin to build an absolute URL against opt out by passing
	// an empty baseURL. That must not cost a lookup.
	iconRetriever := newMockBuddyIconRetriever(t)

	s := BuddyIconSource{IconRetriever: iconRetriever, Logger: slog.Default()}
	got := s.URL(context.Background(), "", state.NewIdentScreenName("mikekelly"))

	assert.Empty(t, got)
	iconRetriever.AssertNotCalled(t, "FeedbagBARTIDs", mock.Anything, mock.Anything)
}

func TestBuddyIconSource_URL_UsesNormalizedScreenName(t *testing.T) {
	// The URL targets the normalized screen name, which is what the endpoint
	// resolves against and what the client keys users by.
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).
		Return(regularIcon([]byte{0x01}), nil).Once()

	s := BuddyIconSource{IconRetriever: iconRetriever, Logger: slog.Default()}
	got := s.URL(context.Background(), "http://api.example.com", state.NewIdentScreenName("Mike Kelly"))

	assert.Equal(t, "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=01", got)
}

func TestBuddyIconSource_Image(t *testing.T) {
	hash := []byte{0xde, 0xad}

	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, state.NewIdentScreenName("mikekelly")).
		Return(regularIcon(hash), nil).Once()

	// Image resolves the current hash from metadata, then downloads that exact
	// hash. The download query is keyed by hash; flags are irrelevant to the
	// lookup, so it carries only the type and hash.
	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, wire.SNACFrame{}, wire.SNAC_0x10_0x04_BARTDownloadQuery{
		ScreenName: "mikekelly",
		BARTID:     wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: hash}},
	}).Return(wire.SNACMessage{
		Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: iconGIF},
	}, nil).Once()

	s := BuddyIconSource{IconRetriever: iconRetriever, BARTService: bartService, Logger: slog.Default()}
	got, err := s.Image(context.Background(), state.NewIdentScreenName("mikekelly"))

	assert.NoError(t, err)
	assert.Equal(t, iconGIF, got)
}

func TestBuddyIconSource_ImageForHash(t *testing.T) {
	hash := []byte{0xca, 0xfe}

	// ImageForHash downloads the requested hash directly, without consulting the
	// user's current icon metadata.
	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, wire.SNACFrame{}, wire.SNAC_0x10_0x04_BARTDownloadQuery{
		ScreenName: "mikekelly",
		BARTID:     wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: hash}},
	}).Return(wire.SNACMessage{
		Body: wire.SNAC_0x10_0x05_BARTDownloadReply{Data: iconGIF},
	}, nil).Once()

	s := BuddyIconSource{BARTService: bartService, Logger: slog.Default()}
	got, err := s.ImageForHash(context.Background(), state.NewIdentScreenName("mikekelly"), hash)

	assert.NoError(t, err)
	assert.Equal(t, iconGIF, got)
}

func TestBuddyIconSource_ImageForHash_NotFound(t *testing.T) {
	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x05_BARTDownloadReply{}}, nil).Once()

	s := BuddyIconSource{BARTService: bartService, Logger: slog.Default()}
	_, err := s.ImageForHash(context.Background(), state.NewIdentScreenName("mikekelly"), []byte{0x01})

	assert.ErrorIs(t, err, ErrNoBuddyIcon)
}

func TestBuddyIconSource_PublishedURL(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		ids     []wire.BARTID
		idErr   error
		want    string
	}{
		{
			name:    "an icon yields a content-addressed URL",
			baseURL: "http://api.example.com",
			ids:     regularIcon([]byte{0xde, 0xad, 0xbe, 0xef}),
			want:    "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=deadbeef",
		},
		{
			name:    "no icon still yields a hash-less placeholder URL",
			baseURL: "http://api.example.com",
			ids:     nil,
			want:    "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon",
		},
		{
			name:    "a cleared icon yields the placeholder URL",
			baseURL: "http://api.example.com",
			ids:     regularIcon(wire.ClearIconHash()),
			want:    "http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon",
		},
		{
			name:    "a lookup failure yields no URL",
			baseURL: "http://api.example.com",
			idErr:   errors.New("db exploded"),
			want:    "",
		},
		{
			name:    "no base URL yields no URL",
			baseURL: "",
			ids:     regularIcon([]byte{0x01}),
			want:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iconRetriever := newMockBuddyIconRetriever(t)
			iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, state.NewIdentScreenName("mikekelly")).
				Return(tt.ids, tt.idErr).Maybe()

			s := BuddyIconSource{IconRetriever: iconRetriever, Logger: slog.Default()}
			got := s.PublishedURL(context.Background(), tt.baseURL, state.NewIdentScreenName("mikekelly"))

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuddyIconSource_Image_NoIcon(t *testing.T) {
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).Return(nil, nil).Once()

	bartService := newMockBARTService(t)

	s := BuddyIconSource{IconRetriever: iconRetriever, BARTService: bartService, Logger: slog.Default()}
	_, err := s.Image(context.Background(), state.NewIdentScreenName("mikekelly"))

	assert.ErrorIs(t, err, ErrNoBuddyIcon)
	// No icon means there is nothing to ask BART for.
	bartService.AssertNotCalled(t, "RetrieveItem", mock.Anything, mock.Anything, mock.Anything)
}

func TestBuddyIconSource_URLForHash(t *testing.T) {
	// URLForHash never touches the retriever: the hash is supplied by the caller.
	s := BuddyIconSource{Logger: slog.Default()}
	sn := state.NewIdentScreenName("Mike Kelly")

	t.Run("hash yields the content-addressed URL", func(t *testing.T) {
		assert.Equal(t,
			"http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon&bartId=deadbeef",
			s.URLForHash("http://api.example.com", sn, []byte{0xde, 0xad, 0xbe, 0xef}))
	})

	t.Run("no hash yields the placeholder URL", func(t *testing.T) {
		assert.Equal(t,
			"http://api.example.com/expressions/get?t=mikekelly&type=buddyIcon",
			s.URLForHash("http://api.example.com", sn, nil))
	})

	t.Run("empty baseURL opts out", func(t *testing.T) {
		assert.Empty(t, s.URLForHash("", sn, []byte{0x01}))
	})
}

func TestBuddyIconSource_Image_RetrieveFails(t *testing.T) {
	iconRetriever := newMockBuddyIconRetriever(t)
	iconRetriever.EXPECT().FeedbagBARTIDs(mock.Anything, mock.Anything).
		Return(regularIcon([]byte{0x01}), nil).Once()

	bartService := newMockBARTService(t)
	bartService.EXPECT().RetrieveItem(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{}, errors.New("item missing")).Once()

	s := BuddyIconSource{IconRetriever: iconRetriever, BARTService: bartService, Logger: slog.Default()}
	_, err := s.Image(context.Background(), state.NewIdentScreenName("mikekelly"))

	assert.ErrorContains(t, err, "item missing")
	assert.NotErrorIs(t, err, ErrNoBuddyIcon)
}

// noisyImage returns a width x height image of random opaque pixels, which
// compresses poorly.
func noisyImage(width, height int) *image.RGBA {
	rng := rand.New(rand.NewSource(1))
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for i := range img.Pix {
		img.Pix[i] = byte(rng.Intn(256))
	}
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 0xff
	}
	return img
}

// solidImage returns a width x height image of one opaque color.
func solidImage(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = 0x20, 0x80, 0xc0, 0xff
	}
	return img
}

func encodePNG(t *testing.T, img image.Image) []byte {
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func encodeJPEG(t *testing.T, img image.Image) []byte {
	var buf bytes.Buffer
	require.NoError(t, jpeg.Encode(&buf, img, &jpeg.Options{Quality: 95}))
	return buf.Bytes()
}

// staticGIF returns the first frame of animatedGIF as a single-frame GIF.
func staticGIF(t *testing.T, width, height int) []byte {
	g, err := gif.DecodeAll(bytes.NewReader(animatedGIF(t, width, height)))
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, gif.Encode(&buf, g.Image[0], nil))
	return buf.Bytes()
}

// animatedGIF returns a two-frame width x height GIF. Palette index 0 is
// transparent; the first frame is transparent on its left half and the second
// frame covers only the bottom-right quarter of the screen.
func animatedGIF(t *testing.T, width, height int) []byte {
	pal := color.Palette{color.RGBA{}, color.RGBA{R: 0xff, A: 0xff}, color.RGBA{B: 0xff, A: 0xff}}
	first := image.NewPaletted(image.Rect(0, 0, width, height), pal)
	for y := 0; y < height; y++ {
		for x := width / 2; x < width; x++ {
			first.SetColorIndex(x, y, 1)
		}
	}
	second := image.NewPaletted(image.Rect(width/2, height/2, width, height), pal)
	for i := range second.Pix {
		second.Pix[i] = 2
	}
	var buf bytes.Buffer
	require.NoError(t, gif.EncodeAll(&buf, &gif.GIF{
		Image:     []*image.Paletted{first, second},
		Delay:     []int{10, 20},
		Disposal:  []byte{gif.DisposalNone, gif.DisposalBackground},
		LoopCount: 3,
		Config:    image.Config{ColorModel: pal, Width: width, Height: height},
	}))
	return buf.Bytes()
}

func TestScaleBuddyIcon(t *testing.T) {
	const maxDim, maxBytes = 64, 7168

	small := encodePNG(t, solidImage(48, 48))

	cases := []struct {
		name       string
		data       []byte
		wantFormat string
		wantWidth  int
		wantHeight int
		wantSame   bool
		wantErr    bool
	}{
		{name: "png", data: encodePNG(t, solidImage(300, 300)), wantFormat: "png", wantWidth: 64, wantHeight: 64},
		{name: "jpeg", data: encodeJPEG(t, noisyImage(300, 300)), wantFormat: "jpeg", wantWidth: 64, wantHeight: 64},
		{name: "keeps the aspect ratio", data: encodePNG(t, solidImage(200, 100)), wantFormat: "png", wantWidth: 64, wantHeight: 32},
		{name: "never scales below a pixel", data: encodePNG(t, solidImage(600, 2)), wantFormat: "png", wantWidth: 64, wantHeight: 1},
		{name: "gif", data: staticGIF(t, 300, 200), wantFormat: "gif", wantWidth: 64, wantHeight: 43},
		{name: "animated gif", data: animatedGIF(t, 300, 200), wantErr: true},
		{name: "animated gif that already fits is unchanged", data: animatedGIF(t, 32, 32), wantSame: true},
		{name: "an image that already fits is unchanged", data: small, wantSame: true},
		{name: "small but too many bytes is re-encoded", data: encodePNG(t, noisyImage(64, 64)), wantFormat: "jpeg", wantWidth: 64, wantHeight: 64},
		{name: "png too big for the limit becomes jpeg", data: encodePNG(t, noisyImage(300, 300)), wantFormat: "jpeg", wantWidth: 64, wantHeight: 64},
		{name: "not an image", data: []byte("not an image"), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := scaleBuddyIcon(tc.data, maxDim, maxBytes)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantSame {
				assert.Equal(t, tc.data, out)
				return
			}
			assert.LessOrEqual(t, len(out), maxBytes)
			cfg, format, err := image.DecodeConfig(bytes.NewReader(out))
			require.NoError(t, err)
			assert.Equal(t, tc.wantFormat, format)
			assert.Equal(t, tc.wantWidth, cfg.Width)
			assert.Equal(t, tc.wantHeight, cfg.Height)
		})
	}
}

// A transparent PNG too big for the limit becomes a JPEG with its transparent
// pixels on white.
func TestScaleBuddyIcon_PNGFallbackDrawsTransparencyOnWhite(t *testing.T) {
	// Noise everywhere but a transparent top-left corner, so the PNG doesn't
	// fit.
	img := noisyImage(300, 300)
	for y := 0; y < 50; y++ {
		for x := 0; x < 50; x++ {
			img.SetRGBA(x, y, color.RGBA{})
		}
	}

	out, err := scaleBuddyIcon(encodePNG(t, img), 64, 7168)
	require.NoError(t, err)

	decoded, format, err := image.Decode(bytes.NewReader(out))
	require.NoError(t, err)
	require.Equal(t, "jpeg", format)
	r, g, b, _ := decoded.At(0, 0).RGBA()
	assert.Greater(t, r>>8, uint32(0xf0), "red")
	assert.Greater(t, g>>8, uint32(0xf0), "green")
	assert.Greater(t, b>>8, uint32(0xf0), "blue")
}

func TestScaleBuddyIcon_GIFKeepsTransparency(t *testing.T) {
	out, err := scaleBuddyIcon(staticGIF(t, 300, 200), 64, 7168)
	require.NoError(t, err)

	img, err := gif.Decode(bytes.NewReader(out))
	require.NoError(t, err)
	p, ok := img.(*image.Paletted)
	require.True(t, ok)
	assert.Equal(t, uint8(0), p.ColorIndexAt(0, 0), "left half stays transparent")
	assert.Equal(t, uint8(1), p.ColorIndexAt(63, 41), "right half stays red")
}

// A big icon upload also uploads a regular icon scaled down from it and
// publishes both, inserting the new big icon and updating the existing
// regular one.
func TestExpressionsHandler_Upload_BigIconUploadsRendition(t *testing.T) {
	big := encodePNG(t, solidImage(200, 100))
	bigHash := []byte{0xb1}
	smallHash := []byte{0x51}

	var rendition []byte
	uploader := newMockBARTService(t)
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything,
		wire.SNAC_0x10_0x02_BARTUploadQuery{Type: wire.BARTTypesBuddyIconBig, Data: big},
	).Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x03_BARTUploadReply{
		Code: wire.BARTReplyCodesSuccess,
		ID:   wire.BARTID{Type: wire.BARTTypesBuddyIconBig, BARTInfo: wire.BARTInfo{Hash: bigHash}},
	}}, nil).Once()
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything,
		mock.MatchedBy(func(q wire.SNAC_0x10_0x02_BARTUploadQuery) bool { return q.Type == wire.BARTTypesBuddyIcon }),
	).Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x10_0x02_BARTUploadQuery) {
		rendition = inBody.Data
	}).Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x03_BARTUploadReply{
		Code: wire.BARTReplyCodesSuccess,
		ID:   wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: smallHash}},
	}}, nil).Once()

	fs := newMockFeedbagService(t)
	fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{
			Items: []wire.FeedbagItem{
				{ClassID: wire.FeedbagClassIdGroup},
				{ItemID: 9, ClassID: wire.FeedbagClassIdBart, Name: "1"},
			},
		}}, nil).Once()
	upserts := map[uint16][]wire.FeedbagItem{}
	fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
			upserts[inFrame.SubGroup] = items
		}).Return((*wire.SNACMessage)(nil), nil).Times(2)

	h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
	req := httptest.NewRequest(http.MethodPost,
		"/expressions/upload?f=json&type=bigBuddyIcon", bytes.NewReader(big))
	rr := httptest.NewRecorder()
	h.Upload(rr, req, newUploadSession())

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"id":"000cb1"`)

	cfg, format, err := image.DecodeConfig(bytes.NewReader(rendition))
	require.NoError(t, err)
	assert.Equal(t, "png", format)
	assert.Equal(t, 64, cfg.Width)
	assert.Equal(t, 32, cfg.Height)

	require.Len(t, upserts[wire.FeedbagInsertItem], 1)
	assert.Equal(t, "12", upserts[wire.FeedbagInsertItem][0].Name)
	assert.Equal(t, bigHash, feedbagItemBARTInfo(t, upserts[wire.FeedbagInsertItem][0]).Hash)

	require.Len(t, upserts[wire.FeedbagUpdateItem], 1)
	assert.Equal(t, "1", upserts[wire.FeedbagUpdateItem][0].Name)
	assert.Equal(t, uint16(9), upserts[wire.FeedbagUpdateItem][0].ItemID)
	assert.Equal(t, smallHash, feedbagItemBARTInfo(t, upserts[wire.FeedbagUpdateItem][0]).Hash)
}

// When the BART service rejects the rendition, the regular icon is published
// cleared and the big icon upload still succeeds.
func TestExpressionsHandler_Upload_RejectedRenditionClearsRegularIcon(t *testing.T) {
	big := encodePNG(t, solidImage(200, 200))

	uploader := newMockBARTService(t)
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything,
		mock.MatchedBy(func(q wire.SNAC_0x10_0x02_BARTUploadQuery) bool { return q.Type == wire.BARTTypesBuddyIconBig }),
	).Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x03_BARTUploadReply{
		Code: wire.BARTReplyCodesSuccess,
		ID:   wire.BARTID{Type: wire.BARTTypesBuddyIconBig, BARTInfo: wire.BARTInfo{Hash: []byte{0xb1}}},
	}}, nil).Once()
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything,
		mock.MatchedBy(func(q wire.SNAC_0x10_0x02_BARTUploadQuery) bool { return q.Type == wire.BARTTypesBuddyIcon }),
	).Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x03_BARTUploadReply{
		Code: wire.BARTReplyCodesInvalid,
	}}, nil).Once()

	fs := newMockFeedbagService(t)
	fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{
			Items: []wire.FeedbagItem{{ClassID: wire.FeedbagClassIdGroup}},
		}}, nil).Once()
	var upserted []wire.FeedbagItem
	fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
			upserted = items
		}).Return((*wire.SNACMessage)(nil), nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
	req := httptest.NewRequest(http.MethodPost,
		"/expressions/upload?f=json&type=bigBuddyIcon", bytes.NewReader(big))
	rr := httptest.NewRecorder()
	h.Upload(rr, req, newUploadSession())

	assert.Equal(t, http.StatusOK, rr.Code)
	require.Len(t, upserted, 2)
	assert.Equal(t, "1", upserted[1].Name)
	assert.True(t, feedbagItemBARTInfo(t, upserted[1]).HasClearIconHash())
}

// feedbagItemBARTInfo returns the BART info a feedbag BART item holds.
func feedbagItemBARTInfo(t *testing.T, item wire.FeedbagItem) wire.BARTInfo {
	b, ok := item.Bytes(wire.FeedbagAttributesBartInfo)
	require.True(t, ok)
	var info wire.BARTInfo
	require.NoError(t, wire.UnmarshalBE(&info, bytes.NewBuffer(b)))
	return info
}

// A duplicate item of an icon's BART type is deleted before the icon is
// published, so the feedbag ends up with one item per type.
func TestExpressionsHandler_Upload_DeletesDuplicateIconItems(t *testing.T) {
	uploader := newMockBARTService(t)
	uploader.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x10_0x03_BARTUploadReply{
			Code: wire.BARTReplyCodesSuccess,
			ID:   wire.BARTID{Type: wire.BARTTypesBuddyIcon, BARTInfo: wire.BARTInfo{Hash: []byte{0x01}}},
		}}, nil).Once()

	dupe := wire.FeedbagItem{ItemID: 7247, ClassID: wire.FeedbagClassIdBart, Name: "1"}
	fs := newMockFeedbagService(t)
	fs.EXPECT().Query(mock.Anything, mock.Anything, mock.Anything).
		Return(wire.SNACMessage{Body: wire.SNAC_0x13_0x06_FeedbagReply{
			Items: []wire.FeedbagItem{
				{ItemID: 889, ClassID: wire.FeedbagClassIdBart, Name: "1"},
				dupe,
			},
		}}, nil).Once()

	var calls []string
	fs.EXPECT().DeleteItem(mock.Anything, mock.Anything,
		wire.SNACFrame{FoodGroup: wire.Feedbag, SubGroup: wire.FeedbagDeleteItem},
		wire.SNAC_0x13_0x0A_FeedbagDeleteItem{Items: []wire.FeedbagItem{dupe}},
	).Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x13_0x0A_FeedbagDeleteItem) {
		calls = append(calls, "delete")
	}).Return((*wire.SNACMessage)(nil), nil).Once()
	var upserted []wire.FeedbagItem
	fs.EXPECT().UpsertItem(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, items []wire.FeedbagItem) {
			calls = append(calls, "upsert")
			upserted = items
		}).Return((*wire.SNACMessage)(nil), nil).Once()

	h := NewExpressionsHandler(BuddyIconSource{Logger: slog.Default()}, uploader, fs, slog.Default())
	req := httptest.NewRequest(http.MethodPost,
		"/expressions/upload?type=buddyIcon", bytes.NewReader([]byte{0x01, 0x02}))
	rr := httptest.NewRecorder()
	h.Upload(rr, req, newUploadSession())

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"delete", "upsert"}, calls)
	require.Len(t, upserted, 1)
	assert.Equal(t, uint16(889), upserted[0].ItemID)
}
