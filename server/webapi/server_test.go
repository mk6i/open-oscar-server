package webapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/config"
)

// Clients use the root URL as a connectivity check, so it must return a
// well-formed JSON envelope.
func TestGetHelloWorldHandlerReturnsEmptyEnvelope(t *testing.T) {
	h := Handler{Logger: slog.Default()}

	rr := httptest.NewRecorder()
	h.GetHelloWorldHandler(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `{"response":{"statusCode":200,"statusText":"Ok","data":{}}}`, rr.Body.String())
}

func TestForwardedFor(t *testing.T) {
	tests := []struct {
		name       string
		header     []string
		wantStatus int
		wantRemote string
	}{
		{
			name:       "single entry is the client address",
			header:     []string{"203.0.113.7"},
			wantStatus: http.StatusOK,
			wantRemote: "203.0.113.7:0",
		},
		{
			name:       "entries a client sent ahead of the proxy's are ignored",
			header:     []string{"198.51.100.1, 203.0.113.7"},
			wantStatus: http.StatusOK,
			wantRemote: "203.0.113.7:0",
		},
		{
			name:       "last entry of the last header line wins",
			header:     []string{"198.51.100.1", "198.51.100.2, 203.0.113.7"},
			wantStatus: http.StatusOK,
			wantRemote: "203.0.113.7:0",
		},
		{
			name:       "IPv6 client",
			header:     []string{"2001:db8::7"},
			wantStatus: http.StatusOK,
			wantRemote: "[2001:db8::7]:0",
		},
		{
			name:       "IPv4-mapped IPv6 client is reported as IPv4",
			header:     []string{"::ffff:203.0.113.7"},
			wantStatus: http.StatusOK,
			wantRemote: "203.0.113.7:0",
		},
		{
			name:       "missing header is rejected",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid entry is rejected",
			header:     []string{"203.0.113.7, unknown"},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotRemote string
			var gotForwarded bool
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRemote = r.RemoteAddr
				gotForwarded = isForwarded(r.Context())
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = "172.18.0.3:40000"
			for _, v := range tt.header {
				req.Header.Add("X-Forwarded-For", v)
			}
			rec := httptest.NewRecorder()
			logs := &bytes.Buffer{}
			forwardedFor(next, slog.New(slog.NewTextHandler(logs, nil))).ServeHTTP(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
			if tt.wantStatus == http.StatusBadRequest {
				assert.Contains(t, logs.String(), "level=WARN")
				assert.Contains(t, logs.String(), "remove ?client_addr=x_forwarded_for from its WEBAPI_LISTENERS entry")
			}
			assert.Equal(t, tt.wantRemote, gotRemote)
			assert.Equal(t, tt.wantStatus == http.StatusOK, gotForwarded)
			// the caller's request is left as it was
			assert.Equal(t, "172.18.0.3:40000", req.RemoteAddr)
		})
	}
}

func TestNewServer_ForwardedForListener(t *testing.T) {
	tests := []struct {
		name         string
		forwardedFor bool
		header       string
		wantStatus   int
	}{
		{name: "x_forwarded_for listener rejects a request without X-Forwarded-For", forwardedFor: true, wantStatus: http.StatusBadRequest},
		{name: "x_forwarded_for listener serves a request with X-Forwarded-For", forwardedFor: true, header: "203.0.113.7", wantStatus: http.StatusOK},
		{name: "listener without client_addr does not look for X-Forwarded-For", wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer([]config.WebAPIListener{{Address: "127.0.0.1:0", ForwardedFor: tt.forwardedFor}},
				slog.Default(), Handler{Logger: slog.Default()}, NewSessionManager())

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				req.Header.Set("X-Forwarded-For", tt.header)
			}
			rec := httptest.NewRecorder()
			srv.servers[0].Handler.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
		})
	}
}

func TestNewServer_ForwardedProto(t *testing.T) {
	tests := []struct {
		name         string
		forwardedFor bool
		wantURL      string
	}{
		{name: "x_forwarded_for listener takes the scheme from X-Forwarded-Proto", forwardedFor: true, wantURL: "https://ras.dev/"},
		{name: "listener without client_addr ignores X-Forwarded-Proto", wantURL: "http://ras.dev/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer([]config.WebAPIListener{{Address: "127.0.0.1:0", ForwardedFor: tt.forwardedFor}},
				slog.Default(), Handler{Logger: slog.Default()}, NewSessionManager())

			req := httptest.NewRequest(http.MethodGet, "http://ras.dev/_cqr/login/login.psp", nil)
			req.Header.Set("X-Forwarded-For", "203.0.113.7")
			req.Header.Set("X-Forwarded-Proto", "https")
			rec := httptest.NewRecorder()
			srv.servers[0].Handler.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Body.String(), `value="`+tt.wantURL+`"`)
		})
	}
}
