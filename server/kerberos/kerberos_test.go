package kerberos

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestKerberosLoginHandler(t *testing.T) {
	tests := []struct {
		name      string
		listeners []config.ListenerGroup
		request   wire.SNACMessage
		// rawBody, if set, is sent instead of request
		rawBody            []byte
		response           wire.SNACMessage
		responseErr        error
		expectLogin        bool
		expectSNACResponse bool
		wantStatus         int
	}{
		{
			name: "successful login with single listener",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
			},
			request: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginRequest,
				},
				Body: wire.SNAC_0x050C_0x0002_KerberosLoginRequest{
					RequestID: 4321,
				},
			},
			response: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginSuccessResponse,
				},
				Body: wire.SNAC_0x050C_0x0003_KerberosLoginSuccessResponse{
					RequestID: 4321,
				},
			},
			expectLogin:        true,
			expectSNACResponse: true,
			wantStatus:         http.StatusOK,
		},
		{
			name: "successful login with multiple listeners",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5191",
				},
			},
			request: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginRequest,
				},
				Body: wire.SNAC_0x050C_0x0002_KerberosLoginRequest{
					RequestID: 4321,
				},
			},
			response: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginSuccessResponse,
				},
				Body: wire.SNAC_0x050C_0x0003_KerberosLoginSuccessResponse{
					RequestID: 4321,
				},
			},
			expectLogin:        true,
			expectSNACResponse: true,
			wantStatus:         http.StatusOK,
		},
		{
			name: "successful login with three listeners",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5191",
				},
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5192",
				},
			},
			request: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginRequest,
				},
				Body: wire.SNAC_0x050C_0x0002_KerberosLoginRequest{
					RequestID: 4321,
				},
			},
			response: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginSuccessResponse,
				},
				Body: wire.SNAC_0x050C_0x0003_KerberosLoginSuccessResponse{
					RequestID: 4321,
				},
			},
			expectLogin:        true,
			expectSNACResponse: true,
			wantStatus:         http.StatusOK,
		},
		{
			name: "no kerberos listeners defined - server exits cleanly",
			listeners: []config.ListenerGroup{
				{
					BOSAdvertisedHostSSL: "localhost:5192",
				},
			},
			request:            wire.SNACMessage{},
			response:           wire.SNACMessage{},
			responseErr:        nil,
			expectLogin:        false,
			expectSNACResponse: false,
			wantStatus:         0, // No server to test against
		},
		{
			name: "invalid request SNAC type",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
			},
			request: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.ICBM,
					SubGroup:  wire.ICBMChannelMsgToHost,
				},
				Body: wire.SNAC_0x050C_0x0002_KerberosLoginRequest{
					RequestID: 4321,
				},
			},
			expectLogin:        false,
			expectSNACResponse: false,
			wantStatus:         http.StatusBadRequest,
		},
		{
			name: "body at the size limit is read",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
			},
			rawBody:            make([]byte, maxLoginBodyLen),
			expectLogin:        false,
			expectSNACResponse: false,
			wantStatus:         http.StatusBadRequest,
		},
		{
			name: "body over the size limit is rejected",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
			},
			rawBody:            make([]byte, maxLoginBodyLen+1),
			expectLogin:        false,
			expectSNACResponse: false,
			wantStatus:         http.StatusRequestEntityTooLarge,
		},
		{
			name: "login runtime error",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:0",
					BOSAdvertisedHostSSL:  "localhost:5190",
				},
			},
			request: wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Kerberos,
					SubGroup:  wire.KerberosLoginRequest,
				},
				Body: wire.SNAC_0x050C_0x0002_KerberosLoginRequest{
					RequestID: 4321,
				},
			},
			response:           wire.SNACMessage{},
			responseErr:        io.EOF,
			expectLogin:        true,
			expectSNACResponse: false,
			wantStatus:         http.StatusInternalServerError,
		},
	}

	// A case can be given a port an earlier case used, so a connection kept
	// alive from one case could be dead in the next.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := slog.New(slog.NewTextHandler(io.Discard, nil))

			listeners := slices.Clone(tt.listeners)
			for i := range listeners {
				if listeners[i].KerberosListenAddress == "127.0.0.1:0" {
					listeners[i].KerberosListenAddress = freeAddr(t)
				}
			}

			var srv *Server
			if len(listeners) > 0 {
				mockAuth := newMockAuthService(t)
				if tt.expectLogin {
					mockAuth.EXPECT().
						KerberosLogin(mock.Anything, tt.request.Body, mock.Anything).
						Return(tt.response, tt.responseErr)
				}
				srv = NewKerberosServer(listeners, log, mockAuth)
			} else {
				// For no listeners case, we don't need auth service or request data
				srv = NewKerberosServer(listeners, log, nil)
			}

			wg := sync.WaitGroup{}
			wg.Go(func() {
				assert.NoError(t, srv.ListenAndServe())
			})

			// Wait for server to be ready by checking if ports are listening
			for i := range listeners {
				if listeners[i].KerberosListenAddress == "" {
					continue
				}
				maxRetries := 10
				backoff := 5 * time.Millisecond

				for attempt := range maxRetries {
					conn, err := net.Dial("tcp", listeners[i].KerberosListenAddress)
					if err == nil {
						_ = conn.Close()
						break
					}
					if attempt == maxRetries-1 {
						t.Fatalf("Server not ready after %d attempts: %v", maxRetries, err)
					}
					time.Sleep(backoff)
					backoff *= 2
				}
			}

			// Test against all listeners
			for i, listener := range listeners {
				if listener.KerberosListenAddress == "" {
					continue
				}

				b := &bytes.Buffer{}
				if tt.rawBody != nil {
					b.Write(tt.rawBody)
				} else {
					assert.NoError(t, wire.MarshalBE(tt.request, b))
				}

				resp, err := client.Post("http://"+listener.KerberosListenAddress, "application/x-snac", b)
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()

				assert.Equal(t, tt.wantStatus, resp.StatusCode, "listener %d at %s", i, listener.KerberosListenAddress)

				if tt.expectSNACResponse {
					respBytes, _ := io.ReadAll(resp.Body)
					reader := bytes.NewReader(respBytes)
					haveFrame := wire.SNACFrame{}
					assert.NoError(t, wire.UnmarshalBE(&haveFrame, reader))
					assert.Equal(t, tt.response.Frame, haveFrame)
					haveBody := wire.SNAC_0x050C_0x0003_KerberosLoginSuccessResponse{}
					assert.NoError(t, wire.UnmarshalBE(&haveBody, reader))
					assert.Equal(t, tt.response.Body, haveBody)
					assert.Equal(t, "application/x-snac", resp.Header.Get("Content-Type"))
				} else {
					assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
				}
			}

			assert.NoError(t, srv.Shutdown(context.Background()))
			wg.Wait()
		})
	}
}

// freeAddr returns a loopback address with a port that is free right now.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestNewKerberosServer_ServesSSLGroupsOnly(t *testing.T) {
	tests := []struct {
		name      string
		listeners []config.ListenerGroup
		wantAddrs []string
	}{
		{
			name: "SSL group with a kerberos address binds its port once",
			listeners: []config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:1088",
					BOSAdvertisedHostSSL:  "localhost:5193",
				},
			},
			wantAddrs: []string{"127.0.0.1:1088"},
		},
		{
			name: "plaintext-only group is not served",
			listeners: []config.ListenerGroup{
				{KerberosListenAddress: "127.0.0.1:1088"},
			},
			wantAddrs: []string{},
		},
		{
			name: "SSL group without a kerberos address is skipped rather than bound to :80",
			listeners: []config.ListenerGroup{
				{KerberosListenAddress: "", BOSAdvertisedHostSSL: "localhost:5193"},
				{KerberosListenAddress: "127.0.0.1:1089", BOSAdvertisedHostSSL: "localhost:5193"},
			},
			wantAddrs: []string{"127.0.0.1:1089"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewKerberosServer(tt.listeners, slog.Default(), newMockAuthService(t))

			haveAddrs := make([]string, 0, len(srv.servers))
			for _, s := range srv.servers {
				haveAddrs = append(haveAddrs, s.Addr)
			}

			assert.Equal(t, tt.wantAddrs, haveAddrs)
		})
	}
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
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRemote = r.RemoteAddr
			})

			req := httptest.NewRequest(http.MethodPost, "/", nil)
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
				assert.Contains(t, logs.String(), "remove ?client_addr=x_forwarded_for from its KERBEROS_LISTENERS entry")
			}
			assert.Equal(t, tt.wantRemote, gotRemote)
			// the caller's request is left as it was
			assert.Equal(t, "172.18.0.3:40000", req.RemoteAddr)
		})
	}
}

func TestNewKerberosServer_ForwardedForListener(t *testing.T) {
	tests := []struct {
		name         string
		forwardedFor bool
		wantRejected bool
	}{
		{name: "x_forwarded_for listener rejects a request without X-Forwarded-For", forwardedFor: true, wantRejected: true},
		{name: "listener without client_addr does not look for X-Forwarded-For", forwardedFor: false, wantRejected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewKerberosServer([]config.ListenerGroup{
				{
					KerberosListenAddress: "127.0.0.1:1088",
					BOSAdvertisedHostSSL:  "localhost:5193",
					KerberosForwardedFor:  tt.forwardedFor,
				},
			}, slog.Default(), newMockAuthService(t))

			rec := httptest.NewRecorder()
			srv.servers[0].Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))

			// forwardedFor answers "bad request"; postHandler fails the empty
			// body with a message of its own
			assert.Equal(t, tt.wantRejected, rec.Body.String() == "bad request\n")
		})
	}
}
