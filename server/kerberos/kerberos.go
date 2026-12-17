package kerberos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/wire"
)

type AuthService interface {
	KerberosLogin(ctx context.Context, inBody wire.SNAC_0x050C_0x0002_KerberosLoginRequest, endpointCfg config.Endpoint) (wire.SNACMessage, error)
}

func NewKerberosServer(groups []config.ListenerGroup, logger *slog.Logger, authService AuthService) *Server {
	servers := make([]*http.Server, 0, len(groups))

	for _, group := range groups {
		if group.KerberosListenAddress == "" {
			continue
		}
		// only support SSL for now
		endpoint, ok := group.SSLEndpoint()
		if !ok {
			continue
		}

		mux := http.NewServeMux()

		mux.HandleFunc("POST /", func(writer http.ResponseWriter, request *http.Request) {
			postHandler(writer, request, authService, logger, endpoint)
		})

		var handler http.Handler = mux
		if group.KerberosForwardedFor {
			handler = forwardedFor(mux, logger)
		}

		servers = append(servers, &http.Server{
			Addr:    group.KerberosListenAddress,
			Handler: handler,
		})
	}

	return &Server{
		servers: servers,
		logger:  logger,
	}
}

// Server hosts an HTTP endpoint capable of handling AIM-style Kerberos
// authentication. The messages are structured as SNACs transmitted over HTTP.
type Server struct {
	servers []*http.Server
	logger  *slog.Logger
}

func (s *Server) ListenAndServe() error {
	if len(s.servers) == 0 {
		s.logger.Debug("no kerberos listeners defined")
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	g, _ := errgroup.WithContext(ctx)
	for _, server := range s.servers {
		g.Go(func() error {
			s.logger.Info("starting server", "addr", server.Addr)
			if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				cancel()
				return fmt.Errorf("unable to start kerberos server: %w", err)
			}
			return nil
		})
	}

	return g.Wait()
}

func (s *Server) Shutdown(ctx context.Context) error {
	if len(s.servers) > 0 {
		for _, srv := range s.servers {
			_ = srv.Shutdown(ctx)
		}
		s.logger.Info("shutdown complete")
	}
	return nil
}

// forwardedFor serves requests that a proxy forwards, with RemoteAddr set to
// the last X-Forwarded-For entry: the client address the proxy appended. Its
// port is 0, since the header carries none. Requests without a valid entry are
// rejected.
func forwardedFor(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, err := lastForwardedFor(r.Header)
		if err != nil {
			logger.WarnContext(r.Context(), "rejected a request without a valid X-Forwarded-For entry. If the proxy in front of this listener doesn't set one, remove ?client_addr=x_forwarded_for from its KERBEROS_LISTENERS entry", "remote_addr", r.RemoteAddr, "err", err.Error())
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		forwarded := *r
		forwarded.RemoteAddr = netip.AddrPortFrom(addr, 0).String()
		next.ServeHTTP(w, &forwarded)
	})
}

// lastForwardedFor returns the last address in the X-Forwarded-For headers.
func lastForwardedFor(h http.Header) (netip.Addr, error) {
	values := h.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, errors.New("missing X-Forwarded-For header")
	}
	entries := strings.Split(values[len(values)-1], ",")
	last := strings.TrimSpace(entries[len(entries)-1])
	addr, err := netip.ParseAddr(last)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid X-Forwarded-For entry %q: %w", last, err)
	}
	return addr.Unmap(), nil
}

// maxLoginBodyLen caps the size of a login request body. Real requests are a
// few hundred bytes.
const maxLoginBodyLen = 64 << 10

// postHandler handles AIM-style Kerberos authentication for AIM 6.0+.
func postHandler(w http.ResponseWriter, r *http.Request, authService AuthService, logger *slog.Logger, endpointCfg config.Endpoint) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyLen))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "HTTP body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "unable to read HTTP body", http.StatusBadRequest)
		return
	}
	reader := bytes.NewReader(b)

	var header wire.SNACFrame
	if err := wire.UnmarshalBE(&header, reader); err != nil {
		http.Error(w, "unable to read kerberos login SNAC header", http.StatusBadRequest)
		return
	}
	if header.FoodGroup != wire.Kerberos || header.SubGroup != wire.KerberosLoginRequest {
		http.Error(w, "unexpected SNAC type", http.StatusBadRequest)
		return
	}

	var body wire.SNAC_0x050C_0x0002_KerberosLoginRequest
	if err := wire.UnmarshalBE(&body, reader); err != nil {
		http.Error(w, "unable to read kerberos login SNAC body", http.StatusBadRequest)
		return
	}

	response, err := authService.KerberosLogin(r.Context(), body, endpointCfg)
	if err != nil {
		logger.Error("authService.KerberosLogin", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	logger = logger.With("ip", r.RemoteAddr)
	switch v := response.Body.(type) {
	case wire.SNAC_0x050C_0x0003_KerberosLoginSuccessResponse:
		logger.InfoContext(r.Context(), "successful kerberos login", "screen_name", v.ClientPrincipal, "redirect_to", endpointCfg.AdvertisedHost())
	case wire.SNAC_0x050C_0x0004_KerberosLoginErrResponse:
		logger.InfoContext(r.Context(), "failed kerberos login", "screen_name", v.ScreenName)
	}

	w.Header().Set("Content-Type", "application/x-snac")

	if err := wire.MarshalBE(response, w); err != nil {
		logger.Error("unable to marshal SNAC response", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
}
