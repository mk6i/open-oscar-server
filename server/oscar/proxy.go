package oscar

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/mk6i/open-oscar-server/config"

	"github.com/pires/go-proxyproto"
)

// proxyHeaderTimeout bounds the wait for the PROXY protocol header, which a
// proxy sends as soon as it connects.
var proxyHeaderTimeout = 10 * time.Second

// errUnexpectedProxyHeader is returned for a connection that starts with a
// PROXY protocol header on a listener that doesn't expect one.
var errUnexpectedProxyHeader = errors.New("unexpected PROXY protocol header")

// acceptProxyHeader reads the PROXY protocol header that a listener with
// client_addr=proxy_protocol expects, and returns the client address. If conn
// has no valid header, it logs how to fix the listener and returns an error.
func acceptProxyHeader(ctx context.Context, logger *slog.Logger, conn bufferedConn, endpointCfg config.Endpoint) (net.Addr, error) {
	addr, err := readProxyHeader(conn)
	if err != nil {
		logger.WarnContext(ctx, "dropped a connection without a valid PROXY protocol header. Turn on PROXY protocol in the proxy in front of this listener (proxy_protocol on in nginx), or remove ?client_addr=proxy_protocol from its "+endpointCfg.ListenerVar()+" entry",
			"listen_address", endpointCfg.ListenAddress, "remote_addr", conn.RemoteAddr().String(), "err", err.Error())
		return nil, err
	}
	return addr, nil
}

// readProxyHeader reads the PROXY protocol (v1 or v2) header the proxy
// prepends to conn, and returns the client address the header carries. A
// LOCAL header, or one without a TCP source address, gives the proxy's address.
func readProxyHeader(conn bufferedConn) (net.Addr, error) {
	_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	header, err := proxyproto.Read(conn.br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, err
	}

	if src, _, ok := header.TCPAddrs(); ok && !header.Command.IsLocal() {
		return src, nil
	}
	return conn.Conn.RemoteAddr(), nil
}

// rejectProxyHeader returns an error if conn starts with a PROXY protocol
// header, and logs the parameter that makes the listener accept one. It blocks
// until the client sends its first bytes, and leaves them unread if they aren't
// a header.
func rejectProxyHeader(ctx context.Context, logger *slog.Logger, conn bufferedConn, endpointCfg config.Endpoint) error {
	_, err := proxyproto.Read(conn.br)
	if errors.Is(err, proxyproto.ErrNoProxyProtocol) {
		return nil
	}
	if err != nil {
		return err
	}
	logger.WarnContext(ctx, "dropped a connection that starts with a PROXY protocol header. Append ?client_addr=proxy_protocol to this listener's "+endpointCfg.ListenerVar()+" entry",
		"listen_address", endpointCfg.ListenAddress)
	return errUnexpectedProxyHeader
}
