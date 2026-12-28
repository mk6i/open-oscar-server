package oscar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/patrickmn/go-cache"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// signonFrameTimeout bounds the wait for the client's signon frame, so a
// connection that never signs on doesn't hold a goroutine or a proxy slot.
var signonFrameTimeout = 30 * time.Second

// oscarHandler serves OSCAR connections: it signs users on, and runs their BOS,
// chat and other service sessions.
type oscarHandler struct {
	authService        AuthService
	buddyListRegistry  BuddyListRegistry
	chatSessionManager ChatSessionManager
	departureNotifier  DepartureNotifier
	logger             *slog.Logger
	onlineNotifier     OnlineNotifier
	snacHandler        func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error
	rateLimitUpdater   RateLimitUpdater
	rateLimits         wire.SNACRateLimits
	ipRateLimiter      *IPRateLimiter
	recalcWarning      func(ctx context.Context, instance *state.SessionInstance) error
	lowerWarnLevel     func(ctx context.Context, instance *state.SessionInstance)
}

// handle signs on an OSCAR connection, then runs the login or the service
// session the client asks for. It returns when the connection is done.
func (s oscarHandler) handle(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
	// flapc reads through the connection's buffer for the rest of the session
	flapc := wire.NewFlapClient(100, conn, conn)

	if err := conn.SetDeadline(time.Now().Add(signonFrameTimeout)); err != nil {
		return fmt.Errorf("failed to set deadline: %w", err)
	}

	// send flap signon with server capabilities
	if err := flapc.SendSignonFrame(nil); err != nil {
		return err
	}

	// a PROXY protocol header here would otherwise be read as a FLAP frame
	// whose length never arrives. OSCAR clients send nothing until the hello,
	// so this read must come after it.
	if !endpointCfg.ProxyProtocol {
		if err := rejectProxyHeader(ctx, s.logger, conn, endpointCfg); err != nil {
			return err
		}
	}

	flap, err := flapc.ReceiveSignonFrame()
	if err != nil {
		return err
	}

	if flap.HasTag(wire.OServiceTLVTagsLoginCookie) {
		// a service session lasts until the client disconnects
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return fmt.Errorf("failed to clear deadline: %w", err)
		}
		return s.connectToOSCARService(ctx, flap, flapc, endpointCfg)
	}

	return s.authenticate(ctx, flap, conn, flapc, endpointCfg)
}

func (s oscarHandler) authenticate(ctx context.Context, flap wire.FLAPSignonFrame, conn net.Conn, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		s.logger.Error("failed to parse remote address", "err", err.Error())
		return err
	}

	if ok, isBUCP := s.ipRateLimiter.Allow(ip); !ok {
		s.logger.InfoContext(ctx, "user rate limited at login, dropping connection")
		tlv := wire.TLVRestBlock{
			TLVList: []wire.TLV{
				wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrRateLimitExceeded),
			},
		}
		// gives wrong response if you quickly switch between BUCP/FLAP clients
		if isBUCP {
			return flapc.SendSNAC(
				wire.SNACFrame{
					FoodGroup: wire.BUCP,
					SubGroup:  wire.BUCPLoginResponse,
				},
				wire.SNAC_0x17_0x03_BUCPLoginResponse{
					TLVRestBlock: tlv,
				},
			)
		} else {
			return flapc.NewSignoff(tlv)
		}
	}

	// auth must complete within the next 30 seconds
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return fmt.Errorf("failed to set deadline: %w", err)
	}

	// decide whether the client is using BUCP or FLAP authentication based on
	// the presence of the screen name TLV. this block used to check for the
	// presence of the roasted password TLV, however that proved an unreliable
	// indicator of FLAP-auth because older ICQ clients appear to omit the
	// roasted password TLV when the password is not stored client-side.
	if flap.HasTag(wire.LoginTLVTagsScreenName) {
		return s.processFLAPAuth(ctx, flap, flapc, endpointCfg)
	}

	s.ipRateLimiter.SetBUCP(ip)

	return s.processBUCPAuth(ctx, flapc, endpointCfg)
}

func (s oscarHandler) processFLAPAuth(ctx context.Context, signonFrame wire.FLAPSignonFrame, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	tlv, err := s.authService.FLAPLogin(ctx, signonFrame, endpointCfg)
	if err != nil {
		return err
	}
	return flapc.NewSignoff(tlv)
}

func (s oscarHandler) processBUCPAuth(ctx context.Context, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	frames := 0
	awaitSignoff := false

	for {
		frame, err := flapc.ReceiveFLAP()
		if err != nil {
			if awaitSignoff || errors.Is(err, io.EOF) {
				s.logger.Debug("auth connection closed", "err", err.Error())
				return nil
			}
			return err
		}

		if frames > 10 {
			// a lot of frames received, the client is misbehaving
			return fmt.Errorf("too many auth flap packets received")
		}
		frames++

		switch frame.FrameType {
		case wire.FLAPFrameSignoff:
			s.logger.Debug("client signed off auth connection")
			return nil
		case wire.FLAPFrameKeepAlive:
			s.logger.Debug("received flap keepalive frame")
		case wire.FLAPFrameData:
			if awaitSignoff {
				s.logger.Debug("received data frame after login response")
				return nil
			}
			buf := bytes.NewReader(frame.Payload)
			fr := wire.SNACFrame{}
			if err := wire.UnmarshalBE(&fr, buf); err != nil {
				return err
			}
			switch {
			case fr.FoodGroup == wire.BUCP && fr.SubGroup == wire.BUCPChallengeRequest:
				challengeRequest := wire.SNAC_0x17_0x06_BUCPChallengeRequest{}
				if err := wire.UnmarshalBE(&challengeRequest, buf); err != nil {
					return err
				}
				outSNAC, err := s.authService.BUCPChallenge(ctx, challengeRequest, uuid.New)
				if err != nil {
					return err
				}
				outSNAC.Frame.RequestID = fr.RequestID
				if err := flapc.SendSNAC(outSNAC.Frame, outSNAC.Body); err != nil {
					return err
				}

				if outSNAC.Frame.SubGroup == wire.BUCPLoginResponse {
					screenName, _ := challengeRequest.String(wire.LoginTLVTagsScreenName)
					s.logger.Debug("failed BUCP challenge: user does not exist", "screen_name", screenName)
					return nil // account does not exist
				}
			case fr.FoodGroup == wire.BUCP && fr.SubGroup == wire.BUCPLoginRequest:
				loginRequest := wire.SNAC_0x17_0x02_BUCPLoginRequest{}
				if err := wire.UnmarshalBE(&loginRequest, buf); err != nil {
					return err
				}
				outSNAC, err := s.authService.BUCPLogin(ctx, loginRequest, endpointCfg)
				if err != nil {
					return err
				}
				outSNAC.Frame.RequestID = fr.RequestID

				// Clients expect login response as SNAC on FLAP
				// channel 2 followed by a FLAP signoff frame.
				if err := flapc.SendSNAC(outSNAC.Frame, outSNAC.Body); err != nil {
					return err
				}
				if err := flapc.NewSignoff(wire.TLVRestBlock{}); err != nil {
					return fmt.Errorf("failed to send signoff frame: %w", err)
				}
				awaitSignoff = true
			default:
				return fmt.Errorf("unexpected SNAC received during login: %s/%s",
					wire.FoodGroupName(fr.FoodGroup), wire.SubGroupName(fr.FoodGroup, fr.SubGroup))
			}
		default:
			return fmt.Errorf("unexpected frame type received during login: %d", frame.FrameType)
		}
	}
}

func (s oscarHandler) connectToOSCARService(
	ctx context.Context,
	flap wire.FLAPSignonFrame,
	flapc *wire.FlapClient,
	endpointCfg config.Endpoint,
) error {
	authCookie, ok := flap.Bytes(wire.OServiceTLVTagsLoginCookie)
	if !ok {
		return errors.New("unable to get session id from payload")
	}

	cookie, _, err := s.authService.CrackCookie(authCookie)
	if err != nil {
		return err
	}

	s.logger.Debug("connecting to service", "service", wire.FoodGroupName(cookie.Service))

	var instance *state.SessionInstance
	switch cookie.Service {
	case wire.BOS:

		sessCfg := func(sess *state.Session) {
			sess.OnSessionClose(func() {
				if !shuttingDown(ctx) {
					if err := s.departureNotifier.BroadcastBuddyDeparted(ctx, sess.IdentScreenName()); err != nil {
						s.logger.ErrorContext(ctx, "error sending buddy departure notifications", "err", err.Error())
					}
				}

				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()

				// buddy list must be cleared before session is closed, otherwise
				// there will be a race condition that could cause the buddy list
				// be prematurely deleted.
				if err := s.buddyListRegistry.UnregisterBuddyList(ctx, sess.IdentScreenName()); err != nil {
					s.logger.ErrorContext(ctx, "error removing buddy list entry", "err", err.Error())
				}
				s.chatSessionManager.RemoveUserFromAllChats(sess.IdentScreenName())
				s.authService.Signout(ctx, sess)
			})
		}

		instance, err = s.authService.RegisterBOSSession(ctx, cookie, sessCfg)
		if err != nil {
			if errors.Is(err, state.ErrMaxConcurrentSessionsReached) {
				s.logger.Debug("session registration failed", "err", err.Error())
				block := wire.TLVRestBlock{}
				// error code indicating the signon is blocked. i can't find a
				// more appropriate error code to indicate the maximum session limit is reached
				block.Append(wire.NewTLVBE(0x0008, uint8(0x18)))
				if err := flapc.NewSignoff(block); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
				return nil
			}
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
		defer func() {
			instance.CloseInstance()
		}()

		if err = instance.Session().RunOnce(func() error {
			// make buddy list visible to other users
			if err := s.buddyListRegistry.RegisterBuddyList(ctx, instance.IdentScreenName()); err != nil {
				return fmt.Errorf("unable to init buddy list: %w", err)
			}
			// restore warning level from last session
			if err := s.recalcWarning(ctx, instance); err != nil {
				return fmt.Errorf("failed to recalculate warning level: %w", err)
			}
			// periodically decay warning level
			go s.lowerWarnLevel(ctx, instance)
			// broadcast rate limit transitions to every instance on the account
			go s.rateLimitUpdater.MonitorRateLimits(ctx, instance.Session())
			return nil
		}); err != nil {
			return err
		}

		// Update user visibility when an instance closes, as the user's overall status may change.
		// Example: With 1 away and 1 non-away instance, the user appears available. If the non-away
		// instance closes, the user should appear away.
		instance.OnClose(func() {
			if shuttingDown(ctx) {
				return
			}
			if instance.Session().Invisible() {
				if err := s.departureNotifier.BroadcastBuddyDeparted(ctx, instance.IdentScreenName()); err != nil {
					s.logger.ErrorContext(ctx, "error sending buddy departure notifications", "err", err.Error())
				}
			} else {
				if err := s.departureNotifier.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), instance.Session().TLVUserInfo()); err != nil {
					s.logger.ErrorContext(ctx, "error sending buddy arrival notifications", "err", err.Error())
				}
			}
		})

		if remoteAddr, ok := middleware.IPFromContext(ctx); ok {
			ip, err := netip.ParseAddrPort(remoteAddr)
			if err != nil {
				return errors.New("unable to parse ip addr")
			}
			instance.SetRemoteAddr(&ip)
		}

		go s.receiveSessMessages(ctx, instance, flapc)
	case wire.Chat:
		sessCfg := func(sess *state.Session) {
			sess.OnSessionClose(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				s.authService.SignoutChat(ctx, sess)
			})
		}
		instance, err = s.authService.RegisterChatSession(ctx, cookie, sessCfg)
		if err != nil {
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
		defer func() {
			instance.CloseInstance()
		}()

		// A chat session is a Session of its own, with its own rate limit states
		// and subscriptions, so it needs its own monitor — the BOS session's
		// cannot see these states.
		if err := instance.Session().RunOnce(func() error {
			go s.rateLimitUpdater.MonitorRateLimits(ctx, instance.Session())
			return nil
		}); err != nil {
			return err
		}

		go s.receiveSessMessages(ctx, instance, flapc)
	default:
		instance, err = s.authService.RetrieveBOSSession(ctx, cookie)
		if err != nil {
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
	}

	ctx = middleware.WithScreenName(ctx, instance.IdentScreenName())

	msg := s.onlineNotifier.HostOnline(cookie.Service)
	if err := flapc.SendSNAC(msg.Frame, msg.Body); err != nil {
		return err
	}

	return s.dispatchIncomingMessages(ctx, cookie.Service, instance, flapc, endpointCfg)
}

func (s oscarHandler) receiveSessMessages(ctx context.Context, instance *state.SessionInstance, flapc *wire.FlapClient) {
	for {
		select {
		case <-instance.Closed():
			return
		case <-ctx.Done():
			return
		case m := <-instance.ReceiveMessage():
			// forward a notification sent from another client to this client
			if err := flapc.SendSNAC(m.Frame, m.Body); err != nil {
				middleware.LogRequestError(ctx, s.logger, m.Frame, err)
			} else {
				middleware.LogRequest(ctx, s.logger, m.Frame, m.Body)
			}
		}
	}
}

// dispatchIncomingMessages receives incoming messages and sends them to the
// appropriate message handler. Messages from the client are sent to the
// router. Messages relayed from the user session are forwarded to the client.
// This function ensures that the same sequence number is incremented for both
// types of messages. The function terminates upon receiving a connection error
// or when the session closes.
func (s oscarHandler) dispatchIncomingMessages(
	ctx context.Context,
	fg uint16,
	instance *state.SessionInstance,
	flapc *wire.FlapClient,
	endpointCfg config.Endpoint,
) error {
	defer func() {
		s.logger.InfoContext(ctx, "user disconnected")
	}()

	// buffered so that the go routine has room to exit
	msgCh := make(chan wire.FLAPFrame, 1)
	errCh := make(chan error, 1)

	// consume flap frames
	go func() {
		defer close(msgCh)
		defer close(errCh)
		defer func() {
			if r := recover(); r != nil {
				errCh <- panicError(r)
			}
		}()

		for {
			frame, err := flapc.ReceiveFLAP()
			if err != nil {
				errCh <- err
				return
			}
			msgCh <- frame
		}
	}()

	for {
		select {
		case flap, ok := <-msgCh:
			if !ok {
				return nil
			}
			switch flap.FrameType {
			case wire.FLAPFrameData:
				flapBuf := bytes.NewBuffer(flap.Payload)

				inFrame := wire.SNACFrame{}
				if err := wire.UnmarshalBE(&inFrame, flapBuf); err != nil {
					return err
				}

				rateClassID, ok := s.rateLimits.RateClassLookup(inFrame.FoodGroup, inFrame.SubGroup)
				if ok {
					if status := instance.Session().EvaluateRateLimit(time.Now(), rateClassID); status == wire.RateLimitStatusLimited {
						s.logger.DebugContext(ctx, "rate limit exceeded, dropping SNAC",
							"foodgroup", wire.FoodGroupName(inFrame.FoodGroup),
							"subgroup", wire.SubGroupName(inFrame.FoodGroup, inFrame.SubGroup))
						break
					}
				} else {
					s.logger.ErrorContext(ctx, "rate limit not found, allowing request through")
				}

				// route a client request to the appropriate service handler. the
				// handler may write a response to the client connection.
				if err := s.snacHandler(ctx, fg, instance, inFrame, flapBuf, flapc, endpointCfg); err != nil {
					middleware.LogRequestError(ctx, s.logger, inFrame, err)
					if errors.Is(err, ErrRouteNotFound) {
						if err1 := sendInvalidSNACErr(inFrame, flapc); err1 != nil {
							return errors.Join(err1, err)
						}
						break
					}
					if errors.Is(err, wire.ErrFLAPPayloadTooBig) || errors.Is(err, wire.ErrPrefixOverflow) {
						// the reply doesn't fit in a FLAP frame
						if err1 := sendSNACErr(inFrame, wire.ErrorCodeReplyTooBig, flapc); err1 != nil {
							return errors.Join(err1, err)
						}
						break
					}
					return err
				}
			case wire.FLAPFrameSignon:
				return fmt.Errorf("shouldn't get FLAPFrameSignon. flap: %v", flap)
			case wire.FLAPFrameError:
				return fmt.Errorf("got FLAPFrameError. flap: %v", flap)
			case wire.FLAPFrameSignoff:
				s.logger.InfoContext(ctx, "got FLAPFrameSignoff", "flap", flap)
				return nil
			case wire.FLAPFrameKeepAlive:
				s.logger.DebugContext(ctx, "keepalive heartbeat")
			default:
				return fmt.Errorf("got unknown FLAP frame type. flap: %v", flap)
			}
		case <-instance.Closed():
			// add logoff reason to clients that support multi-conn
			if instance.MultiConnFlag() == wire.MultiConnFlagsOldClient {
				if err := flapc.OldSignoff(); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			} else {
				block := wire.TLVRestBlock{}
				// error code indicating user signed in a different location
				block.Append(wire.NewTLVBE(0x0009, wire.OServiceDiscErrNewLogin))
				// "more info" button
				block.Append(wire.NewTLVBE(0x000b, "https://github.com/mk6i/open-oscar-server"))
				if err := flapc.NewSignoff(block); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			}
			return nil
		case <-ctx.Done():
			if instance.MultiConnFlag() == wire.MultiConnFlagsOldClient {
				if err := flapc.OldSignoff(); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			} else {
				if err := flapc.NewSignoff(wire.TLVRestBlock{}); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			}
			return nil
		case err := <-errCh:
			if !errors.Is(err, io.EOF) {
				s.logger.ErrorContext(ctx, "client disconnected with error", "err", err)
			}
			return nil
		}
	}
}

func shuttingDown(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		// server is shutting down, don't send buddy notifications
		return true
	default:
	}
	return false
}

func sendInvalidSNACErr(frameIn wire.SNACFrame, rw ResponseWriter) error {
	return sendSNACErr(frameIn, wire.ErrorCodeInvalidSnac, rw)
}

// sendSNACErr replies to frameIn with a SNAC error.
func sendSNACErr(frameIn wire.SNACFrame, code uint16, rw ResponseWriter) error {
	frameOut := wire.SNACFrame{
		FoodGroup: frameIn.FoodGroup,
		SubGroup:  0x01, // error subgroup for all SNACs
		RequestID: frameIn.RequestID,
	}
	bodyOut := wire.SNACError{
		Code: code,
	}
	return rw.SendSNAC(frameOut, bodyOut)
}

// IPRateLimiter enforces a per-IP rate limit using a token bucket algorithm.
// It caches individual rate limiters by IP address and supports tagging requests
// as originating from the BUCP or FLAP auth.
//
// An IP's limiter is dropped once its bucket would be full again, counted from
// the IP's last request, so dropping it never resets a limit early.
type IPRateLimiter struct {
	mu    sync.Mutex
	cache *cache.Cache // In-memory cache mapping IPs to rate limiters with optional BUCP tag
	rate  rate.Limit   // Requests allowed per second
	burst int          // Maximum burst size allowed
	ttl   time.Duration
}

type rateLimitEntry struct {
	isBUCP  bool
	limiter *rate.Limiter
}

// NewIPRateLimiter initializes a new IPRateLimiter that allows each IP burst
// requests, refilled at rate r.
func NewIPRateLimiter(r rate.Limit, burst int) *IPRateLimiter {
	// an IP's bucket is full again after ttl, so forgetting it loses nothing
	ttl := time.Duration(float64(burst) / float64(r) * float64(time.Second))
	return &IPRateLimiter{
		cache: cache.New(ttl, ttl),
		rate:  r,
		burst: burst,
		ttl:   ttl,
	}
}

// Allow checks if a request from the given IP is allowed under its rate limit.
// It returns whether the request is allowed and whether the connection uses
// BUCP auth.
func (l *IPRateLimiter) Allow(ip string) (allowed bool, isBUCP bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entry(ip)
	return e.limiter.Allow(), e.isBUCP
}

// SetBUCP marks the rate limiter for the given IP as originating from BUCP auth
// (default FLAP auth).
func (l *IPRateLimiter) SetBUCP(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entry(ip).isBUCP = true
}

// entry returns ip's entry, creating it if needed, and keeps it for another
// ttl. The caller holds l.mu.
func (l *IPRateLimiter) entry(ip string) *rateLimitEntry {
	e, found := l.cache.Get(ip)
	if !found {
		e = &rateLimitEntry{limiter: rate.NewLimiter(l.rate, l.burst)}
	}
	l.cache.Set(ip, e, l.ttl)
	return e.(*rateLimitEntry)
}
