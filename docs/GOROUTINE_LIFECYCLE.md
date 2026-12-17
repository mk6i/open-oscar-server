# Goroutine Lifecycle Notes

Findings from reviewing how connection goroutines start and end in the OSCAR
and TOC servers, written on 2026-10-25 against `1a6e9d4` plus the uncommitted
TOC follow-ups. The TOC section was updated on 2026-11-18 for
`server/oscarclient`. Line numbers drift, so each reference also names the
function.

## Guideline

Every goroutine needs:

1. A guaranteed exit condition.
2. Ideally, an owner that waits for it (`sync.WaitGroup` or errgroup), so that
   shutdown is clean and leaks are detectable.

Starting a goroutine without waiting on it is fine as long as it meets the
first rule. A goroutine that can block forever, or that outlives its owner
unnoticed, is the actual bug.

## TOC's OSCAR connections (sound)

TOC owns the client end of every in-memory pipe. `Client.dial`
(`server/oscarclient/client.go`) hands the server end to `oscar.Server.ServeConn`,
which registers it with `trackConn` and starts `handleConnection` on a goroutine
the server owns, as its accept loop does. That goroutine lives exactly as long
as the pipe: `handleConnection`'s defer closes the server end and calls
`connWg.Done()`, and `Shutdown` waits for it. Once shutdown has begun,
`ServeConn` refuses the connection with `ErrServerClosed`, and `Login` or
`ConnectService` returns that error. Every path closes the client end:

| Connection | Closed by |
|------------|-----------|
| Auth | `Client.Login`: `defer conn.Close()` covers every return. |
| BOS | `Client.ConnectService` on a handshake failure; `Signon` if `signonConfig` fails; `login` if sending the signon reply fails; otherwise `RecvBOS` on `ctx.Done()`. That ctx belongs to the errgroup in `handleTOCRequest`, and each of its goroutines returns a non-nil error, so the first to exit cancels the rest. |
| Chat | `connectChat` if the rate subscription or ClientOnline send fails; `RecvChat` on `ctx.Done()`; `ChatLeave` explicitly. `RecvChat` starts through `goAsync` (`g.Go`), and only from inside `RecvBOS`, so `g.Wait()` covers it. |

When the OSCAR side ends first (booted by another login, rate-limit
disconnect, shutdown), the server end closes. `FLAPConn.Run` then errors and
calls `Close()`, `RecvBOS` sees `Closed()` and returns `errDisconnect`, and the
errgroup cancels: the chat connections close and the TOC client is
disconnected.

Each connection's reader, `FLAPConn.Run`, runs in the same errgroup. TOC
creates the group before signon and starts the BOS reader in it right after
`ConnectService`; `connectChat` does the same for each chat connection. `Run`
returns when either end closes the pipe or the group's ctx is done, so
`g.Wait()` covers it, including after a failed signon.

### Weak spots

- **The BOS/chat signon handshake has no TOC-side deadline.**
  `Client.Login` and `Client.ConnectService` block until OSCAR answers. Auth is
  bounded by the OSCAR server's 30s deadline. `ConnectService` bounds the
  handshake by its ctx's deadline, but TOC passes a ctx without one, so the
  BOS/chat handshake has no deadline on either side. A client that disconnects
  mid-signon is cleaned up only after those calls return, and an OSCAR stall
  there would hang the TOC handler. Fix: pass `ConnectService` a ctx with a
  `signonTimeout` deadline.
- **No automated leak check.** Coverage comes from tracing the code and from
  the integration test. An integration test could assert that
  `oscar.Server.Shutdown` completes cleanly (`connWg` reaches zero) after TOC
  clients disconnect, instead of timing out.

## Existing problems (all predate the TOC refactor)

These were found by reading the code and are not yet confirmed by tests. They
are listed in recommended fix order.

### 1. Leaked FLAP reader goroutine in `dispatchIncomingMessages`

Fixed in `c957abc` (branch `webapi-oscar-client`); the regression test is
`Test_oscarServer_dispatchIncomingMessages_readerExits`.

`server/oscar/server.go`, `dispatchIncomingMessages` (~line 604).

- **What:** the FLAP reader goroutine sends with a blocking `msgCh <- frame`
  into a channel buffered to 1. The main loop can return while the client still
  has two or more frames in flight: on a handler error, `instance.Closed()`
  (booted by another login), or `ctx.Done()`. When that happens, the reader can
  be holding a second frame while the buffer is full. It then blocks on the
  send forever, and closing the connection doesn't help because it isn't
  blocked on a read. Nothing tracks it.
- **Note:** the comment "buffered so that the go routine has room to exit" only
  holds when a single frame is in flight.
- **Fix:** close a `done` channel when the loop returns, and send with
  `select { case msgCh <- frame: case <-done: return }`.
- **Why first:** it is the only one of the three that leaks on a running server,
  not just at shutdown.

### 2. No deadline before authentication, and `Shutdown` never closes connections

`server/oscar/server.go`, `routeConnection` (~line 238) and `Shutdown`.

- **What:** `routeConnection` calls `ReceiveSignonFrame` before the 30s auth
  deadline is set (in `authenticate`, ~line 465). A TCP client that connects
  and sends nothing holds a goroutine indefinitely. `s.conns` is populated by
  `trackConn` but never read, so `Shutdown` can't wake that goroutine.
  `connWg.Wait()` only gives up when `Shutdown`'s ctx times out ("shutdown
  complete, but connections didn't close cleanly").
- **Impact:** idle connections accumulate on a running server, and shutdown is
  slow.
- **Fix:** set a deadline from accept until auth, and/or close everything in
  `s.conns` after cancelling, as `http.Server.Close` does.

### 3. TOC accept loop: `Add` after `Wait`, and the same shutdown gap

`server/toc/server.go`, the accept loop (~line 335) and `handleConnection`
(~line 378).

- **What:** `connWg.Add(1)` runs inside the per-connection goroutine, after
  `Peek`. That can race with `Shutdown`'s `connWg.Wait()`. This is the race
  fixed in the OSCAR server by `trackConn`, which takes `connMu` and checks
  `shutdownCtx` under the same lock that `Shutdown` cancels under. The `Peek`
  runs before the goroutine is tracked, bounded by `clientSignonTimeout`
  (30s), which also covers the FLAP handshake and the signon command. TOC's
  `Shutdown` also never closes tracked connections.
- **Fix:** register the connection before starting the goroutine, using the
  `trackConn` pattern; close tracked connections on shutdown.

## Not a problem

- `go s.handleConnection(...)` in the OSCAR accept loop and in `ServeConn`:
  tracked by `connWg` before the `go`, cancelled through `shutdownCtx`, and
  waited on by `Shutdown`. This is the same pattern `net/http` uses.
- Per-session goroutines (`lowerWarnLevel`, `MonitorRateLimits`,
  `receiveSessMessages`): nothing waits on them, but each exits when its ctx or
  session closes.
