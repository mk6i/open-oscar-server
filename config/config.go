package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

// arsPort is the port ARS clients dial the proxy on. CREATED carries only an
// IP address.
const arsPort = "5190"

var (
	// Simple error for duplicate listener definitions
	errDuplicateListener = errors.New("duplicate listener definition")
	// Simple error for missing BOS listeners
	errNoBOSListeners = errors.New("at least one BOS listener is required")
)

// listenerVar is a listener URI variable and the entry format it accepts.
type listenerVar struct {
	Name   string
	Format string
}

var (
	bosListenersVar = listenerVar{
		Name:   "OSCAR_LISTENERS",
		Format: "NAME://HOST:PORT[?client_addr=proxy_protocol] (e.g., LOCAL://0.0.0.0:5190)",
	}
	bosListenersSSLVar = listenerVar{
		Name:   "OSCAR_LISTENERS_SSL",
		Format: "NAME://HOST:PORT[?client_addr=proxy_protocol] (e.g., LOCAL://0.0.0.0:5191?client_addr=proxy_protocol)",
	}
	bosAdvertisedPlainVar = listenerVar{
		Name:   "OSCAR_ADVERTISED_LISTENERS_PLAIN",
		Format: "NAME://HOST:PORT (e.g., LOCAL://127.0.0.1:5190)",
	}
	bosAdvertisedSSLVar = listenerVar{
		Name:   "OSCAR_ADVERTISED_LISTENERS_SSL",
		Format: "NAME://HOST:PORT (e.g., LOCAL://127.0.0.1:5193)",
	}
	arsAdvertisedVar = listenerVar{
		Name:   "ARS_ADVERTISED_IPS",
		Format: "NAME://IPv4 (e.g., LOCAL://192.168.1.10)",
	}
	kerberosListenersVar = listenerVar{
		Name:   "KERBEROS_LISTENERS",
		Format: "NAME://HOST:PORT[?client_addr=x_forwarded_for] (e.g., LOCAL://0.0.0.0:1088)",
	}
)

// uriFormatError reports an invalid entry in a listener URI variable.
type uriFormatError struct {
	Var listenerVar
	URI string
	Err error
}

func (e uriFormatError) Error() string {
	return fmt.Sprintf("invalid %s entry %q: %v. Valid format: %s", e.Var.Name, e.URI, e.Err, e.Var.Format)
}

type Build struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

func validateAllowedOrigin(origin string) error {
	const format = "Valid format: SCHEME://HOST[:PORT] with at most one * (e.g., https://example.com, http://localhost:*)"

	reject := func(reason string) error {
		return fmt.Errorf("invalid web API allowed origin %q: %s. %s", origin, reason, format)
	}

	if strings.Count(origin, "*") > 1 {
		return reject("only one wildcard is allowed per origin")
	}

	scheme, host, ok := cutOriginScheme(origin)
	if !ok {
		return reject("scheme must be http or https, and cannot itself be a wildcard")
	}

	if host == "" {
		return reject("missing host")
	}

	// An origin is a scheme, host and port and nothing else.
	if strings.ContainsAny(host, "/?#@") {
		return reject("must not have a trailing slash, path, query, fragment or userinfo")
	}

	// A browser omits the port when it is the default for the scheme, so an
	// entry that spells it out can never match.
	if (scheme == "http" && strings.HasSuffix(host, ":80")) ||
		(scheme == "https" && strings.HasSuffix(host, ":443")) {
		return fmt.Errorf("invalid web API allowed origin %q: a browser omits the default port, so this would never match. Use %q", origin, origin[:strings.LastIndex(origin, ":")])
	}

	return nil
}

// cutOriginScheme splits an origin into its scheme and the rest.
func cutOriginScheme(origin string) (scheme string, rest string, ok bool) {
	lower := strings.ToLower(origin)
	for _, s := range []string{"http", "https"} {
		if prefix := s + "://"; strings.HasPrefix(lower, prefix) {
			return s, origin[len(prefix):], true
		}
	}
	return "", "", false
}

// ListenerGroup is a set of related BOS endpoints: one plaintext, and
// optionally one for SSL clients. Both listen in plaintext — a load balancer
// terminates TLS and forwards decrypted traffic to the SSL endpoint. Pairing
// them lets a redirect hand a client the sibling endpoint's advertised host,
// so a session can upgrade to SSL or downgrade to plaintext on reconnect.
type ListenerGroup struct {
	// Name is the URI scheme the group was parsed from, e.g. "LOCAL".
	Name                   string
	BOSListenAddress       string
	BOSListenAddressSSL    string
	BOSAdvertisedHostPlain string
	BOSAdvertisedHostSSL   string
	KerberosListenAddress  string
	// BOSListenProxyProtocol and BOSListenProxyProtocolSSL report that the
	// matching listener takes the client address from a PROXY protocol header;
	// KerberosForwardedFor, that the Kerberos listener takes it from
	// X-Forwarded-For. Otherwise the TCP connection's address is used.
	BOSListenProxyProtocol    bool
	BOSListenProxyProtocolSSL bool
	KerberosForwardedFor      bool
	// ARSAdvertisedIP is the IPv4 address the server tells AOL proxy server
	// (ARS) clients to join at. Every group has one when ARS is enabled; it is
	// the zero Addr otherwise.
	ARSAdvertisedIP netip.Addr
}

// HasSSL reports whether clients can reach this group over SSL. Config
// validation guarantees such a group also has an SSL listen address.
func (g ListenerGroup) HasSSL() bool {
	return g.BOSAdvertisedHostSSL != ""
}

// PlainEndpoint returns the group's plaintext BOS socket.
func (g ListenerGroup) PlainEndpoint() Endpoint {
	return Endpoint{Group: g, ListenAddress: g.BOSListenAddress, ProxyProtocol: g.BOSListenProxyProtocol}
}

// SSLEndpoint returns the socket that receives decrypted traffic from the
// group's SSL terminator. ok is false when SSL is not enabled for the group.
func (g ListenerGroup) SSLEndpoint() (ep Endpoint, ok bool) {
	if !g.HasSSL() {
		return Endpoint{}, false
	}
	return Endpoint{Group: g, ListenAddress: g.BOSListenAddressSSL, IsSSL: true, ProxyProtocol: g.BOSListenProxyProtocolSSL}, true
}

// Endpoints returns every BOS socket the group binds.
func (g ListenerGroup) Endpoints() []Endpoint {
	eps := []Endpoint{g.PlainEndpoint()}
	if ssl, ok := g.SSLEndpoint(); ok {
		eps = append(eps, ssl)
	}
	return eps
}

// Endpoint is a single BOS socket. IsSSL means traffic arrives from an SSL
// terminator, so clients that connect here stay on the SSL path. ProxyProtocol
// means each connection starts with a PROXY protocol header carrying the client
// address.
type Endpoint struct {
	Group         ListenerGroup
	ListenAddress string
	IsSSL         bool
	ProxyProtocol bool
}

// ListenerVar returns the variable that configures the endpoint's listener.
func (e Endpoint) ListenerVar() string {
	if e.IsSSL {
		return bosListenersSSLVar.Name
	}
	return bosListenersVar.Name
}

// AdvertisedHost returns the BOS host clients on this endpoint reconnect to.
func (e Endpoint) AdvertisedHost() string {
	if e.IsSSL {
		return e.Group.BOSAdvertisedHostSSL
	}
	return e.Group.BOSAdvertisedHostPlain
}

//go:generate go run ../cmd/config_generator unix settings.env basic
//go:generate go run ../cmd/config_generator unix ssl/settings.env ssl
type Config struct {
	BOSListeners            []string      `envconfig:"OSCAR_LISTENERS" required:"true" basic:"LOCAL://0.0.0.0:5190" ssl:"LOCAL://0.0.0.0:5192?client_addr=proxy_protocol" description:"Network listeners for core OSCAR services. For multi-homed servers, allows users to connect from multiple networks. For example, you can allow both LAN and Internet clients to connect to the same server using different connection settings.\n\nFormat:\n\t- Comma-separated list of [NAME]://[HOSTNAME]:[PORT]\n\t- Listener names and ports must be unique\n\t- Listener names are user-defined\n\t- Each listener needs a listener in OSCAR_ADVERTISED_LISTENERS_PLAIN\n\t- Append ?client_addr=proxy_protocol if nginx sends PROXY protocol headers to this listener (proxy_protocol on). The server needs it to see the client's IP address.\n\nExamples:\n\t// Listen on all interfaces\n\tLAN://0.0.0.0:5190\n\t// Separate Internet and LAN config\n\tWAN://142.250.176.206:5190,LAN://192.168.1.10:5191\n\t// Behind a proxy that sends PROXY protocol headers\n\tLAN://0.0.0.0:5190?client_addr=proxy_protocol"`
	BOSAdvertisedHostsPlain []string      `envconfig:"OSCAR_ADVERTISED_LISTENERS_PLAIN" required:"true" basic:"LOCAL://127.0.0.1:5190" ssl:"LOCAL://ras.dev:5190" description:"Hostnames published by the server that clients connect to for accessing various OSCAR services. These hostnames are NOT the bind addresses. For multi-homed use servers, allows clients to connect using separate hostnames per network.\n\nFormat:\n\t- Comma-separated list of [NAME]://[HOSTNAME]:[PORT]\n\t- Each listener config must correspond to a config in OSCAR_LISTENERS\n\t- Clients MUST be able to connect to these hostnames\n\nExamples:\n\t// Local LAN config, server behind NAT\n\tLAN://192.168.1.10:5190\n\t// Separate Internet and LAN config\n\tWAN://aim.example.com:5190,LAN://192.168.1.10:5191"`
	BOSListenersSSL         []string      `envconfig:"OSCAR_LISTENERS_SSL" required:"false" basic:"" ssl:"LOCAL://0.0.0.0:5191?client_addr=proxy_protocol" description:"Network listeners for core OSCAR services that receive decrypted traffic from an SSL terminator such as nginx. Clients that connect through these listeners are redirected to the hostnames in OSCAR_ADVERTISED_LISTENERS_SSL, keeping them on the SSL path for the rest of the session.\n\nFormat:\n\t- Comma-separated list of [NAME]://[HOSTNAME]:[PORT]\n\t- Listener names and ports must be unique\n\t- Each listener needs a listener in OSCAR_LISTENERS and OSCAR_ADVERTISED_LISTENERS_SSL\n\t- A listener without a matching OSCAR_ADVERTISED_LISTENERS_SSL entry is not started\n\t- Supports ?client_addr=proxy_protocol, as described in OSCAR_LISTENERS. The bundled nginx config sends PROXY protocol headers, so its listeners need it\n\nExamples:\n\t// Behind the bundled nginx config, on all interfaces\n\tLAN://0.0.0.0:5191?client_addr=proxy_protocol\n\t// Separate Internet and LAN config\n\tWAN://142.250.176.206:5191?client_addr=proxy_protocol,LAN://192.168.1.10:5192?client_addr=proxy_protocol"`
	BOSAdvertisedHostsSSL   []string      `envconfig:"OSCAR_ADVERTISED_LISTENERS_SSL" required:"false" basic:"" ssl:"LOCAL://ras.dev:5193" description:"Same as OSCAR_ADVERTISED_LISTENERS_PLAIN, except the hostname is for the server that terminates SSL. Each listener defined here must have a matching listener in OSCAR_LISTENERS_SSL for the terminator to forward decrypted traffic to."`
	ARSEnabled              bool          `envconfig:"ARS_ENABLED" required:"false" default:"false" basic:"false" ssl:"false" description:"Enable the AOL proxy server (ARS), which carries Direct IM and file transfers for clients that can't connect to each other directly or are set to always use it. Clients connect to it on the OSCAR listener's port 5190, so every OSCAR_ADVERTISED_LISTENERS_PLAIN entry must use port 5190. The rendezvous relay (RELAY_ENABLED) works for most uses; enable ARS only out of historical curiosity. Enabling it slows logins slightly, because the OSCAR listener waits up to ARS_DETECT_TIMEOUT for each new connection's first bytes."`
	ARSAdvertisedIPs        []string      `envconfig:"ARS_ADVERTISED_IPS" required:"false" basic:"LOCAL://127.0.0.1" ssl:"LOCAL://127.0.0.1" description:"IPv4 addresses, one per listener, that clients using the AOL proxy server (ARS) for Direct IM and file transfers are sent to. The client the proxy session is for connects to this address on port 5190, so it must reach the listener in OSCAR_LISTENERS there. Every listener in OSCAR_LISTENERS needs an entry when ARS_ENABLED is true.\n\nFormat:\n\t- Comma-separated list of [NAME]://[IPv4]\n\t- Each name must match a listener in OSCAR_LISTENERS\n\t- No port: clients always connect on 5190\n\nExamples:\n\t// Server on a LAN\n\tLAN://192.168.1.10\n\t// Separate Internet and LAN config\n\tWAN://142.250.176.206,LAN://192.168.1.10"`
	ARSDetectTimeout        time.Duration `envconfig:"ARS_DETECT_TIMEOUT" required:"false" default:"500ms" basic:"500ms" ssl:"500ms" description:"How long the OSCAR listener waits for a new connection's first bytes, to tell a client using the AOL proxy server (ARS), which speaks first, from an OSCAR client. An OSCAR client that waits for the server to speak first, including the connections TOC and the WebAPI open, starts its session this much later. Too short, and an ARS client on a slow link is taken for an OSCAR client and its proxy session fails.\n\nUsed only when ARS_ENABLED is true.\n\nFormat: a positive duration such as 500ms or 1s."`
	ARSDailyLimitMB         int           `envconfig:"ARS_DAILY_LIMIT_MB" required:"false" default:"1024" basic:"1024" ssl:"1024" description:"The most megabytes a screen name can send through the AOL proxy server (ARS) in a day, over all of its Direct IM and file transfer sessions. What it receives doesn't count, and neither do the first 8 KB it sends in a session, which cover the acknowledgements a file's receiver sends. A screen name that reaches the limit can't send more until the next day, but can still receive. Days start at midnight UTC, and the counts start over when the server restarts. 0 means no limit.\n\nUsed only when ARS_ENABLED is true."`
	KerberosListeners       []string      `envconfig:"KERBEROS_LISTENERS" required:"false" basic:"" ssl:"LOCAL://0.0.0.0:1088?client_addr=x_forwarded_for" description:"Network listeners for Kerberos authentication.\n\nFormat:\n\t- Comma-separated list of [NAME]://[HOSTNAME]:[PORT]\n\t- A listener starts only if its name matches a listener in OSCAR_LISTENERS_SSL\n\nAppend ?client_addr=x_forwarded_for if nginx proxies Kerberos requests to this listener. The server needs it to see the client's IP address.\n\nExamples:\n\t// Listen on all interfaces\n\tLAN://0.0.0.0:1088\n\t// Separate Internet and LAN config\n\tWAN://142.250.176.206:1088,LAN://192.168.1.10:1087"`
	TOCListeners            []string      `envconfig:"TOC_LISTENERS" required:"true" basic:"0.0.0.0:9898" ssl:"0.0.0.0:9898" description:"Network listeners for TOC protocol service.\n\nFormat: Comma-separated list of hostname:port pairs.\n\nExamples:\n\t// All interfaces\n\t0.0.0.0:9898\n\t// Multiple listeners\n\t0.0.0.0:9898,192.168.1.10:9899"`
	APIListener             string        `envconfig:"API_LISTENER" required:"true" basic:"127.0.0.1:8080" ssl:"127.0.0.1:8080" description:"Network listener for management API binds to. Only 1 listener can be specified. (Default 127.0.0.1 restricts to same machine only)."`
	WebAPIEnabled           bool          `envconfig:"WEBAPI_ENABLED" required:"false" default:"true" basic:"true" ssl:"true" description:"Enable the WebAPI, which serves web-based AIM clients such as AIM Express. When enabled, the server listens on WEBAPI_LISTENERS."`
	WebAPIListeners         []string      `envconfig:"WEBAPI_LISTENERS" required:"false" basic:"0.0.0.0:8081" ssl:"0.0.0.0:8081?client_addr=x_forwarded_for" description:"Network listeners for WebAPI.\n\nFormat: Comma-separated list of hostname:port pairs. Append ?client_addr=x_forwarded_for if nginx proxies Web API requests to this listener. The server needs it to see the client's IP address and whether the client connected over HTTPS.\n\nExamples:\n\t// All interfaces\n\t0.0.0.0:8081\n\t// Multiple listeners\n\t0.0.0.0:8081,192.168.1.10:8082"`
	WebAPIAllowedOrigins    []string      `envconfig:"WEBAPI_ALLOWED_ORIGINS" required:"false" basic:"http://localhost:*" ssl:"http://localhost:*" description:"Origins allowed to call the WebAPI from a browser (CORS). A browser blocks a cross-origin response whose origin is not listed here, so the client serving the web app must appear in this list.\n\nFormat:\n\t- Comma-separated list of [SCHEME]://[HOSTNAME]:[PORT]\n\t- An origin is the scheme, host and port together: a client served from another port needs its own entry\n\t- Omit the port when it is the scheme default, the way a browser writes it: https://aim.example.com, not https://aim.example.com:443\n\t- No trailing slash, path, query or fragment\n\t- An entry may contain one wildcard (*) standing in for 0 or more characters, in the host or the port: https://*.example.com, http://localhost:* . Only one wildcard per entry, the scheme cannot be wildcarded, and matching one costs a little more per request\n\t- A lone * allows any origin, which is also what an unset or empty value means\n\nExamples:\n\t// Single origin\n\thttps://ras.dev\n\t// Web app on a separate port, plus the API host itself\n\thttp://localhost:8000,https://ras.dev\n\t// Any origin (development only)\n\t*"`

	DBPath                 string `envconfig:"DB_PATH" required:"true" basic:"oscar.sqlite" ssl:"oscar.sqlite" description:"The path to the SQLite database file. The file and DB schema are auto-created if they doesn't exist."`
	DisableAuth            bool   `envconfig:"DISABLE_AUTH" required:"true" basic:"true" ssl:"true" description:"Disable password check and auto-create new users at login time. Useful for quickly creating new accounts during development without having to register new users via the management API."`
	DisableMultiLoginNotif bool   `envconfig:"DISABLE_MULTI_LOGIN_NOTIF" required:"false" basic:"true" ssl:"true" description:"Disable notification sent when another client signs in with the same screen name."`
	DisableAIMToday        bool   `envconfig:"DISABLE_AIM_TODAY" required:"false" default:"true" basic:"true" ssl:"true" description:"Disable the AIM Today page that AIM 5.9 opens in the web browser at sign-on, along with its menu item and preference. AOL has closed the page."`
	SystemMsgScreenName    string `envconfig:"SYSTEM_MSG_SCREEN_NAME" required:"false" basic:"" ssl:"" description:"Screen name that server notifications, such as the multiple sign-in and offline message notices, are sent from. Defaults to 'OOS System Msg' when blank."`
	LogLevel               string `envconfig:"LOG_LEVEL" required:"true" basic:"info" ssl:"info" description:"Set logging granularity. Possible values: 'trace', 'debug', 'info', 'warn', 'error'."`
	ICBMLegacyCharset      string `envconfig:"ICBM_LEGACY_CHARSET" required:"false" default:"Windows1251" basic:"Windows1251" ssl:"Windows1251" description:"Fallback character set used to transcode IMs between Unicode-capable and legacy clients. Possible values: Windows1250 (central european: polish, czech, hungarian), Windows1251 (russian), Windows1252 (western european: english, french, german), Windows1253 (greek), Windows1254 (turkish), Windows1255 (hebrew), Windows1256 (arabic), Windows1257 (baltic: lithuanian, latvian, estonian), Windows1258 (vietnamese), KOI8R (russian), KOI8U (ukrainian)."`

	// Rendezvous relay configuration
	RelayEnabled        bool     `envconfig:"RELAY_ENABLED" required:"false" default:"false" basic:"false" ssl:"false" description:"Enable the rendezvous relay, which carries Direct IM and file transfers through the server so clients need no port forwarding. When enabled, the server listens on RELAY_LISTENERS."`
	RelayListeners      []string `envconfig:"RELAY_LISTENERS" required:"false" basic:"0.0.0.0:4443" ssl:"0.0.0.0:4443" description:"Network listeners for the rendezvous relay. Clients must reach them directly, not through a proxy. AIM 5.1 dials port 4443 for Direct IM, whatever port the offer names.\n\nFormat: Comma-separated list of hostname:port pairs.\n\nExamples:\n\t// All interfaces, the port AIM 5.1 dials\n\t0.0.0.0:4443"`
	RelayAdvertisedIP   string   `envconfig:"RELAY_ADVERTISED_IP" required:"false" basic:"127.0.0.1" ssl:"127.0.0.1" description:"IPv4 address clients dial to reach the relay. Required when RELAY_ENABLED is true."`
	RelayAdvertisedPort uint16   `envconfig:"RELAY_ADVERTISED_PORT" required:"false" default:"4443" basic:"4443" ssl:"4443" description:"Port clients dial to reach the relay. Use a port in RELAY_LISTENERS."`

	// ICQ Legacy Protocol Configuration
	ICQLegacy ICQLegacyConfig
}

// ICQLegacyConfig holds configuration for legacy ICQ protocol support (v2-v5)
type ICQLegacyConfig struct {
	Enabled            bool          `envconfig:"ICQ_LEGACY_ENABLED" required:"false" basic:"true" ssl:"true" description:"Enable legacy ICQ protocol support (v2-v5). Allows vintage ICQ clients to connect."`
	UDPListener        string        `envconfig:"ICQ_LEGACY_UDP_LISTENER" required:"false" basic:"0.0.0.0:4000" ssl:"0.0.0.0:4000" description:"UDP listener address for legacy ICQ protocols.\n\nFormat: HOST:PORT\n\nExamples:\n\t// All interfaces\n\t0.0.0.0:4000\n\t// Specific interface\n\t192.168.1.10:4000"`
	SupportedVersions  []int         `envconfig:"ICQ_LEGACY_VERSIONS" required:"false" basic:"5" ssl:"5" description:"Comma-separated list of supported ICQ protocol versions. Valid values: 1, 2, 3, 4, 5 (V1 is experimental). For security reasons, it's not recommended to run V1-V4 on a public server."`
	SessionTimeout     time.Duration `envconfig:"ICQ_LEGACY_SESSION_TIMEOUT" required:"false" basic:"120s" ssl:"120s" description:"Session timeout for legacy ICQ connections. Sessions are cleaned up after this duration of inactivity."`
	KeepAliveInterval  time.Duration `envconfig:"ICQ_LEGACY_KEEPALIVE_INTERVAL" required:"false" basic:"120s" ssl:"120s" description:"Expected keep-alive interval from clients. Used for timeout calculations."`
	AutoRegistration   bool          `envconfig:"ICQ_LEGACY_AUTO_REGISTRATION" required:"false" basic:"false" ssl:"false" description:"Allow automatic user registration from legacy clients. When enabled, new UINs can be created via the legacy protocol."`
	AccountRequests    bool          `envconfig:"ICQ_LEGACY_REGISTRATION_REQUESTS" required:"false" basic:"false" ssl:"false" description:"Let users of ICQ Groupware ask the administrator for an account. The requests are available in the management API, which also creates the account. This client cannot create accounts itself, also not with ICQ_LEGACY_AUTO_REGISTRATION."`
	DepartmentsEnabled bool          `envconfig:"ICQ_LEGACY_DEPARTMENTS_ENABLED" required:"false" basic:"false" ssl:"false" description:"Enable department listing feature (groupware functionality)."`
	BroadcastEnabled   bool          `envconfig:"ICQ_LEGACY_BROADCAST_ENABLED" required:"false" basic:"true" ssl:"true" description:"Enable broadcast message functionality."`
	UsageStatistics    bool          `envconfig:"ICQ_LEGACY_USAGE_STATISTICS" required:"false" basic:"false" ssl:"false" description:"Store the daily usage reports of legacy ICQ clients for up to a year, except for users who refused to take part in the anonymous survey of their client. ICQ 99b has no such question, and ICQ 1.02 and 2000a send no reports. The reports count sent and received events. They are stored with the UIN and are available in the management API."`
	WWPEnabled         bool          `envconfig:"ICQ_LEGACY_WWP_ENABLED" required:"false" basic:"true" ssl:"true" description:"Enable Web Pager (WWP) message support."`
	DirectConnections  []int         `envconfig:"ICQ_LEGACY_DIRECT_CONNECTIONS" required:"false" basic:"5" ssl:"5" description:"Comma-separated list of protocol versions that send real connection info (IP, port) in user online notifications. Disabled for privacy and interoperability. Required for peer-to-peer features (file transfer, direct chat). Example: 5 or 3,4,5"`
	AIMNumbers         string        `envconfig:"ICQ_LEGACY_AIM_NUMBERS" required:"false" basic:"900000000-999999999" ssl:"900000000-999999999" description:"Range of numbers under which legacy ICQ clients see AIM users, who have a screen name instead of a number. A user gets a number with the first message to a legacy client, or when a legacy client searches for the screen name, and keeps it forever. Leave empty to give out no numbers; new AIM users then cannot write to legacy clients."`
	RelayEnabled       bool          `envconfig:"ICQ_LEGACY_RELAY_ENABLED" required:"false" basic:"false" ssl:"false" description:"Carry the direct messages, chats and file transfers of legacy ICQ clients through this server. It hides the IP addresses of the users from each other, except in ActiveLists, reaches users behind a firewall for messages, and converts text between clients with different code pages. It replaces ICQ_LEGACY_DIRECT_CONNECTIONS, except between ICQ Groupware clients. External programs such as NetMeeting cannot connect through the relay."`
	RelayAdvertisedIP  string        `envconfig:"ICQ_LEGACY_RELAY_ADVERTISED_IP" required:"false" basic:"127.0.0.1" ssl:"127.0.0.1" description:"IPv4 address at which clients reach the relay for legacy ICQ clients. Required when ICQ_LEGACY_RELAY_ENABLED is true."`
	RelayPorts         string        `envconfig:"ICQ_LEGACY_RELAY_PORTS" required:"false" basic:"41000-41999" ssl:"41000-41999" description:"Range of TCP ports for the relay for legacy ICQ clients. Each user needs one port, and each chat and file transfer needs another one. Clients must reach them directly."`
	SocksEnabled       bool          `envconfig:"ICQ_LEGACY_SOCKS_ENABLED" required:"false" basic:"false" ssl:"false" description:"Run a SOCKS5 proxy for legacy ICQ clients. It leads only to this server. The server notices at once when a client is gone, and forging packets of a user is harder. It does not encrypt the connection. Needs ICQ_LEGACY_RELAY_ENABLED."`
	SocksListener      string        `envconfig:"ICQ_LEGACY_SOCKS_LISTENER" required:"false" basic:"0.0.0.0:1080" ssl:"0.0.0.0:1080" description:"TCP listener address of the SOCKS5 proxy for legacy ICQ clients."`
	SocksAdvertisedIP  string        `envconfig:"ICQ_LEGACY_SOCKS_ADVERTISED_IP" required:"false" basic:"127.0.0.1" ssl:"127.0.0.1" description:"IPv4 address at which clients reach the SOCKS5 proxy for legacy ICQ clients. Required when ICQ_LEGACY_SOCKS_ENABLED is true."`
	SocksPorts         string        `envconfig:"ICQ_LEGACY_SOCKS_PORTS" required:"false" basic:"42000-42999" ssl:"42000-42999" description:"Range of UDP ports for the SOCKS5 proxy for legacy ICQ clients. Each user needs one port. Clients must reach them directly."`
}

// DefaultICQLegacyConfig returns the default configuration for ICQ legacy protocol
func DefaultICQLegacyConfig() ICQLegacyConfig {
	return ICQLegacyConfig{
		Enabled:            true,
		UDPListener:        "0.0.0.0:4000",
		SupportedVersions:  []int{5},
		SessionTimeout:     120 * time.Second,
		KeepAliveInterval:  120 * time.Second,
		AutoRegistration:   false,
		DepartmentsEnabled: false,
		BroadcastEnabled:   true,
		WWPEnabled:         true,
	}
}

// SupportsVersion checks if a specific protocol version is enabled
func (c *ICQLegacyConfig) SupportsVersion(version int) bool {
	return slices.Contains(c.SupportedVersions, version)
}

// DirectConnectionEnabled checks if direct connections are enabled for a specific protocol version
func (c *ICQLegacyConfig) DirectConnectionEnabled(version int) bool {
	return slices.Contains(c.DirectConnections, version)
}

// ParseRelay returns the address and the first and last port of the relay for
// legacy clients.
func (c *ICQLegacyConfig) ParseRelay() (address netip.Addr, first, last uint16, err error) {
	return parseAdvertised("ICQ_LEGACY_RELAY", c.RelayAdvertisedIP, c.RelayPorts)
}

// ParseAIMNumbers returns the first and the last number for AIM users, or zeros
// when none are given out.
func (c ICQLegacyConfig) ParseAIMNumbers() (first, last uint32, err error) {
	if c.AIMNumbers == "" {
		return 0, 0, nil
	}
	from, to, _ := strings.Cut(c.AIMNumbers, "-")
	low, errLow := strconv.ParseUint(strings.TrimSpace(from), 10, 32)
	high, errHigh := strconv.ParseUint(strings.TrimSpace(to), 10, 32)
	if errLow != nil || errHigh != nil || low < 10000 || high < low || high > 2147483646 {
		return 0, 0, fmt.Errorf("invalid ICQ_LEGACY_AIM_NUMBERS %q: want FIRST-LAST from 10000 to 2147483646", c.AIMNumbers)
	}
	return uint32(low), uint32(high), nil
}

// ParseSocks returns the address and the first and last UDP port of the SOCKS5
// proxy for legacy clients.
func (c *ICQLegacyConfig) ParseSocks() (address netip.Addr, first, last uint16, err error) {
	return parseAdvertised("ICQ_LEGACY_SOCKS", c.SocksAdvertisedIP, c.SocksPorts)
}

// parseAdvertised parses the settings PREFIX_ADVERTISED_IP and PREFIX_PORTS.
func parseAdvertised(prefix, ip, ports string) (address netip.Addr, first, last uint16, err error) {
	address, err = netip.ParseAddr(ip)
	if err != nil || !address.Is4() || address.IsUnspecified() {
		return address, 0, 0, fmt.Errorf("invalid %s_ADVERTISED_IP %q: an IPv4 address is required", prefix, ip)
	}
	from, to, _ := strings.Cut(ports, "-")
	low, lowErr := strconv.ParseUint(strings.TrimSpace(from), 10, 16)
	high, highErr := strconv.ParseUint(strings.TrimSpace(to), 10, 16)
	if lowErr != nil || highErr != nil || low == 0 || low > high {
		return address, 0, 0, fmt.Errorf("invalid %s_PORTS %q: a range such as 41000-41999 is required", prefix, ports)
	}
	return address, uint16(low), uint16(high), nil
}

// WebAPIListener is a Web API socket. ForwardedFor means the client address
// and scheme come from the X-Forwarded-For and X-Forwarded-Proto headers.
type WebAPIListener struct {
	Address      string
	ForwardedFor bool
}

// ParseWebAPIListeners parses WEBAPI_LISTENERS: HOST:PORT entries, each with an
// optional ?client_addr=x_forwarded_for parameter. Every entry is bound as
// given, and an empty address binds :80 on all interfaces, so empty entries are
// rejected.
func (c *Config) ParseWebAPIListeners() ([]WebAPIListener, error) {
	const validFormat = "Valid format: HOST:PORT[?client_addr=x_forwarded_for] (e.g., 0.0.0.0:8081)"

	listeners := make([]WebAPIListener, 0, len(c.WebAPIListeners))
	for _, entry := range c.WebAPIListeners {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("invalid web API listeners %q: empty entry. Remove the trailing or doubled comma from WEBAPI_LISTENERS", strings.Join(c.WebAPIListeners, ","))
		}

		addr, rawQuery, _ := strings.Cut(entry, "?")
		addr = strings.TrimSpace(addr)
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid WEBAPI_LISTENERS entry %q: %v. %s", entry, err, validFormat)
		}
		if host == "" {
			return nil, fmt.Errorf("invalid WEBAPI_LISTENERS entry %q: missing host. %s", entry, validFormat)
		}
		if port == "" {
			return nil, fmt.Errorf("invalid WEBAPI_LISTENERS entry %q: missing port. %s", entry, validFormat)
		}
		if _, err := net.LookupPort("tcp", port); err != nil {
			return nil, fmt.Errorf("invalid WEBAPI_LISTENERS entry %q: invalid port %q. %s", entry, port, validFormat)
		}

		forwardedFor, err := clientAddrParam(rawQuery, clientAddrForwardedFor)
		if err != nil {
			return nil, fmt.Errorf("invalid WEBAPI_LISTENERS entry %q: %v. %s", entry, err, validFormat)
		}

		listeners = append(listeners, WebAPIListener{Address: addr, ForwardedFor: forwardedFor})
	}
	return listeners, nil
}

// Sources a listener's ?client_addr= parameter can name for the client address.
// Without the parameter, the TCP connection's address is used.
const (
	clientAddrProxyProtocol = "proxy_protocol"
	clientAddrForwardedFor  = "x_forwarded_for"
)

// clientAddrParam reports whether a listener's query string sets
// client_addr=<source>, the only parameter a listener accepts and the only
// source its kind of listener supports.
func clientAddrParam(rawQuery string, source string) (bool, error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false, err
	}
	for key := range q {
		if key != "client_addr" {
			return false, fmt.Errorf("unknown parameter %q", key)
		}
	}
	switch values := q["client_addr"]; {
	case len(values) == 0:
		return false, nil
	case len(values) > 1:
		return false, errors.New("client_addr is set more than once")
	case values[0] != source:
		return false, fmt.Errorf("client_addr must be %q on this listener, got %q", source, values[0])
	}
	return true, nil
}

// arsAdvertisedIPs returns ARS_ADVERTISED_IPS, or nothing when ARS is off.
func (c *Config) arsAdvertisedIPs() []string {
	if !c.ARSEnabled {
		return nil
	}
	return c.ARSAdvertisedIPs
}

func (c *Config) ParseListenersCfg() ([]ListenerGroup, error) {
	// Helper function to parse and validate a single URI
	parseURI := func(v listenerVar, uriStr string) (*url.URL, error) {
		uriStr = strings.TrimSpace(uriStr)
		if uriStr == "" {
			return nil, nil
		}

		u, err := url.Parse(uriStr)
		if err != nil {
			return nil, uriFormatError{Var: v, URI: uriStr, Err: err}
		}
		switch {
		case u.Scheme == "":
			return nil, uriFormatError{Var: v, URI: uriStr, Err: errors.New("missing scheme")}
		case u.Hostname() == "":
			return nil, uriFormatError{Var: v, URI: uriStr, Err: errors.New("missing host")}
		case u.Port() == "":
			return nil, uriFormatError{Var: v, URI: uriStr, Err: errors.New("missing port")}
		case u.User != nil:
			return nil, uriFormatError{Var: v, URI: uriStr, Err: errors.New("unexpected user info")}
		case u.Path != "" && u.Path != "/":
			return nil, uriFormatError{Var: v, URI: uriStr, Err: fmt.Errorf("unexpected path %q", u.Path)}
		case u.Fragment != "" || strings.Contains(uriStr, "#"):
			return nil, uriFormatError{Var: v, URI: uriStr, Err: errors.New("unexpected #; parameters follow ?")}
		}

		return u, nil
	}

	// noParams rejects query parameters on an advertised address.
	noParams := func(v listenerVar, uriStr string, u *url.URL) error {
		if u.RawQuery != "" {
			return uriFormatError{Var: v, URI: uriStr, Err: errors.New("advertised addresses take no parameters")}
		}
		return nil
	}

	m := make(map[string]*ListenerGroup)

	// Parse BOS listeners
	for _, uriStr := range c.BOSListeners {
		u, err := parseURI(bosListenersVar, uriStr)
		if err != nil {
			return nil, err
		}
		if u == nil {
			continue
		}

		if _, ok := m[u.Scheme]; !ok {
			m[u.Scheme] = &ListenerGroup{}
		}
		if m[u.Scheme].BOSListenAddress != "" {
			return nil, errDuplicateListener
		}
		proxyProtocol, err := clientAddrParam(u.RawQuery, clientAddrProxyProtocol)
		if err != nil {
			return nil, uriFormatError{Var: bosListenersVar, URI: uriStr, Err: err}
		}
		m[u.Scheme].BOSListenAddress = net.JoinHostPort(u.Hostname(), u.Port())
		m[u.Scheme].BOSListenProxyProtocol = proxyProtocol
	}

	// Parse SSL BOS listeners
	for _, uriStr := range c.BOSListenersSSL {
		u, err := parseURI(bosListenersSSLVar, uriStr)
		if err != nil {
			return nil, err
		}
		if u == nil {
			continue
		}

		if _, ok := m[u.Scheme]; !ok {
			m[u.Scheme] = &ListenerGroup{}
		}
		if m[u.Scheme].BOSListenAddressSSL != "" {
			return nil, errDuplicateListener
		}
		proxyProtocol, err := clientAddrParam(u.RawQuery, clientAddrProxyProtocol)
		if err != nil {
			return nil, uriFormatError{Var: bosListenersSSLVar, URI: uriStr, Err: err}
		}
		m[u.Scheme].BOSListenAddressSSL = net.JoinHostPort(u.Hostname(), u.Port())
		m[u.Scheme].BOSListenProxyProtocolSSL = proxyProtocol
	}

	// Parse plaintext BOS advertised listeners
	for _, uriStr := range c.BOSAdvertisedHostsPlain {
		u, err := parseURI(bosAdvertisedPlainVar, uriStr)
		if err != nil {
			return nil, err
		}
		if u == nil {
			continue
		}

		if _, ok := m[u.Scheme]; !ok {
			m[u.Scheme] = &ListenerGroup{}
		}
		if err := noParams(bosAdvertisedPlainVar, uriStr, u); err != nil {
			return nil, err
		}
		if m[u.Scheme].BOSAdvertisedHostPlain != "" {
			return nil, errDuplicateListener
		}
		m[u.Scheme].BOSAdvertisedHostPlain = net.JoinHostPort(u.Hostname(), u.Port())
	}

	// Parse SSL BOS advertised listeners
	for _, uriStr := range c.BOSAdvertisedHostsSSL {
		u, err := parseURI(bosAdvertisedSSLVar, uriStr)
		if err != nil {
			return nil, err
		}
		if u == nil {
			continue
		}

		if _, ok := m[u.Scheme]; !ok {
			m[u.Scheme] = &ListenerGroup{}
		}
		if err := noParams(bosAdvertisedSSLVar, uriStr, u); err != nil {
			return nil, err
		}
		if m[u.Scheme].BOSAdvertisedHostSSL != "" {
			return nil, errDuplicateListener
		}
		m[u.Scheme].BOSAdvertisedHostSSL = net.JoinHostPort(u.Hostname(), u.Port())
	}

	// Parse Kerberos listeners
	for _, uriStr := range c.KerberosListeners {
		u, err := parseURI(kerberosListenersVar, uriStr)
		if err != nil {
			return nil, err
		}
		if u == nil {
			continue
		}

		if _, ok := m[u.Scheme]; !ok {
			m[u.Scheme] = &ListenerGroup{}
		}
		if m[u.Scheme].KerberosListenAddress != "" {
			return nil, errDuplicateListener
		}
		forwardedFor, err := clientAddrParam(u.RawQuery, clientAddrForwardedFor)
		if err != nil {
			return nil, uriFormatError{Var: kerberosListenersVar, URI: uriStr, Err: err}
		}
		m[u.Scheme].KerberosListenAddress = net.JoinHostPort(u.Hostname(), u.Port())
		m[u.Scheme].KerberosForwardedFor = forwardedFor
	}

	// Parse ARS advertised IPs, which name listeners defined above
	for _, uriStr := range c.arsAdvertisedIPs() {
		uriStr = strings.TrimSpace(uriStr)
		if uriStr == "" {
			continue
		}
		formatErr := func(err error) error {
			return uriFormatError{Var: arsAdvertisedVar, URI: uriStr, Err: err}
		}
		u, err := url.Parse(uriStr)
		if err != nil {
			return nil, formatErr(err)
		}
		switch {
		case u.Scheme == "":
			return nil, formatErr(errors.New("missing scheme"))
		case u.Port() != "":
			return nil, formatErr(errors.New("unexpected port; clients always connect on 5190"))
		case u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.Contains(uriStr, "#"):
			return nil, formatErr(errors.New("only a name and an IPv4 address are allowed"))
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is4() {
			return nil, formatErr(errors.New("host must be an IPv4 address"))
		}
		g, ok := m[u.Scheme]
		if !ok {
			return nil, fmt.Errorf("ARS_ADVERTISED_IPS names listener `%s://`, which OSCAR_LISTENERS doesn't define", u.Scheme)
		}
		if g.ARSAdvertisedIP.IsValid() {
			return nil, errDuplicateListener
		}
		g.ARSAdvertisedIP = ip
	}

	ret := make([]ListenerGroup, 0, len(m))

	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := m[k]
		switch {
		case v.BOSAdvertisedHostPlain == "":
			return nil, fmt.Errorf("missing BOS advertise address for listener `%s://`", k)
		case v.BOSListenAddress == "":
			return nil, fmt.Errorf("missing BOS listen address for listener `%s://`", k)
		case v.HasSSL() && v.BOSListenAddressSSL == "":
			return nil, fmt.Errorf("missing SSL BOS listen address for listener `%s://`. OSCAR_ADVERTISED_LISTENERS_SSL defines this listener, so OSCAR_LISTENERS_SSL needs a matching entry for the SSL terminator (e.g. OSCAR_LISTENERS_SSL=%s://0.0.0.0:5191?client_addr=proxy_protocol)", k, strings.ToUpper(k))
		case c.ARSEnabled && !v.ARSAdvertisedIP.IsValid():
			return nil, fmt.Errorf("missing ARS_ADVERTISED_IPS entry for listener `%s://`: an IPv4 address is required for each listener when ARS_ENABLED is true (e.g. ARS_ADVERTISED_IPS=%s://192.168.1.10)", k, strings.ToUpper(k))
		}
		if c.ARSEnabled {
			_, port, err := net.SplitHostPort(v.BOSAdvertisedHostPlain)
			if err != nil {
				return nil, fmt.Errorf("parse OSCAR_ADVERTISED_LISTENERS_PLAIN entry for listener `%s://`: %w", k, err)
			}
			if port != arsPort {
				return nil, fmt.Errorf("OSCAR_ADVERTISED_LISTENERS_PLAIN entry for listener `%s://` is %q: ARS clients always connect on port %s, so set the port to %s or set ARS_ENABLED=false", k, v.BOSAdvertisedHostPlain, arsPort, arsPort)
			}
		}
		v.Name = k
		ret = append(ret, *v)
	}

	if len(ret) == 0 {
		return nil, errNoBOSListeners
	}

	// Catch sockets that collide across lists or groups, which would otherwise
	// surface at bind time as a bare "address already in use".
	seen := make(map[string]string, len(ret)*3)
	for _, l := range ret {
		for _, socket := range []struct{ envVar, addr string }{
			{"OSCAR_LISTENERS", l.BOSListenAddress},
			{"OSCAR_LISTENERS_SSL", l.BOSListenAddressSSL},
			{"KERBEROS_LISTENERS", l.KerberosListenAddress},
		} {
			if socket.addr == "" {
				continue
			}
			src := fmt.Sprintf("%s `%s://`", socket.envVar, l.Name)
			if prev, ok := seen[socket.addr]; ok {
				return nil, fmt.Errorf("listen address %s is configured for both %s and %s", socket.addr, prev, src)
			}
			seen[socket.addr] = src
		}
	}

	return ret, nil
}

// legacyCharsetNames lists the supported ICBM_LEGACY_CHARSET values in the
// order they are reported to the user.
var legacyCharsetNames = []string{
	"Windows1250", "Windows1251", "Windows1252", "Windows1253", "Windows1254",
	"Windows1255", "Windows1256", "Windows1257", "Windows1258", "KOI8R", "KOI8U",
}

// legacyCharsets maps lower-cased ICBM_LEGACY_CHARSET values to charmaps.
var legacyCharsets = map[string]*charmap.Charmap{
	"windows1250": charmap.Windows1250,
	"windows1251": charmap.Windows1251,
	"windows1252": charmap.Windows1252,
	"windows1253": charmap.Windows1253,
	"windows1254": charmap.Windows1254,
	"windows1255": charmap.Windows1255,
	"windows1256": charmap.Windows1256,
	"windows1257": charmap.Windows1257,
	"windows1258": charmap.Windows1258,
	"koi8r":       charmap.KOI8R,
	"koi8u":       charmap.KOI8U,
}

// LegacyCharset returns the encoding with a name that ICBM_LEGACY_CHARSET allows,
// matched case-insensitively.
func LegacyCharset(name string) (encoding.Encoding, bool) {
	cm, ok := legacyCharsets[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, false
	}
	return cm, true
}

// LegacyCharsetName returns the name of an encoding that LegacyCharset knows, or
// an empty string.
func LegacyCharsetName(charset encoding.Encoding) string {
	for _, name := range legacyCharsetNames {
		if legacyCharsets[strings.ToLower(name)] == charset {
			return name
		}
	}
	return ""
}

// ParseICBMLegacyCharset returns the encoding named by ICBM_LEGACY_CHARSET,
// matched case-insensitively.
func (c *Config) ParseICBMLegacyCharset() (encoding.Encoding, error) {
	cm, ok := LegacyCharset(c.ICBMLegacyCharset)
	if !ok {
		return nil, fmt.Errorf("unsupported ICBM_LEGACY_CHARSET %q. Possible values: %s", c.ICBMLegacyCharset, strings.Join(legacyCharsetNames, ", "))
	}
	return cm, nil
}

func (c *Config) Validate() error {
	if c.ARSEnabled && c.ARSDetectTimeout <= 0 {
		return fmt.Errorf("invalid ARS_DETECT_TIMEOUT %s: a positive duration such as 500ms is required when ARS_ENABLED is true", c.ARSDetectTimeout)
	}
	if c.ARSEnabled && c.ARSDailyLimitMB < 0 {
		return fmt.Errorf("invalid ARS_DAILY_LIMIT_MB %d: a number of megabytes, or 0 for no limit, is required when ARS_ENABLED is true", c.ARSDailyLimitMB)
	}
	if c.ICQLegacy.Enabled && c.ICQLegacy.RelayEnabled {
		if _, _, _, err := c.ICQLegacy.ParseRelay(); err != nil {
			return err
		}
	}
	if _, _, err := c.ICQLegacy.ParseAIMNumbers(); err != nil {
		return err
	}
	if c.ICQLegacy.Enabled && c.ICQLegacy.SocksEnabled {
		// Clients behind a proxy open their direct connections through it, and the
		// proxy leads only to the relay.
		if !c.ICQLegacy.RelayEnabled {
			return errors.New("ICQ_LEGACY_SOCKS_ENABLED needs ICQ_LEGACY_RELAY_ENABLED")
		}
		if _, _, _, err := c.ICQLegacy.ParseSocks(); err != nil {
			return err
		}
		if _, _, err := net.SplitHostPort(c.ICQLegacy.SocksListener); err != nil {
			return fmt.Errorf("invalid ICQ_LEGACY_SOCKS_LISTENER: %w", err)
		}
	}
	if c.RelayEnabled {
		if len(c.RelayListeners) == 0 {
			return errors.New("RELAY_ENABLED needs RELAY_LISTENERS")
		}
		ip, err := netip.ParseAddr(c.RelayAdvertisedIP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("invalid RELAY_ADVERTISED_IP %q: an IPv4 address is required when RELAY_ENABLED is true", c.RelayAdvertisedIP)
		}
	}

	// Validate TOCListeners (format: hostname:port pairs). Every entry is
	// bound as given, and an empty address binds a random port on all
	// interfaces.
	for _, listener := range c.TOCListeners {
		listener = strings.TrimSpace(listener)
		if listener == "" {
			return fmt.Errorf("invalid TOC listeners %q: empty entry. Remove the trailing or doubled comma from TOC_LISTENERS", strings.Join(c.TOCListeners, ","))
		}

		host, port, err := net.SplitHostPort(listener)
		if err != nil {
			return fmt.Errorf("invalid TOC listener %q: %v. Valid format: HOST:PORT (e.g., 0.0.0.0:9898)", listener, err)
		}

		if host == "" {
			return fmt.Errorf("invalid TOC listener %q: missing host. Valid format: HOST:PORT (e.g., 0.0.0.0:9898)", listener)
		}

		if port == "" {
			return fmt.Errorf("invalid TOC listener %q: missing port. Valid format: HOST:PORT (e.g., 0.0.0.0:9898)", listener)
		}
	}

	// Validate APIListener (format: hostname:port pair, no scheme)
	apiListener := strings.TrimSpace(c.APIListener)
	if apiListener == "" {
		return fmt.Errorf("APIListener is required and cannot be empty")
	}

	host, port, err := net.SplitHostPort(apiListener)
	if err != nil {
		return fmt.Errorf("invalid API listener %q: %v. Valid format: HOST:PORT (e.g., 127.0.0.1:8080)", c.APIListener, err)
	}

	if host == "" {
		return fmt.Errorf("invalid API listener %q: missing host. Valid format: HOST:PORT (e.g., 127.0.0.1:8080)", c.APIListener)
	}

	if port == "" {
		return fmt.Errorf("invalid API listener %q: missing port. Valid format: HOST:PORT (e.g., 127.0.0.1:8080)", c.APIListener)
	}

	if _, err := c.ParseWebAPIListeners(); err != nil {
		return err
	}

	// Validate WebAPIAllowedOrigins (format: scheme://host[:port], or * for any).
	// An empty list is valid and means any origin is allowed.
	for _, origin := range c.WebAPIAllowedOrigins {
		origin = strings.TrimSpace(origin)
		if origin == "" || origin == "*" {
			continue
		}
		if err := validateAllowedOrigin(origin); err != nil {
			return err
		}
	}
	return nil
}
