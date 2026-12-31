package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

func TestParseListenersCfg(t *testing.T) {
	tests := []struct {
		name                   string
		bosListeners           []string
		bosAdvertisedListeners []string
		bosAdvertisedHostsSSL  []string
		kerberosListeners      []string
		want                   []ListenerGroup
		wantErr                bool
		errContains            string
		bosListenersSSL        []string
		arsEnabled             bool
		arsAdvertisedIPs       []string
	}{
		{
			name:                   "valid single listener with kerberos",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088"},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
					KerberosListenAddress:  "0.0.0.0:1088",
				},
			},
			wantErr: false,
		},
		{
			name:                   "valid single listener without kerberos",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
					KerberosListenAddress:  "",
				},
			},
			wantErr: false,
		},
		{
			name:                   "valid multiple listeners with mixed kerberos",
			bosListeners:           []string{"LAN://192.168.1.10:5190", "WAN://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190", "WAN://example.com:5191"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"LAN://192.168.1.10:1088"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "192.168.1.10:5190",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
					KerberosListenAddress:  "192.168.1.10:1088",
				},
				{
					Name:                   "wan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "example.com:5191",
					KerberosListenAddress:  "",
				},
			},
			wantErr: false,
		},
		{
			name:                   "client addresses from proxy headers",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190?client_addr=proxy_protocol"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191?client_addr=proxy_protocol"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088?client_addr=x_forwarded_for"},
			want: []ListenerGroup{
				{
					Name:                      "local",
					BOSListenAddress:          "0.0.0.0:5190",
					BOSListenAddressSSL:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain:    "127.0.0.1:5190",
					BOSAdvertisedHostSSL:      "127.0.0.1:5193",
					KerberosListenAddress:     "0.0.0.0:1088",
					BOSListenProxyProtocol:    true,
					BOSListenProxyProtocolSSL: true,
					KerberosForwardedFor:      true,
				},
			},
		},
		{
			name:                   "client address from proxy headers on one listener only",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191?client_addr=proxy_protocol"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			want: []ListenerGroup{
				{
					Name:                      "local",
					BOSListenAddress:          "0.0.0.0:5190",
					BOSListenAddressSSL:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain:    "127.0.0.1:5190",
					BOSAdvertisedHostSSL:      "127.0.0.1:5193",
					BOSListenProxyProtocolSSL: true,
				},
			},
		},
		{
			name:                   "OSCAR listener rejects x_forwarded_for",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190?client_addr=x_forwarded_for"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			wantErr:                true,
			errContains:            `client_addr must be "proxy_protocol" on this listener, got "x_forwarded_for"`,
		},
		{
			name:                   "Kerberos listener rejects proxy_protocol",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088?client_addr=proxy_protocol"},
			wantErr:                true,
			errContains:            `client_addr must be "x_forwarded_for" on this listener, got "proxy_protocol"`,
		},
		{
			name:                   "client_addr set twice",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190?client_addr=proxy_protocol&client_addr=proxy_protocol"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			wantErr:                true,
			errContains:            "client_addr is set more than once",
		},
		{
			name:                   "malformed listener query",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190?client_addr=proxy_protocol;x"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			wantErr:                true,
			errContains:            "invalid semicolon separator in query",
		},
		{
			name:                   "# instead of ? before a listener parameter",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190#client_addr=proxy_protocol"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			wantErr:                true,
			errContains:            "invalid OSCAR_LISTENERS entry \"LOCAL://0.0.0.0:5190#client_addr=proxy_protocol\": unexpected #; parameters follow ?",
		},
		{
			name:                   "path in a listener URI",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088/kerberos?client_addr=x_forwarded_for"},
			wantErr:                true,
			errContains:            `invalid KERBEROS_LISTENERS entry "LOCAL://0.0.0.0:1088/kerberos?client_addr=x_forwarded_for": unexpected path "/kerberos"`,
		},
		{
			name:                   "trailing slash in a listener URI",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190/"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
				},
			},
		},
		{
			name:                   "user info in an advertised address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://admin@127.0.0.1:5190"},
			wantErr:                true,
			errContains:            `invalid OSCAR_ADVERTISED_LISTENERS_PLAIN entry "LOCAL://admin@127.0.0.1:5190": unexpected user info`,
		},
		{
			name:                   "empty client_addr",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190?client_addr="},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			wantErr:                true,
			errContains:            `client_addr must be "proxy_protocol" on this listener, got ""`,
		},
		{
			name:                   "SSL listener error shows the client_addr format",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191?client_addr=PROXY_PROTOCOL"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			wantErr:                true,
			errContains:            `invalid OSCAR_LISTENERS_SSL entry "LOCAL://0.0.0.0:5191?client_addr=PROXY_PROTOCOL": client_addr must be "proxy_protocol" on this listener, got "PROXY_PROTOCOL". Valid format: NAME://HOST:PORT[?client_addr=proxy_protocol] (e.g., LOCAL://0.0.0.0:5191?client_addr=proxy_protocol)`,
		},
		{
			name:                   "unknown listener parameter",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088?client=x_forwarded_for"},
			wantErr:                true,
			errContains:            `unknown parameter "client"`,
		},
		{
			name:                   "parameter on an advertised address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190?client_addr=proxy_protocol"},
			wantErr:                true,
			errContains:            "advertised addresses take no parameters",
		},
		{
			name:                   "parameter on an SSL advertised address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193?client_addr=proxy_protocol"},
			wantErr:                true,
			errContains:            "advertised addresses take no parameters",
		},
		{
			name:                   "missing BOS advertised host",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing BOS advertise address",
		},
		{
			name:                   "missing BOS listen address",
			bosListeners:           []string{},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing BOS listen address for listener `local://`",
		},
		{
			name:                   "duplicate listener definition in BOS",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190", "LOCAL://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "duplicate listener definition in advertised",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190", "LOCAL://127.0.0.1:5191"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "duplicate listener definition in kerberos",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088", "LOCAL://0.0.0.0:1089"},
			want:                   nil,
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "invalid URI format in BOS",
			bosListeners:           []string{"invalid-uri"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing scheme. Valid format",
		},
		{
			name:                   "invalid URI format in advertised",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"invalid-uri"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing scheme. Valid format",
		},
		{
			name:                   "invalid URI format in kerberos",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"invalid-uri"},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing scheme. Valid format",
		},
		{
			name:                   "URI with underscore in scheme",
			bosListeners:           []string{"LOCAL_://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "Valid format: NAME://HOST:PORT[?client_addr=proxy_protocol]",
		},
		{
			name:                   "BOS listener missing port",
			bosListeners:           []string{"LOCAL://0.0.0.0"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing port",
		},
		{
			name:                   "BOS listener missing host",
			bosListeners:           []string{"LOCAL://:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing host",
		},
		{
			name:                   "complex multi-listener setup",
			bosListeners:           []string{"LAN://192.168.1.10:5190", "WAN://0.0.0.0:5191", "DOCKER://172.17.0.1:5192"},
			bosAdvertisedListeners: []string{"DOCKER://172.17.0.1:5192", "LAN://192.168.1.10:5190", "WAN://example.com:5191"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"WAN://0.0.0.0:1089", "LAN://192.168.1.10:1088"},
			want: []ListenerGroup{
				{
					Name:                   "docker",
					BOSListenAddress:       "172.17.0.1:5192",
					BOSAdvertisedHostPlain: "172.17.0.1:5192",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "",
				},
				{
					Name:                   "lan",
					BOSListenAddress:       "192.168.1.10:5190",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "192.168.1.10:1088",
				},
				{
					Name:                   "wan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "example.com:5191",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "0.0.0.0:1089",
				},
			},
			wantErr: false,
		},
		{
			name:                   "empty strings for all inputs",
			bosListeners:           []string{},
			bosAdvertisedListeners: []string{},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "at least one BOS listener is required",
		},
		{
			name:                   "whitespace-only strings",
			bosListeners:           []string{"   "},
			bosAdvertisedListeners: []string{"   "},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"   "},
			want:                   nil,
			wantErr:                true,
			errContains:            "at least one BOS listener is required",
		},
		{
			name:                   "only kerberos listeners provided",
			bosListeners:           []string{},
			bosAdvertisedListeners: []string{},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088"},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing BOS advertise address for listener `local://`",
		},
		{
			name:                   "valid single listener with SSL",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSListenAddressSSL:    "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
					BOSAdvertisedHostSSL:   "127.0.0.1:5193",
					KerberosListenAddress:  "",
				},
			},
			wantErr: false,
		},
		{
			name:                   "valid multiple listeners with mixed SSL",
			bosListeners:           []string{"LAN://192.168.1.10:5190", "WAN://0.0.0.0:5191"},
			bosListenersSSL:        []string{"LAN://192.168.1.10:5195"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190", "WAN://example.com:5191"},
			bosAdvertisedHostsSSL:  []string{"LAN://192.168.1.10:5193"},
			kerberosListeners:      []string{},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "192.168.1.10:5190",
					BOSListenAddressSSL:    "192.168.1.10:5195",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
					BOSAdvertisedHostSSL:   "192.168.1.10:5193",
					KerberosListenAddress:  "",
				},
				{
					Name:                   "wan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "example.com:5191",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "",
				},
			},
			wantErr: false,
		},
		{
			name:                   "advertised SSL host without an SSL listen address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing SSL BOS listen address for listener `local://`",
		},
		{
			name:                   "SSL listen address without advertised SSL host",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSListenAddressSSL:    "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "",
				},
			},
			wantErr: false,
		},
		{
			name:                   "SSL listener with kerberos",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:1088"},
			want: []ListenerGroup{
				{
					Name:                   "local",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSListenAddressSSL:    "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "127.0.0.1:5190",
					BOSAdvertisedHostSSL:   "127.0.0.1:5193",
					KerberosListenAddress:  "0.0.0.0:1088",
				},
			},
			wantErr: false,
		},
		{
			name:                   "duplicate SSL BOS listen address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5191", "LOCAL://0.0.0.0:5192"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "plaintext and SSL BOS listeners share an address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "listen address 0.0.0.0:5190 is configured for both OSCAR_LISTENERS `local://` and OSCAR_LISTENERS_SSL `local://`",
		},
		{
			name:                   "BOS listeners in different groups share an address",
			bosListeners:           []string{"LAN://0.0.0.0:5190", "WAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190", "WAN://example.com:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "listen address 0.0.0.0:5190 is configured for both OSCAR_LISTENERS `lan://` and OSCAR_LISTENERS `wan://`",
		},
		{
			name:                   "BOS and kerberos listeners share an address",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{},
			kerberosListeners:      []string{"LOCAL://0.0.0.0:5190"},
			want:                   nil,
			wantErr:                true,
			errContains:            "listen address 0.0.0.0:5190 is configured for both OSCAR_LISTENERS `local://` and KERBEROS_LISTENERS `local://`",
		},
		{
			name:                   "SSL BOS listener missing port",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosListenersSSL:        []string{"LOCAL://0.0.0.0"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing port",
		},
		{
			name:                   "SSL host without corresponding BOS listener",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"WAN://ssl.example.com:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing BOS advertise address for listener `wan://`",
		},
		{
			name:                   "duplicate SSL listener definition",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1:5193", "LOCAL://127.0.0.1:5194"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "invalid URI format in SSL",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"invalid-uri"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing scheme. Valid format",
		},
		{
			name:                   "SSL listener missing port",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://127.0.0.1"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing port",
		},
		{
			name:                   "SSL listener missing host",
			bosListeners:           []string{"LOCAL://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LOCAL://127.0.0.1:5190"},
			bosAdvertisedHostsSSL:  []string{"LOCAL://:5193"},
			kerberosListeners:      []string{},
			want:                   nil,
			wantErr:                true,
			errContains:            "missing host",
		},
		{
			name:                   "complex multi-listener setup with SSL",
			bosListeners:           []string{"LAN://192.168.1.10:5190", "WAN://0.0.0.0:5191", "DOCKER://172.17.0.1:5192"},
			bosListenersSSL:        []string{"LAN://192.168.1.10:5195", "WAN://0.0.0.0:5196"},
			bosAdvertisedListeners: []string{"DOCKER://172.17.0.1:5192", "LAN://192.168.1.10:5190", "WAN://example.com:5191"},
			bosAdvertisedHostsSSL:  []string{"LAN://192.168.1.10:5193", "WAN://ssl.example.com:5194"},
			kerberosListeners:      []string{"WAN://0.0.0.0:1089", "LAN://192.168.1.10:1088"},
			want: []ListenerGroup{
				{
					Name:                   "docker",
					BOSListenAddress:       "172.17.0.1:5192",
					BOSAdvertisedHostPlain: "172.17.0.1:5192",
					BOSAdvertisedHostSSL:   "",
					KerberosListenAddress:  "",
				},
				{
					Name:                   "lan",
					BOSListenAddress:       "192.168.1.10:5190",
					BOSListenAddressSSL:    "192.168.1.10:5195",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
					BOSAdvertisedHostSSL:   "192.168.1.10:5193",
					KerberosListenAddress:  "192.168.1.10:1088",
				},
				{
					Name:                   "wan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSListenAddressSSL:    "0.0.0.0:5196",
					BOSAdvertisedHostPlain: "example.com:5191",
					BOSAdvertisedHostSSL:   "ssl.example.com:5194",
					KerberosListenAddress:  "0.0.0.0:1089",
				},
			},
			wantErr: false,
		},
		{
			name:                   "ARS advertised IP for a listener",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://aim.example.com:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "aim.example.com:5190",
					ARSAdvertisedIP:        netip.MustParseAddr("192.168.1.10"),
				},
			},
		},
		{
			name:                   "ARS advertised IPs for two listeners",
			bosListeners:           []string{"WAN://0.0.0.0:5190", "LAN://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"WAN://aim.example.com:5190", "LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{" WAN://203.0.113.5 ", "", "LAN://192.168.1.10"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
					ARSAdvertisedIP:        netip.MustParseAddr("192.168.1.10"),
				},
				{
					Name:                   "wan",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "aim.example.com:5190",
					ARSAdvertisedIP:        netip.MustParseAddr("203.0.113.5"),
				},
			},
		},
		{
			name:                   "ARS enabled: a listener without an advertised IP",
			bosListeners:           []string{"WAN://0.0.0.0:5190", "LAN://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"WAN://aim.example.com:5190", "LAN://192.168.1.10:5191"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"WAN://203.0.113.5"},
			wantErr:                true,
			errContains:            "missing ARS_ADVERTISED_IPS entry for listener `lan://`",
		},
		{
			name:                   "ARS enabled: an advertised host on another port",
			bosListeners:           []string{"LAN://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5191"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10"},
			wantErr:                true,
			errContains:            `OSCAR_ADVERTISED_LISTENERS_PLAIN entry for listener ` + "`lan://`" + ` is "192.168.1.10:5191": ARS clients always connect on port 5190`,
		},
		{
			name:                   "ARS disabled: an advertised host on another port",
			bosListeners:           []string{"LAN://0.0.0.0:5191"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5191"},
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "0.0.0.0:5191",
					BOSAdvertisedHostPlain: "192.168.1.10:5191",
				},
			},
		},
		{
			name:                   "ARS enabled: no advertised IPs",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			wantErr:                true,
			errContains:            "missing ARS_ADVERTISED_IPS entry for listener `lan://`",
		},
		{
			name:                   "ARS advertised IP with a port",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10:5190"},
			wantErr:                true,
			errContains:            `invalid ARS_ADVERTISED_IPS entry "LAN://192.168.1.10:5190": unexpected port; clients always connect on 5190`,
		},
		{
			name:                   "ARS advertised hostname",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://aim.example.com"},
			wantErr:                true,
			errContains:            "host must be an IPv4 address",
		},
		{
			name:                   "ARS advertised IPv6 address",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://[2001:db8::1]"},
			wantErr:                true,
			errContains:            "host must be an IPv4 address",
		},
		{
			name:                   "ARS advertised IP with parameters",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10?client_addr=proxy_protocol"},
			wantErr:                true,
			errContains:            "only a name and an IPv4 address are allowed",
		},
		{
			name:                   "ARS advertised IP for an undefined listener",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"WAN://203.0.113.5"},
			wantErr:                true,
			errContains:            "ARS_ADVERTISED_IPS names listener `wan://`, which OSCAR_LISTENERS doesn't define",
		},
		{
			name:                   "ARS advertised IP listed twice",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsEnabled:             true,
			arsAdvertisedIPs:       []string{"LAN://192.168.1.10", "LAN://192.168.1.11"},
			wantErr:                true,
			errContains:            "duplicate listener definition",
		},
		{
			name:                   "ARS disabled: advertised IPs are ignored",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsAdvertisedIPs:       []string{"LAN://192.168.1.20"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
				},
			},
		},
		{
			name:                   "ARS disabled: an entry for an undefined listener is not an error",
			bosListeners:           []string{"LAN://0.0.0.0:5190"},
			bosAdvertisedListeners: []string{"LAN://192.168.1.10:5190"},
			arsAdvertisedIPs:       []string{"LOCAL://127.0.0.1"},
			want: []ListenerGroup{
				{
					Name:                   "lan",
					BOSListenAddress:       "0.0.0.0:5190",
					BOSAdvertisedHostPlain: "192.168.1.10:5190",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				BOSListeners:            tt.bosListeners,
				BOSListenersSSL:         tt.bosListenersSSL,
				BOSAdvertisedHostsPlain: tt.bosAdvertisedListeners,
				BOSAdvertisedHostsSSL:   tt.bosAdvertisedHostsSSL,
				KerberosListeners:       tt.kerberosListeners,
				ARSEnabled:              tt.arsEnabled,
				ARSAdvertisedIPs:        tt.arsAdvertisedIPs,
			}
			got, err := config.ParseListenersCfg()

			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseListenersCfg() expected error but got none")
					return
				}
				if tt.errContains != "" && !contains(err.Error(), tt.errContains) {
					t.Errorf("ParseListenersCfg() error = %v, want error containing %q", err, tt.errContains)
				}
				return
			}

			if err != nil {
				t.Errorf("ParseListenersCfg() unexpected error = %v", err)
				return
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseListenersCfg() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		config      Config
		wantErr     bool
		errContains string
	}{
		{
			name: "valid config with all fields",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898", "192.168.1.10:9899"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr: false,
		},
		{
			name: "valid config with single TOC listener",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr: false,
		},
		{
			name: "valid config with empty TOC listeners",
			config: Config{
				TOCListeners:    []string{},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr: false,
		},
		{
			name: "valid config with empty API listener",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898"},
				APIListener:  "",
			},
			wantErr:     true,
			errContains: "APIListener is required and cannot be empty",
		},
		{
			name: "valid config with all empty",
			config: Config{
				TOCListeners: []string{},
				APIListener:  "",
			},
			wantErr:     true,
			errContains: "APIListener is required and cannot be empty",
		},
		{
			name: "invalid TOC listener - missing port",
			config: Config{
				TOCListeners: []string{"0.0.0.0"},
				APIListener:  "127.0.0.1:8080",
			},
			wantErr:     true,
			errContains: "invalid TOC listener \"0.0.0.0\": address 0.0.0.0: missing port in address",
		},
		{
			name: "invalid TOC listener - missing host",
			config: Config{
				TOCListeners: []string{":9898"},
				APIListener:  "127.0.0.1:8080",
			},
			wantErr:     true,
			errContains: "invalid TOC listener \":9898\": missing host",
		},
		{
			name: "invalid TOC listener - malformed",
			config: Config{
				TOCListeners: []string{"invalid-format"},
				APIListener:  "127.0.0.1:8080",
			},
			wantErr:     true,
			errContains: "invalid TOC listener \"invalid-format\": address invalid-format: missing port in address",
		},
		{
			name: "invalid TOC listener in comma-separated list",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898", "invalid-format", "192.168.1.10:9899"},
				APIListener:  "127.0.0.1:8080",
			},
			wantErr:     true,
			errContains: "invalid TOC listener \"invalid-format\": address invalid-format: missing port in address",
		},
		{
			name: "invalid API listener - missing port",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898"},
				APIListener:  "127.0.0.1",
			},
			wantErr:     true,
			errContains: "invalid API listener \"127.0.0.1\": address 127.0.0.1: missing port in address",
		},
		{
			name: "invalid API listener - missing host",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898"},
				APIListener:  ":8080",
			},
			wantErr:     true,
			errContains: "invalid API listener \":8080\": missing host",
		},
		{
			name: "invalid API listener - malformed",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898"},
				APIListener:  "invalid-format",
			},
			wantErr:     true,
			errContains: "invalid API listener \"invalid-format\": address invalid-format: missing port in address",
		},
		{
			name: "whitespace-only TOC listeners",
			config: Config{
				TOCListeners:    []string{"   ", "  ", "  "},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr:     true,
			errContains: "invalid TOC listeners \"   ,  ,  \": empty entry",
		},
		{
			name: "TOC listeners with trailing comma",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898", ""},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr:     true,
			errContains: "invalid TOC listeners \"0.0.0.0:9898,\": empty entry. Remove the trailing or doubled comma from TOC_LISTENERS",
		},
		{
			name: "TOC listeners with doubled comma",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898", "", "192.168.1.10:9899"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr:     true,
			errContains: "invalid TOC listeners \"0.0.0.0:9898,,192.168.1.10:9899\": empty entry",
		},
		{
			name: "whitespace-only API listener",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "   ",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr:     true,
			errContains: "APIListener is required and cannot be empty",
		},
		{
			name: "valid multiple web API listeners",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081", "192.168.1.10:8082"},
			},
			wantErr: false,
		},
		{
			name: "whitespace-only web API listeners",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"   ", "  "},
			},
			wantErr:     true,
			errContains: "invalid web API listeners \"   ,  \": empty entry",
		},
		{
			name: "web API listeners with trailing comma",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081", ""},
			},
			wantErr:     true,
			errContains: "invalid web API listeners \"0.0.0.0:8081,\": empty entry. Remove the trailing or doubled comma from WEBAPI_LISTENERS",
		},
		{
			name: "web API listeners with doubled comma",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081", "", "192.168.1.10:8082"},
			},
			wantErr:     true,
			errContains: "invalid web API listeners \"0.0.0.0:8081,,192.168.1.10:8082\": empty entry",
		},
		{
			name: "no web API listeners",
			config: Config{
				TOCListeners: []string{"0.0.0.0:9898"},
				APIListener:  "127.0.0.1:8080",
			},
			wantErr: false,
		},
		{
			name: "invalid web API listener - missing port",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0"},
			},
			wantErr:     true,
			errContains: "invalid WEBAPI_LISTENERS entry \"0.0.0.0\": address 0.0.0.0: missing port in address",
		},
		{
			name: "invalid web API listener - missing host",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{":8081"},
			},
			wantErr:     true,
			errContains: "invalid WEBAPI_LISTENERS entry \":8081\": missing host",
		},
		{
			name: "invalid web API listener - malformed",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"invalid-format"},
			},
			wantErr:     true,
			errContains: "invalid WEBAPI_LISTENERS entry \"invalid-format\": address invalid-format: missing port in address",
		},
		{
			name: "invalid web API listener in comma-separated list",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081", "invalid-format", "192.168.1.10:8082"},
			},
			wantErr:     true,
			errContains: "invalid WEBAPI_LISTENERS entry \"invalid-format\": address invalid-format: missing port in address",
		},
		{
			name: "valid multiple web API allowed origins",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://aim.example.com", "http://localhost:8000", " http://ras.dev "},
			},
			wantErr: false,
		},
		{
			name: "wildcard web API allowed origin",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"*"},
			},
			wantErr: false,
		},
		{
			// An empty list is a valid setting meaning "allow any origin", not a
			// misconfiguration. There is no way to express "deny all".
			name: "empty web API allowed origins",
			config: Config{
				TOCListeners:    []string{"0.0.0.0:9898"},
				APIListener:     "127.0.0.1:8080",
				WebAPIListeners: []string{"0.0.0.0:8081"},
			},
			wantErr: false,
		},
		{
			name: "whitespace-only web API allowed origins",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"  ", ""},
			},
			wantErr: false,
		},
		{
			name: "invalid web API allowed origin - trailing slash",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://localhost:8000/"},
			},
			wantErr:     true,
			errContains: "invalid web API allowed origin \"http://localhost:8000/\": must not have a trailing slash, path, query, fragment or userinfo",
		},
		{
			name: "invalid web API allowed origin - has a path",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://aim.example.com/client"},
			},
			wantErr:     true,
			errContains: "must not have a trailing slash, path, query, fragment or userinfo",
		},
		{
			name: "invalid web API allowed origin - missing scheme",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"aim.example.com"},
			},
			wantErr:     true,
			errContains: "scheme must be http or https",
		},
		{
			name: "invalid web API allowed origin - unsupported scheme",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"ftp://aim.example.com"},
			},
			wantErr:     true,
			errContains: "scheme must be http or https",
		},
		{
			name: "valid web API allowed origin - port wildcard",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://localhost:*"},
			},
			wantErr: false,
		},
		{
			name: "valid web API allowed origin - host wildcard with port",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://*:8000", "https://*"},
			},
			wantErr: false,
		},
		{
			// Underscores are legal in a host and browsers send them verbatim.
			name: "valid web API allowed origin - underscore host",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://my_host:8080"},
			},
			wantErr: false,
		},
		{
			name: "valid web API allowed origin - IPv6 literal",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://[::1]:8000"},
			},
			wantErr: false,
		},
		{
			name: "invalid web API allowed origin - two wildcards",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://*.example.*"},
			},
			wantErr:     true,
			errContains: "only one wildcard is allowed per origin",
		},
		{
			name: "invalid web API allowed origin - wildcard scheme",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"*://example.com"},
			},
			wantErr:     true,
			errContains: "cannot itself be a wildcard",
		},
		{
			name: "invalid web API allowed origin - wildcard with default port",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://*.example.com:443"},
			},
			wantErr:     true,
			errContains: "a browser omits the default port, so this would never match. Use \"https://*.example.com\"",
		},
		{
			name: "invalid web API allowed origin - wildcard with path",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://localhost:*/x"},
			},
			wantErr:     true,
			errContains: "must not have a trailing slash, path, query, fragment or userinfo",
		},
		{
			name: "invalid web API allowed origin - explicit https default port",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://ras.dev:443"},
			},
			wantErr:     true,
			errContains: "a browser omits the default port, so this would never match. Use \"https://ras.dev\"",
		},
		{
			name: "invalid web API allowed origin - explicit http default port",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://localhost:80"},
			},
			wantErr:     true,
			errContains: "a browser omits the default port, so this would never match. Use \"http://localhost\"",
		},
		{
			name: "invalid web API allowed origin - userinfo",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://user@example.com"},
			},
			wantErr:     true,
			errContains: "must not have a trailing slash, path, query, fragment or userinfo",
		},
		{
			name: "invalid web API allowed origin - forced empty query",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://example.com?"},
			},
			wantErr:     true,
			errContains: "must not have a trailing slash, path, query, fragment or userinfo",
		},
		{
			// A non-default port is part of the origin and must be kept.
			name: "valid web API allowed origin - non-default port",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"http://localhost:8000", "https://ras.dev:8443"},
			},
			wantErr: false,
		},
		{
			// rs/cors matches case-insensitively, so this does work at runtime.
			name: "valid web API allowed origin - uppercase",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"HTTPS://RAS.DEV"},
			},
			wantErr: false,
		},
		{
			// rs/cors supports one wildcard per entry.
			name: "valid web API allowed origin - subdomain wildcard",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://*.example.com"},
			},
			wantErr: false,
		},
		{
			name: "invalid web API allowed origin - missing host",
			config: Config{
				TOCListeners:         []string{"0.0.0.0:9898"},
				APIListener:          "127.0.0.1:8080",
				WebAPIListeners:      []string{"0.0.0.0:8081"},
				WebAPIAllowedOrigins: []string{"https://"},
			},
			wantErr:     true,
			errContains: "missing host",
		},

		{
			name: "valid config with relay listeners",
			config: Config{
				APIListener:       "127.0.0.1:8080",
				RelayEnabled:      true,
				RelayListeners:    []string{"0.0.0.0:4443"},
				RelayAdvertisedIP: "192.0.2.7",
			},
			wantErr: false,
		},
		{
			name: "valid config with a relay listener behind a proxy",
			config: Config{
				APIListener:       "127.0.0.1:8080",
				RelayEnabled:      true,
				RelayListeners:    []string{"0.0.0.0:4444?client_addr=proxy_protocol"},
				RelayAdvertisedIP: "192.0.2.7",
			},
			wantErr: false,
		},
		{
			name: "invalid relay - malformed listener",
			config: Config{
				APIListener:       "127.0.0.1:8080",
				RelayEnabled:      true,
				RelayListeners:    []string{"0.0.0.0:4444?client_addr=x_forwarded_for"},
				RelayAdvertisedIP: "192.0.2.7",
			},
			wantErr:     true,
			errContains: "invalid RELAY_LISTENERS entry",
		},
		{
			name: "relay listeners unchecked while the relay is off",
			config: Config{
				APIListener:    "127.0.0.1:8080",
				RelayListeners: []string{"0.0.0.0"},
			},
			wantErr: false,
		},
		{
			name: "invalid relay - nowhere to listen",
			config: Config{
				APIListener:       "127.0.0.1:8080",
				RelayEnabled:      true,
				RelayAdvertisedIP: "192.0.2.7",
			},
			wantErr:     true,
			errContains: "needs RELAY_LISTENERS",
		},
		{
			name: "invalid relay - missing advertised IP",
			config: Config{
				APIListener:    "127.0.0.1:8080",
				RelayEnabled:   true,
				RelayListeners: []string{"0.0.0.0:4443"},
			},
			wantErr:     true,
			errContains: "invalid RELAY_ADVERTISED_IP",
		},
		{
			name: "invalid relay - IPv6 advertised IP",
			config: Config{
				APIListener:       "127.0.0.1:8080",
				RelayEnabled:      true,
				RelayListeners:    []string{"0.0.0.0:4443"},
				RelayAdvertisedIP: "2001:db8::1",
			},
			wantErr:     true,
			errContains: "invalid RELAY_ADVERTISED_IP",
		},
		{
			name: "valid disabled AIM features",
			config: Config{
				APIListener:         "127.0.0.1:8080",
				DisabledAIMFeatures: []string{" Web_Alerts ", "none", ""},
			},
			wantErr: false,
		},
		{
			name: "invalid disabled AIM feature",
			config: Config{
				APIListener:         "127.0.0.1:8080",
				DisabledAIMFeatures: []string{"web_alerts", "confirm_acount"},
			},
			wantErr:     true,
			errContains: "unsupported DISABLED_AIM_FEATURES entry \"confirm_acount\"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()

			if tt.wantErr {
				if err == nil {
					t.Errorf("Config.Validate() expected error but got none")
					return
				}
				if tt.errContains != "" && !contains(err.Error(), tt.errContains) {
					t.Errorf("Config.Validate() error = %v, want error containing %q", err, tt.errContains)
				}
				return
			}

			if err != nil {
				t.Errorf("Config.Validate() unexpected error = %v", err)
			}
		})
	}
}

func TestConfigValidate_ARSDetectTimeout(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		timeout time.Duration
		wantErr string
	}{
		{name: "enabled, positive", enabled: true, timeout: 500 * time.Millisecond},
		{name: "enabled, zero", enabled: true, timeout: 0, wantErr: "invalid ARS_DETECT_TIMEOUT 0s: a positive duration such as 500ms is required when ARS_ENABLED is true"},
		{name: "enabled, negative", enabled: true, timeout: -time.Second, wantErr: "invalid ARS_DETECT_TIMEOUT -1s"},
		{name: "disabled, zero", enabled: false, timeout: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{APIListener: "127.0.0.1:8080", ARSEnabled: tt.enabled, ARSDetectTimeout: tt.timeout}
			err := cfg.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestConfigValidate_TransferDailyLimitMB(t *testing.T) {
	tests := []struct {
		name    string
		ars     bool
		relay   bool
		limit   int
		wantErr string
	}{
		{name: "ARS enabled, positive", ars: true, limit: 1024},
		{name: "ARS enabled, zero", ars: true, limit: 0},
		{name: "ARS enabled, negative", ars: true, limit: -1, wantErr: "invalid TRANSFER_DAILY_LIMIT_MB -1: a number of megabytes, or 0 for no limit, is required when RELAY_ENABLED or ARS_ENABLED is true"},
		{name: "relay enabled, positive", relay: true, limit: 1024},
		{name: "relay enabled, negative", relay: true, limit: -1, wantErr: "invalid TRANSFER_DAILY_LIMIT_MB -1: a number of megabytes, or 0 for no limit, is required when RELAY_ENABLED or ARS_ENABLED is true"},
		{name: "both disabled, negative", limit: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				APIListener:          "127.0.0.1:8080",
				ARSEnabled:           tt.ars,
				ARSDetectTimeout:     time.Second,
				RelayEnabled:         tt.relay,
				RelayListeners:       []string{"0.0.0.0:4443"},
				RelayAdvertisedIP:    "127.0.0.1",
				TransferDailyLimitMB: tt.limit,
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestParseWebAPIListeners(t *testing.T) {
	tests := []struct {
		name        string
		listeners   []string
		want        []WebAPIListener
		errContains string
	}{
		{
			name:      "plain listeners",
			listeners: []string{"0.0.0.0:8081", " 192.168.1.10:8082 "},
			want: []WebAPIListener{
				{Address: "0.0.0.0:8081"},
				{Address: "192.168.1.10:8082"},
			},
		},
		{
			name:      "client address from X-Forwarded-For",
			listeners: []string{"0.0.0.0:8081?client_addr=x_forwarded_for", "[::]:8082?client_addr=x_forwarded_for"},
			want: []WebAPIListener{
				{Address: "0.0.0.0:8081", ForwardedFor: true},
				{Address: "[::]:8082", ForwardedFor: true},
			},
		},
		{
			name:        "proxy_protocol is not supported",
			listeners:   []string{"0.0.0.0:8081?client_addr=proxy_protocol"},
			errContains: `client_addr must be "x_forwarded_for" on this listener, got "proxy_protocol"`,
		},
		{
			name:        "client_addr set twice",
			listeners:   []string{"0.0.0.0:8081?client_addr=x_forwarded_for&client_addr=x_forwarded_for"},
			errContains: "client_addr is set more than once",
		},
		{
			name:        "unknown parameter",
			listeners:   []string{"0.0.0.0:8081?client=x_forwarded_for"},
			errContains: `unknown parameter "client"`,
		},
		{
			name:        "malformed query",
			listeners:   []string{"0.0.0.0:8081?client_addr=%zz"},
			errContains: `invalid WEBAPI_LISTENERS entry "0.0.0.0:8081?client_addr=%zz"`,
		},
		{
			name:      "space before the parameter",
			listeners: []string{"0.0.0.0:8081 ?client_addr=x_forwarded_for"},
			want:      []WebAPIListener{{Address: "0.0.0.0:8081", ForwardedFor: true}},
		},
		{
			name:        "# instead of ? before the parameter",
			listeners:   []string{"0.0.0.0:8081#client_addr=x_forwarded_for"},
			errContains: `invalid WEBAPI_LISTENERS entry "0.0.0.0:8081#client_addr=x_forwarded_for": invalid port "8081#client_addr=x_forwarded_for"`,
		},
		{
			name:        "path before the parameter",
			listeners:   []string{"0.0.0.0:8081/?client_addr=x_forwarded_for"},
			errContains: `invalid port "8081/"`,
		},
		{
			name:        "missing port before the parameter",
			listeners:   []string{"0.0.0.0?client_addr=x_forwarded_for"},
			errContains: `invalid WEBAPI_LISTENERS entry "0.0.0.0?client_addr=x_forwarded_for"`,
		},
		{
			name:        "empty entry",
			listeners:   []string{"0.0.0.0:8081", ""},
			errContains: "empty entry",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{WebAPIListeners: tt.listeners}
			got, err := c.ParseWebAPIListeners()
			if tt.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errContains) {
					t.Fatalf("ParseWebAPIListeners() error = %v, want error containing %q", err, tt.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseWebAPIListeners() unexpected error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseWebAPIListeners() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseRelayListeners(t *testing.T) {
	tests := []struct {
		name        string
		listeners   []string
		want        []RelayListener
		errContains string
	}{
		{
			name:      "plain listeners",
			listeners: []string{"0.0.0.0:4443", " 192.168.1.10:4444 "},
			want: []RelayListener{
				{Address: "0.0.0.0:4443"},
				{Address: "192.168.1.10:4444"},
			},
		},
		{
			name:      "client address from PROXY protocol",
			listeners: []string{"0.0.0.0:4444?client_addr=proxy_protocol", "0.0.0.0:4443"},
			want: []RelayListener{
				{Address: "0.0.0.0:4444", ProxyProtocol: true},
				{Address: "0.0.0.0:4443"},
			},
		},
		{
			name:        "x_forwarded_for is not supported",
			listeners:   []string{"0.0.0.0:4443?client_addr=x_forwarded_for"},
			errContains: `invalid RELAY_LISTENERS entry "0.0.0.0:4443?client_addr=x_forwarded_for": client_addr must be "proxy_protocol" on this listener, got "x_forwarded_for"`,
		},
		{
			name:        "missing port",
			listeners:   []string{"0.0.0.0?client_addr=proxy_protocol"},
			errContains: `invalid RELAY_LISTENERS entry "0.0.0.0?client_addr=proxy_protocol"`,
		},
		{
			name:        "empty entry",
			listeners:   []string{"0.0.0.0:4443", ""},
			errContains: "invalid relay listeners \"0.0.0.0:4443,\": empty entry. Remove the trailing or doubled comma from RELAY_LISTENERS",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{RelayListeners: tt.listeners}
			got, err := c.ParseRelayListeners()
			if tt.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errContains) {
					t.Fatalf("ParseRelayListeners() error = %v, want error containing %q", err, tt.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRelayListeners() unexpected error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseRelayListeners() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseICBMLegacyCharset(t *testing.T) {
	tests := []struct {
		name        string
		charset     string
		want        encoding.Encoding
		errContains string
	}{
		{name: "Windows1251", charset: "Windows1251", want: charmap.Windows1251},
		{name: "KOI8U", charset: "KOI8U", want: charmap.KOI8U},
		{name: "case-insensitive", charset: "koi8r", want: charmap.KOI8R},
		{name: "surrounding whitespace", charset: " Windows1252 ", want: charmap.Windows1252},
		{name: "unsupported charset", charset: "UTF8", errContains: `unsupported ICBM_LEGACY_CHARSET "UTF8"`},
		{name: "unsupported charmap", charset: "Windows874", errContains: "Possible values: Windows1250"},
		{name: "empty", charset: "", errContains: "unsupported ICBM_LEGACY_CHARSET"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{ICBMLegacyCharset: tt.charset}
			got, err := cfg.ParseICBMLegacyCharset()

			if tt.errContains != "" {
				if err == nil {
					t.Fatalf("ParseICBMLegacyCharset() expected error but got none")
				}
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("ParseICBMLegacyCharset() error = %v, want error containing %q", err, tt.errContains)
				}
				return
			}

			if err != nil {
				t.Fatalf("ParseICBMLegacyCharset() unexpected error = %v", err)
			}
			if got != tt.want {
				t.Errorf("ParseICBMLegacyCharset() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDisabledAIMFeatureBits(t *testing.T) {
	tests := []struct {
		name     string
		features []string
		want     uint32
	}{
		{name: "none", features: []string{"none"}, want: 0},
		{name: "case-insensitive", features: []string{"Web_Alerts"}, want: 0x10},
		{name: "surrounding whitespace", features: []string{" update_email "}, want: 0x01},
		{name: "several names", features: []string{"confirm_account", "web_alerts", "update_email"}, want: 0x13},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{DisabledAIMFeatures: tt.features}
			if got := cfg.DisabledAIMFeatureBits(); got != tt.want {
				t.Errorf("DisabledAIMFeatureBits() = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// Helper function to check if a string contains a substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > len(substr) && (s[:len(substr)] == substr || s[len(s)-len(substr):] == substr ||
			func() bool {
				for i := 1; i <= len(s)-len(substr); i++ {
					if s[i:i+len(substr)] == substr {
						return true
					}
				}
				return false
			}())))
}
