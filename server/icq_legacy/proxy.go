package icq_legacy

import (
	"net"
	"net/netip"
)

// Attach makes the server answer a client of the SOCKS proxy with reply. It
// returns false when a client already uses the address.
func (s *LegacyServer) Attach(client netip.AddrPort, reply func(packet []byte) error) bool {
	if s.sessions.GetSessionByAddr(net.UDPAddrFromAddrPort(client)) != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proxied[client] != nil {
		return false
	}
	s.proxied[client] = reply
	return true
}

// Receive processes a packet of a client of the SOCKS proxy.
func (s *LegacyServer) Receive(client netip.AddrPort, packet []byte) {
	if len(packet) >= 2 && !s.queue.add(net.UDPAddrFromAddrPort(client), packet) {
		s.logger.Debug("too many packets waiting, dropping packet", "addr", client)
	}
}

// Detach ends the session of a client that has left the SOCKS proxy.
func (s *LegacyServer) Detach(client netip.AddrPort) {
	s.mu.Lock()
	delete(s.proxied, client)
	s.mu.Unlock()
	if session := s.sessions.GetSessionByAddr(net.UDPAddrFromAddrPort(client)); session != nil {
		s.sessions.expire([]*LegacySession{session})
	}
}

// proxyOf returns the function that sends a packet to a client of the SOCKS
// proxy, or nil for a client without it.
func (s *LegacyServer) proxyOf(addr *net.UDPAddr) func(packet []byte) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proxied[addr.AddrPort()]
}

// Connect returns the function that serves a connection of a client of the SOCKS
// proxy to a port of the relay, or nil for another target.
func (s *LegacyServer) Connect(target netip.AddrPort) func(conn net.Conn) {
	relay := s.sessions.relay
	if relay == nil || target.Addr() != relay.address {
		return nil
	}
	return relay.server(target.Port())
}
