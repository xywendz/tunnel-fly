// Package acl implements the server-side authorization decision engine.
package acl

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"tunnel-server/auth"
	"tunnel-server/protocol"
	"tunnel-server/store"
)

type Request struct {
	UserID        int64
	TokenHash     string
	ClientID      uint32
	ServiceID     uint32 // services.id or client_routes.id
	RouteMode     bool
	FileTransfer  bool // visitor -> paired agent file push; no route/service required
	Protocol      protocol.Protocol
	SrcIP         netip.Addr
	DstIP         netip.Addr
	DstPort       uint16
	ActiveStreams int
	MaxStreams    int
}

type Decision struct {
	Allow   bool
	Code    uint32
	Reason  string
	TokenID int64
	Service *store.Service
	Route   *store.Route
}

func Deny(code uint32, reason string) Decision {
	return Decision{Allow: false, Code: code, Reason: reason}
}

type Engine struct {
	store *store.Store
	mu    sync.Mutex
	rate  map[string]*tokenBucket
}

func New(st *store.Store) *Engine {
	return &Engine{store: st, rate: make(map[string]*tokenBucket)}
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) allow(rate, burst float64) bool {
	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * rate
	if b.tokens > burst {
		b.tokens = burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (e *Engine) allowRate(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.rate[key]
	if !ok {
		b = &tokenBucket{tokens: 100, last: time.Now()}
		e.rate[key] = b
	}
	return b.allow(50, 100) // 50 new streams/s, burst 100
}

func (e *Engine) Authorize(req Request) Decision {
	tok, err := e.store.ValidToken(req.TokenHash, req.ClientID, req.UserID)
	if err != nil {
		return Deny(protocol.ErrTokenInvalid, err.Error())
	}
	if !e.allowRate(strings.Join([]string{
		itoa(req.UserID), itoa(int64(req.ClientID)),
	}, ":")) {
		return Deny(protocol.ErrQuotaExceeded, "new stream rate exceeded")
	}
	if req.MaxStreams > 0 && req.ActiveStreams >= req.MaxStreams {
		return Deny(protocol.ErrQuotaExceeded, "concurrent stream limit exceeded")
	}

	// File transfer is authorized at the paired-session level: the visitor's
	// token must be valid and bound to the target client, but no exposed
	// service or route is needed. The agent enforces its own receive policy.
	if req.FileTransfer {
		if req.Protocol != protocol.ProtoFileTransfer {
			return Deny(protocol.ErrProtoMismatch, "protocol mismatch")
		}
		return Decision{Allow: true, TokenID: tok.ID, Reason: "file_transfer"}
	}
	if req.Protocol == protocol.ProtoFileTransfer {
		return Deny(protocol.ErrProtoMismatch, "file transfer flag missing")
	}

	if req.RouteMode {
		return e.authorizeRoute(req, tok.ID)
	}
	return e.authorizeService(req)
}

func (e *Engine) authorizeService(req Request) Decision {
	svc, err := e.store.ServiceByID(req.ServiceID)
	if err != nil || svc.ClientID != int64(req.ClientID) || !svc.Enabled {
		return Deny(protocol.ErrServiceDisabled, "service disabled or not found")
	}
	want := protocol.ProtoRawTCP
	switch svc.Protocol {
	case "http":
		want = protocol.ProtoHTTP
	case "ssh":
		want = protocol.ProtoSSH
	case "vnc":
		want = protocol.ProtoVNC
	case "raw_tcp":
		want = protocol.ProtoRawTCP
	}
	if req.Protocol != want {
		return Deny(protocol.ErrProtoMismatch, "protocol mismatch")
	}
	if req.DstIP.String() != svc.LocalIP || int(req.DstPort) != svc.LocalPort {
		return Deny(protocol.ErrTargetNotAllowed, "target not in exposed whitelist")
	}
	if svc.AllowedCIDRs != "" && !cidrListAllows(svc.AllowedCIDRs, req.SrcIP) {
		return Deny(protocol.ErrSourceBlocked, "source IP blocked by service ACL")
	}
	return Decision{Allow: true, Service: svc}
}

func (e *Engine) authorizeRoute(req Request, tokenID int64) Decision {
	route, err := e.store.RouteByID(req.ServiceID)
	if err != nil || route.ClientID != int64(req.ClientID) || !route.Enabled {
		return Deny(protocol.ErrRouteNotAllowed, "route disabled or not found")
	}
	prefix, err := netip.ParsePrefix(route.CIDR)
	if err != nil || prefix.Bits() < 8 || (prefix.Bits() == 0) {
		return Deny(protocol.ErrRouteNotAllowed, "invalid or overly broad route CIDR")
	}
	if !prefix.Contains(req.DstIP) || !req.DstIP.IsValid() {
		return Deny(protocol.ErrRouteNotAllowed, "target IP not in declared route CIDR")
	}

	// Port policy is the intersection of the declared route and the token ACL.
	// When no explicit token_route_acl rules exist, the token inherits all routes
	// declared by its bound controlled end.
	policy, ports := route.PortPolicy, route.Ports.String
	rules, err := e.store.TokenRouteRules(tokenID)
	if err != nil {
		return Deny(protocol.ErrRouteNotAllowed, "token route ACL unavailable")
	}
	if len(rules) > 0 {
		acl, err := e.store.TokenRouteACL(tokenID, route.ID)
		if err != nil {
			return Deny(protocol.ErrRouteNotAllowed, "token not granted for route")
		}
		policy, ports = acl.PortPolicy, acl.Ports.String
	}
	if !auth.PortAllowed(route.PortPolicy, route.Ports.String, int(req.DstPort)) ||
		!auth.PortAllowed(policy, ports, int(req.DstPort)) {
		return Deny(protocol.ErrRouteNotAllowed, "target port blocked by route/token policy")
	}
	return Decision{Allow: true, Route: route, TokenID: tokenID}
}

func cidrListAllows(list string, ip netip.Addr) bool {
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(s); err == nil && a == ip {
			return true
		}
	}
	return false
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [24]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
