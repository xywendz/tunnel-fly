package acl

import (
	"database/sql"
	"net/netip"
	"testing"

	"tunnel-server/auth"
	"tunnel-server/protocol"
	"tunnel-server/store"
)

func setup(t *testing.T) (*Engine, *store.Store, int64, int64, uint32) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pepper, _ := st.EnsurePepper()
	hash, _ := auth.HashPassword("password123")
	if err := st.CreateUser(&store.User{Username: "ops", PasswordHash: hash, Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	tok, _ := auth.NewToken()
	tkn := &store.Token{Name: "t1", SecretHash: auth.HashToken(pepper, tok), OwnerUserID: 1}
	if err := st.CreateToken(tkn, []int64{1}); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{UserID: 1, Name: "agent1"}
	if err := st.UpsertClient(c); err != nil {
		t.Fatal(err)
	}
	_, _ = st.DB().Exec(`UPDATE tokens SET client_id=? WHERE id=?`, c.ID, tkn.ID)
	routes, err := st.ReplaceRoutes(c.ID, []store.Route{
		{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "allow", Ports: nullStr("22,80,443"), Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTokenRouteACL(tkn.ID, []store.TokenRouteACL{
		{TokenID: tkn.ID, ClientRouteID: routes[0].ID, PortPolicy: "deny", Ports: nullStr("22")},
	}); err != nil {
		t.Fatal(err)
	}
	return New(st), st, 1, tkn.ID, uint32(c.ID)
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }

func TestRouteACL(t *testing.T) {
	e, _, _, _, clientID := setup(t)
	st := e.store
	tkn, _ := st.TokenByID(1)
	routes, _ := st.ListRoutesByClient(int64(clientID))
	base := func(ip string, port uint16) Request {
		return Request{
			UserID: 1, TokenHash: tkn.SecretHash, ClientID: clientID,
			ServiceID: routes[0].ID, RouteMode: true, Protocol: protocol.ProtoRawTCP,
			SrcIP: netip.MustParseAddr("198.18.0.2"), DstIP: netip.MustParseAddr(ip), DstPort: port,
		}
	}
	if d := e.Authorize(base("192.168.1.10", 80)); !d.Allow {
		t.Fatalf("expected allow: %+v", d)
	}
	if d := e.Authorize(base("192.168.1.10", 22)); d.Allow || d.Code != protocol.ErrRouteNotAllowed {
		t.Fatalf("expected deny for port 22 (token deny policy): %+v", d)
	}
	if d := e.Authorize(base("192.168.1.10", 8080)); d.Allow || d.Code != protocol.ErrRouteNotAllowed {
		t.Fatalf("expected deny for port 8080 (agent allow policy): %+v", d)
	}
	if d := e.Authorize(base("10.0.0.1", 80)); d.Allow || d.Code != protocol.ErrRouteNotAllowed {
		t.Fatalf("expected deny for outside CIDR: %+v", d)
	}
	bad := base("192.168.1.10", 80)
	bad.TokenHash = "wrong"
	if d := e.Authorize(bad); d.Allow || d.Code != protocol.ErrTokenInvalid {
		t.Fatalf("expected deny for bad token: %+v", d)
	}
}

func TestRouteInheritedWithoutExplicitACL(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pepper, _ := st.EnsurePepper()
	hash, _ := auth.HashPassword("password123")
	if err := st.CreateUser(&store.User{Username: "ops", PasswordHash: hash, Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	tok, _ := auth.NewToken()
	tkn := &store.Token{Name: "t1", SecretHash: auth.HashToken(pepper, tok), OwnerUserID: 1}
	if err := st.CreateToken(tkn, []int64{1}); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{UserID: 1, Name: "agent1"}
	if err := st.UpsertClient(c); err != nil {
		t.Fatal(err)
	}
	_, _ = st.DB().Exec(`UPDATE tokens SET client_id=? WHERE id=?`, c.ID, tkn.ID)
	routes, err := st.ReplaceRoutes(c.ID, []store.Route{
		{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "allow", Ports: nullStr("22,80"), Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := New(st)
	base := func(port uint16) Request {
		return Request{
			UserID: 1, TokenHash: tkn.SecretHash, ClientID: uint32(c.ID),
			ServiceID: routes[0].ID, RouteMode: true, Protocol: protocol.ProtoRawTCP,
			SrcIP: netip.MustParseAddr("198.18.0.2"), DstIP: netip.MustParseAddr("192.168.1.10"), DstPort: port,
		}
	}
	if d := e.Authorize(base(80)); !d.Allow {
		t.Fatalf("expected inherited route allow: %+v", d)
	}
	if d := e.Authorize(base(443)); d.Allow {
		t.Fatalf("expected route port policy to still apply: %+v", d)
	}
}

func TestFileTransferAuthorizedByValidTokenWithoutRoute(t *testing.T) {
	e, _, _, _, clientID := setup(t)
	tkn, _ := e.store.TokenByID(1)
	req := Request{
		UserID: 1, TokenHash: tkn.SecretHash, ClientID: clientID,
		FileTransfer: true, Protocol: protocol.ProtoFileTransfer,
		SrcIP: netip.MustParseAddr("198.18.0.2"),
	}
	if d := e.Authorize(req); !d.Allow {
		t.Fatalf("expected file transfer allow with valid token: %+v", d)
	}
	bad := req
	bad.TokenHash = "wrong"
	if d := e.Authorize(bad); d.Allow || d.Code != protocol.ErrTokenInvalid {
		t.Fatalf("expected token denial: %+v", d)
	}
	wrongProto := req
	wrongProto.Protocol = protocol.ProtoRawTCP
	if d := e.Authorize(wrongProto); d.Allow || d.Code != protocol.ErrProtoMismatch {
		t.Fatalf("expected protocol denial: %+v", d)
	}
	noFlag := req
	noFlag.FileTransfer = false
	if d := e.Authorize(noFlag); d.Allow || d.Code != protocol.ErrProtoMismatch {
		t.Fatalf("expected missing-flag denial: %+v", d)
	}
}
