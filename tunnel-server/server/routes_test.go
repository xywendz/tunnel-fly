package server

import (
	"database/sql"
	"path/filepath"
	"testing"

	"tunnel-server/store"
)

func TestEffectiveRoutesInheritAndExplicitACL(t *testing.T) {
	srv, err := New(Config{
		DBPath:        filepath.Join(t.TempDir(), "test.db"),
		AdminUser:     "admin",
		AdminPassword: "testpass123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c := &store.Client{UserID: 1, Name: "agent1"}
	if err := srv.st.UpsertClient(c); err != nil {
		t.Fatal(err)
	}
	routes, err := srv.st.ReplaceRoutes(c.ID, []store.Route{
		{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "allow", Ports: sql.NullString{String: "22,80", Valid: true}, Enabled: true},
		{Name: "lab", CIDR: "10.10.0.0/16", PortPolicy: "all", Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := &store.Token{Name: "t1", SecretHash: "hash", OwnerUserID: 1}
	if err := srv.st.CreateToken(tok, []int64{1}); err != nil {
		t.Fatal(err)
	}
	v := &VisitorSession{ClientID: uint32(c.ID), TokenID: tok.ID}

	// No explicit ACL: all declared routes are dispatched with their own policy.
	got := srv.effectiveRoutes(v)
	if len(got) != 2 || got[0].CIDR != "192.168.1.0/24" || got[0].Ports != "22,80" || got[1].CIDR != "10.10.0.0/16" {
		t.Fatalf("expected inherited routes: %+v", got)
	}

	// Explicit ACL: only granted routes are dispatched.
	if err := srv.st.SetTokenRouteACL(tok.ID, []store.TokenRouteACL{{
		TokenID: tok.ID, ClientRouteID: routes[1].ID,
		PortPolicy: "deny", Ports: sql.NullString{String: "22", Valid: true},
	}}); err != nil {
		t.Fatal(err)
	}
	got = srv.effectiveRoutes(v)
	if len(got) != 1 || got[0].CIDR != "10.10.0.0/16" || got[0].PortPolicy != "deny" || got[0].Ports != "22" {
		t.Fatalf("expected narrowed routes: %+v", got)
	}
}
