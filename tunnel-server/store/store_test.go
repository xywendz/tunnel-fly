package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenMigratesLegacyDatabaseWithoutHostID ensures databases created before
// the host_id / secret_enc columns existed are upgraded in place on startup
// (CREATE TABLE IF NOT EXISTS does not alter existing tables).
func TestOpenMigratesLegacyDatabaseWithoutHostID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','user')),
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL
);
CREATE TABLE tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  client_id INTEGER,
  owner_user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at TIMESTAMP, status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL
);
CREATE TABLE clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL, os TEXT, arch TEXT, version TEXT,
  token_id INTEGER REFERENCES tokens(id),
  status TEXT NOT NULL DEFAULT 'offline', last_seen TIMESTAMP, last_ip TEXT,
  created_at TIMESTAMP NOT NULL
);
`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy database failed: %v", err)
	}
	defer st.Close()

	cols := func(table string) map[string]bool {
		rows, err := st.DB().Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var cid, notnull, pk int
			var name, ctype string
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatal(err)
			}
			out[name] = true
		}
		return out
	}
	if !cols("clients")["host_id"] {
		t.Fatal("clients.host_id not added by migration")
	}
	if !cols("tokens")["secret_enc"] {
		t.Fatal("tokens.secret_enc not added by migration")
	}
	var idx int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_clients_host_id'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("idx_clients_host_id missing: count=%d err=%v", idx, err)
	}
	// Queries touching the new columns must work after migration.
	if _, err := st.ListClients(); err != nil {
		t.Fatalf("ListClients after migration: %v", err)
	}
	if _, err := st.ListTokens(); err != nil {
		t.Fatalf("ListTokens after migration: %v", err)
	}
}

// TestOpenFreshDatabaseIsIdempotent verifies repeated Open calls keep schema
// creation/migration idempotent.
func TestOpenFreshDatabaseIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	for i := 0; i < 2; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatalf("Open #%d failed: %v", i+1, err)
		}
		_ = st.Close()
	}
}

// TestDeleteClientRemovesDependents reproduces the admin "delete client" flow
// on a client that has services, split routes with token ACLs and sessions.
// Without removing dependents first SQLite returns
// "FOREIGN KEY constraint failed (787)".
func TestDeleteClientRemovesDependents(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "delete.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	owner := &User{Username: "admin", PasswordHash: "x", Role: "admin"}
	if err := st.CreateUser(owner); err != nil {
		t.Fatal(err)
	}
	c, tok, err := st.RegisterAgentClient("host-1", "hash-1", "", "pc", "linux", "amd64", "1.0", "127.0.0.1", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceServices(c.ID, []Service{{Name: "ssh", Protocol: "raw_tcp", LocalIP: "127.0.0.1", LocalPort: 22, Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	routes, err := st.ReplaceRoutes(c.ID, []Route{{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "all", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTokenRouteACL(tok.ID, []TokenRouteACL{{TokenID: tok.ID, ClientRouteID: routes[0].ID, PortPolicy: "allow", Ports: sql.NullString{String: "22", Valid: true}}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.DB().Exec(`INSERT INTO visitor_sessions(id,user_id,token_id,client_id,started_at,last_seen) VALUES('vis-1',?,?,?,?,?)`,
		owner.ID, tok.ID, c.ID, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO sessions(id,client_id,user_id,started_at,last_seen) VALUES('sess-1',?,?,?,?)`,
		c.ID, owner.ID, now, now); err != nil {
		t.Fatal(err)
	}

	// Replacing routes must keep token ACLs (re-attached by route name).
	replaced, err := st.ReplaceRoutes(c.ID, []Route{{Name: "lan", CIDR: "192.168.1.0/24", PortPolicy: "all", Enabled: true}})
	if err != nil {
		t.Fatalf("ReplaceRoutes with existing ACLs: %v", err)
	}
	rules, err := st.TokenRouteRules(tok.ID)
	if err != nil || len(rules) != 1 || rules[0].ClientRouteID != replaced[0].ID || rules[0].PortPolicy != "allow" {
		t.Fatalf("ACL not preserved across route replace: rules=%+v err=%v", rules, err)
	}

	if err := st.DeleteClient(c.ID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	for tag, q := range map[string]string{
		"clients":          `SELECT COUNT(*) FROM clients`,
		"services":         `SELECT COUNT(*) FROM services`,
		"client_routes":    `SELECT COUNT(*) FROM client_routes`,
		"token_route_acl":  `SELECT COUNT(*) FROM token_route_acl`,
		"visitor_sessions": `SELECT COUNT(*) FROM visitor_sessions`,
		"sessions":         `SELECT COUNT(*) FROM sessions`,
		"tokens":           `SELECT COUNT(*) FROM tokens`,
		"token_grants":     `SELECT COUNT(*) FROM token_grants`,
	} {
		var n int
		if err := st.DB().QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s still has %d rows after DeleteClient (err=%v)", tag, n, err)
		}
	}
	// The same host/token can register again after deletion (no UNIQUE clash).
	if _, _, err := st.RegisterAgentClient("host-1", "hash-1", "", "pc", "linux", "amd64", "1.0", "127.0.0.1", owner.ID); err != nil {
		t.Fatalf("re-register after delete: %v", err)
	}
}
