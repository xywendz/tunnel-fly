package store

import (
	"database/sql"
	"path/filepath"
	"testing"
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
